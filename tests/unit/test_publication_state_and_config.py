"""Regression tests for publication state consistency and CWD-independent configuration."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.config import get_settings, migrate_legacy_database
from forge.publication.contribution_orchestrator import (
    ContributionOrchestrator,
    ContributionStage,
)
from forge.publication.contribution_plan import (
    ContributionAuthorization,
    build_contribution_plan,
)
from forge.publication.eligibility import (
    ContributionEligibilityService,
    EligibilityDecision,
    eligibility_evidence_matches,
)
from forge.publication.github_preflight import GitHubAuthInspector
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.sandbox.adapter import Sandbox
from forge.sandbox.models import ExecutionStatus, SandboxRequest, SandboxResult
from forge.storage.store import ForgeStore
from forge.workflow.p15_repair import (
    P15CandidatePatchRecord,
    P15RegressionTestArtifact,
    P15RepairDossier,
    P15RepairService,
    P15RepairStrategySummary,
)

runner = CliRunner()


class _PassingSandbox(Sandbox):
    def is_available(self) -> bool:
        return True

    def check_health(self):
        return True, "ok"

    def run(self, request: SandboxRequest) -> SandboxResult:
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.run_id,
            status=ExecutionStatus.SUCCEEDED,
            exit_code=0,
            stdout="1 passed in 0.01s\n",
            stderr="",
            duration_ms=5.0,
        )


def _init_git_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("AI contributions are welcome.\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "dev@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "FORGE Dev"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "app.py", "CONTRIBUTING.md"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(
        ["git", "remote", "add", "origin", "https://github.com/upstream-org/demo-repo.git"],
        cwd=repo,
        check=True,
        capture_output=True,
    )
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()


def _seed_verified_dossier(repo: Path, store: ForgeStore, run_id: str = "run_pub_01") -> P15RepairDossier:
    store.create_run(target=str(repo), run_id=run_id)
    finding = store.create_finding(run_id=run_id, title="Fix add", description="Off-by-one in add")
    diff = (
        "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n-    return a + b + 1\n+    return a + b\n"
    )
    p_digest = compute_patch_digest(diff)
    test_code = "from app import add\ndef test_add():\n    assert add(1, 2) == 3\n"
    t_digest = hashlib.sha256(test_code.encode("utf-8")).hexdigest()
    dossier = P15RepairDossier(
        dossier_id=f"dos_{run_id}",
        run_id=run_id,
        finding_id=finding.finding_id,
        root_cause_report_id="rc_pub_01",
        repair_strategy=P15RepairStrategySummary(
            plan_id="plan_pub_01",
            strategy_id="strat_pub_01",
            title="Fix add off by one",
            description="Return a + b",
            approach="local_logic_correction",
            affected_files=["app.py"],
            affected_symbols=["add"],
            expected_behavior="add(1, 2) == 3",
        ),
        candidate_patch=P15CandidatePatchRecord(
            patch_id="patch_pub_01",
            patch_digest=p_digest,
            base_snapshot_digest="snap_pub_01",
            affected_files=["app.py"],
            unified_diff=diff,
            provenance="deterministic",
            reproduction_evidence_id="ev_pub_01",
            root_cause_report_id="rc_pub_01",
        ),
        patch_digest=p_digest,
        regression_test_artifacts=P15RegressionTestArtifact(
            test_file="tests/test_p15_regression_app.py",
            test_names=["test_add"],
            test_code=test_code,
            test_digest=t_digest,
        ),
        actual_verification_status="VERIFIED_FIXED",
    )
    from types import SimpleNamespace
    handoff = SimpleNamespace(run_id=run_id, finding_id=finding.finding_id)
    P15RepairService(store=store, workspace_root=repo).persist_repair_dossier(handoff, dossier)  # type: ignore[arg-type]
    return dossier


def _mock_github_transport(
    calls: List[str],
    *,
    fork_owner: str = "dev-user",
    head_sha: str = "abc123",
    state: Optional[Dict[str, str]] = None,
) -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        calls.append(f"{request.method} {path}")
        if request.method == "GET" and path == "/user":
            return httpx.Response(200, json={"login": fork_owner})
        if request.method == "GET" and path == "/repos/upstream-org/demo-repo":
            return httpx.Response(
                200,
                json={
                    "full_name": "upstream-org/demo-repo",
                    "default_branch": "main",
                    "private": False,
                    "archived": False,
                    "permissions": {"push": False},
                },
            )
        if request.method == "GET" and path == "/repos/upstream-org/demo-repo/commits/main":
            return httpx.Response(200, json={"sha": head_sha})
        if request.method == "GET" and path == "/repos/upstream-org/demo-repo/git/ref/heads/main":
            return httpx.Response(200, json={"object": {"sha": head_sha}})
        if request.method == "GET" and path == "/repos/upstream-org/demo-repo/issues":
            return httpx.Response(200, json=[])
        if request.method == "GET" and path == "/search/issues":
            return httpx.Response(200, json={"items": []})
        if request.method == "GET" and path == "/repos/upstream-org/demo-repo/pulls":
            return httpx.Response(200, json=[])
        if request.method == "GET" and path == f"/repos/{fork_owner}/demo-repo":
            return httpx.Response(
                200,
                json={
                    "id": 999,
                    "name": "demo-repo",
                    "full_name": f"{fork_owner}/demo-repo",
                    "html_url": f"https://github.com/{fork_owner}/demo-repo",
                    "clone_url": f"https://github.com/{fork_owner}/demo-repo.git",
                    "fork": True,
                    "parent": {"full_name": "upstream-org/demo-repo"},
                },
            )
        if request.method == "GET" and "/git/ref/heads/" in path:
            return httpx.Response(404, json={"message": "Not Found"})
        if request.method == "POST" and path == "/repos/upstream-org/demo-repo/pulls":
            pr_head_sha = (state or {}).get("pushed_sha") or head_sha
            return httpx.Response(
                201,
                json={
                    "number": 42,
                    "html_url": "https://github.com/upstream-org/demo-repo/pull/42",
                    "head": {"sha": pr_head_sha},
                },
            )
        return httpx.Response(404, json={"message": f"Unhandled {request.method} {path}"})

    return httpx.MockTransport(_handler)


def _patch_cli_github(monkeypatch, calls: List[str], tmp_path: Path, *, head_sha: str = "abc123") -> None:
    state: Dict[str, str] = {}
    transport = _mock_github_transport(calls, head_sha=head_sha, state=state)

    class _FakeInspector(GitHubAuthInspector):
        def __init__(self, *args, **kwargs) -> None:
            super().__init__(
                token="ghp_test_token_12345678901234567890",
                client=httpx.Client(transport=transport),
                use_gh_cli=False,
            )

    class _FakeOrchestrator(ContributionOrchestrator):
        def __init__(self, store=None, inspector=None, sandbox=None) -> None:
            super().__init__(
                store=store,
                inspector=_FakeInspector(),
                sandbox=_PassingSandbox(),
            )

        def _push_branch(self, **kwargs) -> str:
            calls.append("GIT_PUSH")
            sha = kwargs["session"].commit_sha or "abc123"
            state["pushed_sha"] = sha
            return sha

    monkeypatch.setattr("forge.publication.eligibility.GitHubAuthInspector", _FakeInspector)
    monkeypatch.setattr("forge.publication.github_preflight.GitHubAuthInspector", _FakeInspector)
    monkeypatch.setattr("forge.publication.contribution_orchestrator.GitHubAuthInspector", _FakeInspector)
    monkeypatch.setattr("forge.publication.contribution_orchestrator.ContributionOrchestrator", _FakeOrchestrator)


def test_prepare_restart_revalidate_and_authorize_lifecycle(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "state.sqlite3"))
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    store = ForgeStore(db_path=tmp_path / "state.sqlite3")
    _seed_verified_dossier(repo, store, run_id="run_life_01")

    calls: List[str] = []
    _patch_cli_github(monkeypatch, calls, tmp_path, head_sha=head_sha)

    # 1. Dry-run prepare creates PREPARED session and persists eligibility
    prep = runner.invoke(
        app,
        ["contribution-publish", str(repo), "--run-id", "run_life_01", "--format", "json"],
    )
    assert prep.exit_code == 0, prep.output
    prep_data = json.loads(prep.stdout)
    assert prep_data["stage"] == "PREPARED"
    plan_digest = prep_data["plan"]["plan_digest"]
    orig_elig_id = prep_data["plan"]["eligibility_id"]

    # 2. Restart & authorize with unchanged evidence -> reuses eligibility_id and succeeds
    pub = runner.invoke(
        app,
        [
            "contribution-publish",
            str(repo),
            "--run-id",
            "run_life_01",
            "--publish",
            "--approve-digest",
            plan_digest,
            "--format",
            "json",
        ],
    )
    assert pub.exit_code == 0, pub.output
    pub_data = json.loads(pub.stdout)
    assert pub_data["stage"] == "HANDOFF_READY"
    assert pub_data["plan"]["eligibility_id"] == orig_elig_id
    assert pub_data["pr_number"] == 42

    # 3. Re-running after HANDOFF_READY must not duplicate external operations
    calls_before = len(calls)
    pub_again = runner.invoke(
        app,
        [
            "contribution-publish",
            str(repo),
            "--run-id",
            "run_life_01",
            "--publish",
            "--approve-digest",
            plan_digest,
            "--format",
            "json",
        ],
    )
    assert pub_again.exit_code == 0, pub_again.output
    assert json.loads(pub_again.stdout)["stage"] == "HANDOFF_READY"
    assert "GIT_PUSH" not in calls[calls_before:]
    assert "POST /repos/upstream-org/demo-repo/pulls" not in calls[calls_before:]


def test_changed_eligibility_evidence_invalidates_prior_plan_and_rejects_old_digest(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "state.sqlite3"))
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    store = ForgeStore(db_path=tmp_path / "state.sqlite3")
    _seed_verified_dossier(repo, store, run_id="run_chg_01")

    calls: List[str] = []
    _patch_cli_github(monkeypatch, calls, tmp_path, head_sha=head_sha)

    prep = runner.invoke(
        app,
        ["contribution-publish", str(repo), "--run-id", "run_chg_01", "--format", "json"],
    )
    assert prep.exit_code == 0, prep.output
    old_digest = json.loads(prep.stdout)["plan"]["plan_digest"]

    # Change repository policy (DCO required now) and commit so working tree stays clean
    (repo / "CONTRIBUTING.md").write_text(
        "AI contributions are welcome. All commits must include a Signed-off-by DCO trailer.\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "CONTRIBUTING.md"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "require dco"], cwd=repo, check=True, capture_output=True)
    new_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    _patch_cli_github(monkeypatch, calls, tmp_path, head_sha=new_sha)

    # Attempt publish with the OLD plan digest -> must fail closed (nonzero)
    rejected = runner.invoke(
        app,
        [
            "contribution-publish",
            str(repo),
            "--run-id",
            "run_chg_01",
            "--publish",
            "--approve-digest",
            old_digest,
            "--format",
            "json",
        ],
    )
    assert rejected.exit_code != 0
    assert "does not match" in rejected.output


def test_blocked_session_returns_nonzero_and_recovers_cleanly(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "state.sqlite3"))
    repo = tmp_path / "repo"
    head_sha = _init_git_repo(repo)
    store = ForgeStore(db_path=tmp_path / "state.sqlite3")
    _seed_verified_dossier(repo, store, run_id="run_blk_01")

    calls: List[str] = []
    _patch_cli_github(monkeypatch, calls, tmp_path, head_sha=head_sha)

    # 1. Explicit --publish WITHOUT --approve-digest -> BLOCKED and nonzero exit code
    blocked = runner.invoke(
        app,
        ["contribution-publish", str(repo), "--run-id", "run_blk_01", "--publish", "--format", "json"],
    )
    assert blocked.exit_code != 0
    blocked_data = json.loads(blocked.stdout)
    assert blocked_data["stage"] == "BLOCKED"
    plan_digest = blocked_data["plan"]["plan_digest"]
    assert "GIT_PUSH" not in calls

    # 2. Recover blocked pre-publication session with valid approval -> HANDOFF_READY
    recovered = runner.invoke(
        app,
        [
            "contribution-publish",
            str(repo),
            "--run-id",
            "run_blk_01",
            "--publish",
            "--approve-digest",
            plan_digest,
            "--format",
            "json",
        ],
    )
    assert recovered.exit_code == 0, recovered.output
    rec_data = json.loads(recovered.stdout)
    assert rec_data["stage"] == "HANDOFF_READY"
    assert rec_data["session_id"] == blocked_data["session_id"]
    assert calls.count("GIT_PUSH") == 1


def test_cwd_independent_config_and_safe_database_migration(tmp_path, monkeypatch):
    state_dir = tmp_path / "forge_home"
    state_dir.mkdir()
    (state_dir / ".env").write_text(
        "FORGE_LLM_PROVIDER=ollama\nFORGE_LLM_MODEL=qwen2.5:3b\nGROQ_API_KEY=gsk_secret_value_1234567890\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FORGE_STATE_DIR", str(state_dir))
    for var in ("FORGE_DB_PATH", "FORGE_LLM_PROVIDER", "FORGE_LLM_MODEL", "FORGE_ENV_FILE", "GROQ_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()

    monkeypatch.chdir(dir_a)
    s1 = get_settings()
    monkeypatch.chdir(dir_b)
    s2 = get_settings()

    assert s1.llm_provider == "ollama"
    assert s2.llm_provider == "ollama"
    assert s1.llm_model == "qwen2.5:3b"
    assert s1.db_path == (state_dir / "forge.sqlite3").resolve()
    assert s2.db_path == (state_dir / "forge.sqlite3").resolve()
    # Credentials must be redacted in sanitized dict
    assert s1.get_sanitized_dict()["groq_api_key"] == "[REDACTED]"

    # Explicit environment override must still win
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    assert get_settings().llm_provider == "fake"

    # Safe database migration retains source and refuses to overwrite existing destination
    legacy_db = dir_a / "forge.sqlite3"
    legacy_store = ForgeStore(db_path=legacy_db)
    legacy_store.create_run(target=str(dir_a), run_id="run_legacy_1")

    migrated = migrate_legacy_database(legacy_db, s1.db_path)
    assert migrated == s1.db_path
    assert legacy_db.exists()  # Source never deleted
    assert ForgeStore(db_path=migrated).get_run("run_legacy_1") is not None

    with pytest.raises(FileExistsError):
        migrate_legacy_database(legacy_db, s1.db_path)
