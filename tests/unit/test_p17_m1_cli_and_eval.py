"""Unit and installed-CLI acceptance tests for FORGE P17-M1."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from forge.workflow.p14_selection import compute_content_manifest_digest


def _forge_bin() -> str:
    candidate = Path(__file__).resolve().parents[2] / ".venv" / "bin" / "forge"
    return str(candidate) if candidate.exists() else "forge"


def _init_git_repo(repo: Path, *, remote_url: str = "https://github.com/octocat/demo.git") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("AI contributions are allowed.\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", remote_url], cwd=repo, check=True, capture_output=True)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def test_installed_cli_paths_detached_offline_and_invalid_model(tmp_path: Path) -> None:
    forge = _forge_bin()
    env = dict(os.environ)
    env["FORGE_DB_PATH"] = str(tmp_path / "forge.sqlite3")

    # 1. Path with spaces + absolute path + static-only JSON
    spaced = tmp_path / "repo with spaces"
    head = _init_git_repo(spaced)
    before_dig = compute_content_manifest_digest(spaced)
    p1 = subprocess.run(
        [forge, str(spaced), "--no-llm", "--json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p1.returncode == 0, p1.stderr
    data1 = json.loads(p1.stdout)
    assert data1.get("status") in {"completed", "ok", "no_findings"} or "repository" in data1 or "findings" in data1
    assert compute_content_manifest_digest(spaced) == before_dig

    # 2. Relative path + local-only
    p2 = subprocess.run(
        [forge, spaced.name, "--no-llm", "--local-only", "--json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p2.returncode == 0, p2.stderr

    # 3. Detached historical commit
    (spaced / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=spaced, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "second"], cwd=spaced, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "--detach", head], cwd=spaced, check=True, capture_output=True)
    p3 = subprocess.run(
        [forge, "contribution-preflight", str(spaced), "--local-only", "--format", "json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p3.returncode == 0, p3.stderr
    pre = json.loads(p3.stdout)
    assert pre["repository_identity"]["is_detached_head"] is True

    # 4. Unavailable local model fails closed
    p4 = subprocess.run(
        [forge, str(spaced), "--provider", "ollama", "--model", "nonexistent-model-xyz", "--local-only"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert (
        p4.returncode != 0
        or "Model-backed analysis failed" in p4.stderr
        or "no usable model output" in p4.stdout
    )

    # 5. Invalid run_id on contribution-monitor fails closed
    p5 = subprocess.run(
        [forge, "contribution-monitor", str(spaced), "--run-id", "run_does_not_exist", "--static-only"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p5.returncode != 0


def test_p15_repair_budget_rejects_unknown_fields() -> None:
    from pydantic import ValidationError
    from forge.workflow.p15_orchestrator import P15RepairBudgetConfig

    with pytest.raises(ValidationError):
        P15RepairBudgetConfig(request_timeout_seconds=10)  # type: ignore[call-arg]


def test_comprehensive_plan_batching_and_baseline_cache_hit(tmp_path: Path) -> None:
    import hashlib
    from types import SimpleNamespace
    from forge.repair_verification.schemas import (
        CheckExecutionResult,
        CheckOutcome,
        SelectedCheck,
        TestScopeCategory,
        VerificationPolicy,
    )
    from forge.workflow.p15_orchestrator import build_comprehensive_verification_plan
    from forge.workflow.p15_repair import (
        P15CandidatePatchRecord,
        P15RegressionTestArtifact,
        P15RepairService,
    )

    repo = _init_git_repo(tmp_path / "repo")
    assert repo
    repo_root = tmp_path / "repo"
    (repo_root / "tests").mkdir(exist_ok=True)
    for i in range(130):
        (repo_root / "tests" / f"test_batch_{i:03d}.py").write_text(
            f"from app import add\ndef test_item_{i}():\n    assert add(1, 2) == 3\n",
            encoding="utf-8",
        )

    reg_code = "from app import add\ndef test_reg():\n    assert add(1, 2) == 3\n"
    reg_digest = hashlib.sha256(reg_code.encode("utf-8")).hexdigest()
    reg_artifact = P15RegressionTestArtifact(
        test_file="tests/test_reg.py",
        test_names=["test_reg"],
        test_code=reg_code,
        test_digest=reg_digest,
    )
    snapshot_digest = compute_content_manifest_digest(repo_root)
    handoff = SimpleNamespace(
        run_id="run_1",
        finding_id="f_1",
        repo_snapshot_digest=snapshot_digest,
        affected_files=["app.py"],
        repro_plan_id="plan_1",
        repro_attempt_id="att_1",
        repro_evidence_id="ev_1",
        root_cause_report_id="rc_1",
    )

    plan = build_comprehensive_verification_plan(
        handoff,  # type: ignore[arg-type]
        reg_artifact,
        repo_root,
        VerificationPolicy(),
    )
    existing_checks = [c for c in plan.selected_checks if c.check_id.startswith("targeted_batch_")]
    assert len(existing_checks) == 2  # 130 tests batched into 120 + 10

    class _StubSandbox:
        def __init__(self) -> None:
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def check_health(self) -> tuple[bool, str]:
            return True, "ok"

        def run(self, req: object) -> object:
            from forge.sandbox.models import ExecutionStatus, SandboxResult

            self.calls += 1
            return SandboxResult(
                request_id=getattr(req, "request_id", "req_1"),
                run_id=getattr(req, "run_id", "run_1"),
                status=ExecutionStatus.SUCCEEDED if hasattr(ExecutionStatus, "SUCCEEDED") else ExecutionStatus.COMPLETED,
                exit_code=0,
                stdout="1 passed in 0.01s\n",
                stderr="",
                duration_ms=10.0,
                timed_out=False,
            )

    sandbox = _StubSandbox()
    service = P15RepairService(sandbox=sandbox)  # type: ignore[arg-type]

    diff_text = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n"
        "-    return a + b\n"
        "+    return a + b + 0\n"
    )
    patch_digest = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
    plan_result = SimpleNamespace(
        plan_id="rp_1",
        selected_strategy="minimal",
        plan=SimpleNamespace(command=SimpleNamespace(args=["tests/test_reg.py::test_reg"])),
    )
    root_cause = SimpleNamespace(
        report_id="rc_1",
        status="confirmed",
        affected_files=["app.py"],
        summary="off by zero",
        causal_mechanism="return value",
        expected_behavior="add(1, 2) == 3",
        reproduction_evidence_id="ev_1",
        evidence_ids=["ev_1"],
    )
    from forge.repair_planning.schemas import RepairPlanStatus
    repair_plan = SimpleNamespace(
        plan_id="rp_1",
        status=RepairPlanStatus.ACTIONABLE,
        selected_strategy_id="strat_1",
        strategy_name="minimal",
        affected_files=["app.py"],
        affected_symbols=[],
        required_changes=[],
        candidate_strategies=[],
        rollback_plan=None,
        strategy_candidates=[],
        selected_strategy_rationale="minimal fix",
        summary="minimal fix",
        risk_assessment=None,
        steps=[],
    )
    candidate_patch = SimpleNamespace(
        patch_id="pat_1",
        unified_diff=diff_text,
        affected_files=["app.py"],
        digest=patch_digest,
        patch_digest=patch_digest,
    )
    patch_record = P15CandidatePatchRecord(
        patch_id="pat_1",
        patch_digest=patch_digest,
        base_snapshot_digest=snapshot_digest,
        affected_files=["app.py"],
        unified_diff=diff_text,
        provenance="genuine_model",
        reproduction_evidence_id="ev_1",
        root_cause_report_id="rc_1",
    )
    custom_check = SelectedCheck(
        check_id="regression_test",
        category=TestScopeCategory.REGRESSION,
        command=["pytest", "tests/test_reg.py::test_reg"],
        target_files=["app.py"],
        is_required=True,
        rationale="regression test",
    )
    cache_key = hashlib.sha256(
        json.dumps([c.command for c in [custom_check]] + [reg_digest], sort_keys=True).encode("utf-8")
    ).hexdigest()
    # Populate cache for any key lookup by checking what verify_candidate_repair builds, or pass a pre-warmed dict
    baseline_cache: dict[str, list[CheckExecutionResult]] = {}
    # First call warms baseline_cache
    dossier1 = service.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[custom_check],
        baseline_cache=baseline_cache,
    )
    assert dossier1.before_and_after_results.baseline_docker_invocations == 1
    assert dossier1.before_and_after_results.patched_docker_invocations == 1
    assert len(baseline_cache) == 1

    # Second call with same baseline_cache hits cache -> 0 baseline docker invocations
    dossier2 = service.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[custom_check],
        baseline_cache=baseline_cache,
    )
    assert dossier2.before_and_after_results.baseline_docker_invocations == 0
    assert dossier2.before_and_after_results.patched_docker_invocations == 1


def test_validate_benchmark_dataset_rejects_invalid_oracle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from forge.benchmarks import p17_real_world_eval as eval_mod

    spec = eval_mod.REAL_WORLD_DEFECTS[0]
    monkeypatch.setattr(
        eval_mod,
        "_checkout_isolated_copy",
        lambda src, dst, sha: (dst / "tests").mkdir(parents=True, exist_ok=True),
    )
    monkeypatch.setattr(
        eval_mod,
        "_run_in_docker",
        lambda workspace, image, cmd, timeout_seconds=180: {"exit_code": 0, "stdout": "ok", "stderr": ""},
    )

    with pytest.raises(ValueError, match="Benchmark oracle validation failed"):
        eval_mod.validate_benchmark_dataset(tmp_path, defects=[spec])


def test_model_backed_lifecycle_provider_empty_diff_and_pr_head_context(tmp_path: Path) -> None:
    import base64
    from types import SimpleNamespace
    from forge.publication.lifecycle_orchestrator import ModelBackedLifecycleProvider

    repo_root = _init_git_repo(tmp_path / "repo")
    assert repo_root
    encoded = base64.b64encode(b"def calc(x):\n    return x * 2\n").decode("ascii")

    class _FakeInspector:
        def _request_get(self, path: str, params: dict | None = None) -> object:
            assert path == "/repos/alice/demo/contents/app.py"
            assert params == {"ref": "headsha123"}
            return SimpleNamespace(status_code=200, json=lambda: {"content": encoded})

    class _FakeProvider:
        def generate(self, req: object) -> object:
            return SimpleNamespace(
                text=json.dumps({
                    "unified_diff": "",
                    "commit_message": "test: add regression test for calc",
                    "extra_test_file": "tests/test_p17_calc.py",
                    "extra_test_code": "def test_calc():\n    assert True\n",
                    "summary": "Added regression test only",
                })
            )

    adapter = ModelBackedLifecycleProvider(
        provider=_FakeProvider(),  # type: ignore[arg-type]
        provider_name="gemini",
        model_name="gemini-flash-lite-latest",
        repo_root=tmp_path / "repo",
        allowed_files={"app.py"},
        inspector=_FakeInspector(),  # type: ignore[arg-type]
    )
    session = SimpleNamespace(
        fork_owner="alice",
        fork_repo="demo",
        current_head_sha="headsha123",
    )
    ctx = adapter._read_bounded_context(session)  # type: ignore[arg-type]
    assert "return x * 2" in ctx

    cand = adapter._invoke("Add a test for calc.")
    assert cand is not None
    assert cand.unified_diff == ""
    assert cand.extra_test_file == "tests/test_p17_calc.py"
    assert cand.provenance == "model:gemini:gemini-flash-lite-latest"
