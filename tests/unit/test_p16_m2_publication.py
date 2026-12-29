"""Comprehensive unit, security, and restart-recovery tests for P16-M2."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
import subprocess
from typing import Any, Dict, List, Optional, Tuple

import httpx
import pytest

from forge.publication.contribution_orchestrator import (
    ContributionOrchestrator,
    ContributionStage,
)
from forge.publication.contribution_plan import (
    ContributionAuthorization,
    ScopedContributionPolicy,
    build_contribution_plan,
    validate_contribution_authorization,
)
from forge.publication.eligibility import (
    ContributionEligibilityArtifact,
    ContributionEligibilityService,
    EligibilityDecision,
)
from forge.publication.github_preflight import (
    ContributionPolicyReport,
    GitHubAuthInspector,
    GitHubAuthStatus,
    GitHubRepoIdentity,
    PolicyDecision,
    analyze_contribution_policy,
)
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.sandbox.adapter import Sandbox
from forge.sandbox.models import ExecutionStatus, SandboxRequest, SandboxResult
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import compute_content_manifest_digest
from forge.workflow.p15_repair import (
    P15CandidatePatchRecord,
    P15RegressionTestArtifact,
    P15RepairDossier,
    P15RepairStrategySummary,
)


class _PassingSandbox(Sandbox):
    def __init__(self, *, pass_check: bool = True) -> None:
        self.pass_check = pass_check

    def is_available(self) -> bool:
        return True

    def check_health(self):
        return True, "ok"

    def run(self, request: SandboxRequest) -> SandboxResult:
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.run_id,
            status=ExecutionStatus.SUCCEEDED if self.pass_check else ExecutionStatus.FAILED,
            exit_code=0 if self.pass_check else 1,
            stdout="1 passed in 0.01s" if self.pass_check else "1 failed in 0.01s",
            stderr="",
            duration_ms=5.0,
        )


def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("AI contributions are welcome.\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "app.py", "CONTRIBUTING.md"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", "https://github.com/upstream-org/demo.git"], cwd=repo, check=True, capture_output=True)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _fixtures(repo: Path, head_sha: str, store: ForgeStore) -> Tuple[P15RepairDossier, ContributionEligibilityArtifact]:
    store.create_run(target=str(repo), run_id="run_m2")
    finding = store.create_finding(run_id="run_m2", title="Fix add", description="add returns a+b+1")
    diff = "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a + b + 1\n+    return a + b\n"
    p_digest = compute_patch_digest(diff)
    test_code = "from app import add\ndef test_add():\n    assert add(1, 2) == 3\n"
    t_digest = hashlib.sha256(test_code.encode("utf-8")).hexdigest()
    dossier = P15RepairDossier(
        dossier_id="dos_m2",
        run_id="run_m2",
        finding_id=finding.finding_id,
        root_cause_report_id="rc_m2",
        repair_strategy=P15RepairStrategySummary(
            plan_id="plan_m2",
            strategy_id="strat_m2",
            title="Fix add off by one",
            description="Return a + b",
            approach="local_logic_correction",
            affected_files=["app.py"],
            affected_symbols=["add"],
            expected_behavior="add(1, 2) == 3",
        ),
        candidate_patch=P15CandidatePatchRecord(
            patch_id="patch_m2",
            patch_digest=p_digest,
            base_snapshot_digest="snap_m2",
            affected_files=["app.py"],
            unified_diff=diff,
            provenance="deterministic",
            reproduction_evidence_id="ev_m2",
            root_cause_report_id="rc_m2",
        ),
        patch_digest=p_digest,
        regression_test_artifacts=P15RegressionTestArtifact(
            test_file="tests/test_p15_regression_app.py",
            test_names=["test_add"],
            test_code=test_code,
            test_digest=t_digest,
        ),
        actual_verification_status="VERIFIED_FIXED",
        original_repository_integrity_ok=True,
    )
    elig = ContributionEligibilityArtifact(
        eligibility_id="elig_m2",
        run_id="run_m2",
        finding_id=finding.finding_id,
        decision=EligibilityDecision.ELIGIBLE_FOR_PREPARATION,
        account_login="contrib-user",
        repository_full_name="upstream-org/demo",
        target_revision=head_sha,
        patch_digest=p_digest,
        regression_test_digest=t_digest,
        dossier_id="dos_m2",
        auth_status=GitHubAuthStatus(authenticated=True, account_login="contrib-user", auth_source="explicit_token"),
        repo_identity=GitHubRepoIdentity(
            owner="upstream-org",
            repo="demo",
            full_name="upstream-org/demo",
            default_branch="main",
            head_sha=head_sha,
            target_branch_head_sha=head_sha,
            is_stale_against_target=False,
            visibility="public",
            accessible=True,
        ),
        policy_report=ContributionPolicyReport(decision=PolicyDecision.ALLOWED, ai_policy_status="allowed"),
    )
    return dossier, elig


def _auth_for(plan, *, revoked: bool = False, expired: bool = False, wrong_digest: bool = False, dco: bool = False) -> ContributionAuthorization:
    now = datetime.now(timezone.utc)
    exp = now - timedelta(minutes=5) if expired else now + timedelta(hours=2)
    return ContributionAuthorization(
        approval_id="cauth_1",
        plan_id=plan.plan_id,
        plan_digest=("0" * 64) if wrong_digest else plan.plan_digest,
        account_login=plan.account_login,
        upstream_full_name=plan.upstream_full_name,
        allowed_operations=set(plan.expected_operations),
        approver_identity="operator@local",
        expires_at=exp.isoformat(),
        operator_dco_certified=dco,
        revoked=revoked,
    )


def test_preflight_security_hardening(tmp_path: Path) -> None:
    # 1. Non-synthetic token rejected on MockTransport
    client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={})))
    with pytest.raises(ValueError, match="non-synthetic"):
        GitHubAuthInspector(token="ghp_real_token_1234567890", client=client, use_gh_cli=False)

    # 2. HTTP redirect rejected
    redir_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(302, headers={"Location": "https://evil.com"})))
    gh_redir = GitHubAuthInspector(token="ghp_test_123", client=redir_client, use_gh_cli=False)
    assert gh_redir.inspect_auth().authenticated is False

    # 3. Streaming response size cap (>2MB) rejected
    big_client = httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, content=b"x" * (2 * 1024 * 1024 + 10))))
    gh_big = GitHubAuthInspector(token="ghp_test_123", client=big_client, use_gh_cli=False)
    assert "maximum allowed size" in (gh_big.inspect_auth().error or "")

    # 4. Truncated policy file forces NEEDS_REVIEW
    repo = tmp_path / "trunc"
    repo.mkdir()
    (repo / "CONTRIBUTING.md").write_text("AI contributions are welcome.\n" + ("a" * 210_000), encoding="utf-8")
    pol = analyze_contribution_policy(repo)
    assert pol.decision == PolicyDecision.NEEDS_REVIEW
    assert pol.policy_truncation_or_read_error is True


def test_dry_run_and_authorization_rejections(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head = _init_repo(repo)
    store = ForgeStore(db_path=tmp_path / "f.sqlite3")
    dossier, elig = _fixtures(repo, head, store)
    plan = build_contribution_plan(eligibility=elig, dossier=dossier)

    orch = ContributionOrchestrator(store=store, sandbox=_PassingSandbox())
    dry_sess = orch.execute_plan(plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, dry_run=True)
    assert dry_sess.stage == ContributionStage.PREPARED
    assert dry_sess.pr_url is None

    # Expired, revoked, and mismatched approvals must block
    for bad_auth in (
        None,
        _auth_for(plan, expired=True),
        _auth_for(plan, revoked=True),
        _auth_for(plan, wrong_digest=True),
    ):
        sess = orch.execute_plan(
            plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, authorization=bad_auth, dry_run=False
        )
        assert sess.stage == ContributionStage.BLOCKED

    # DCO required without certification blocked
    dco_plan = plan.model_copy(update={"dco_required": True})
    from forge.publication.contribution_plan import compute_contribution_plan_digest

    dco_plan = dco_plan.model_copy(update={"plan_digest": compute_contribution_plan_digest(dco_plan)})
    ok, errs = validate_contribution_authorization(dco_plan, authorization=_auth_for(dco_plan, dco=False))
    assert not ok and any("DCO" in e for e in errs)


def test_full_mocked_publication_fork_reuse_branch_collision_and_no_merge(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head = _init_repo(repo)
    before = compute_content_manifest_digest(repo)
    store = ForgeStore(db_path=tmp_path / "f.sqlite3")
    dossier, elig = _fixtures(repo, head, store)
    plan = build_contribution_plan(eligibility=elig, dossier=dossier, create_issue=True)
    auth = _auth_for(plan)

    calls: List[Tuple[str, str]] = []
    commit_holder: Dict[str, str] = {}

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append((req.method, req.url.path))
        p = req.url.path
        if p == "/user":
            return httpx.Response(200, json={"login": "contrib-user"})
        if p == "/repos/upstream-org/demo":
            return httpx.Response(200, json={"id": 1, "fork": False, "visibility": "public", "default_branch": "main", "archived": False, "disabled": False})
        if p == "/repos/contrib-user/demo":
            return httpx.Response(200, json={"id": 2, "fork": True, "visibility": "public", "parent": {"full_name": "upstream-org/demo"}, "permissions": {"push": True}, "html_url": "https://github.com/contrib-user/demo"})
        if p == f"/repos/contrib-user/demo/git/ref/heads/{plan.branch_name}":
            if commit_holder.get("pushed"):
                return httpx.Response(200, json={"object": {"sha": commit_holder["sha"]}})
            return httpx.Response(200, json={"object": {"sha": "existing_collision"}})
        if p == f"/repos/contrib-user/demo/git/ref/heads/{plan.branch_name}-2":
            if commit_holder.get("pushed"):
                return httpx.Response(200, json={"object": {"sha": commit_holder["sha"]}})
            return httpx.Response(404, json={"message": "Not Found"})
        if p == "/repos/upstream-org/demo/issues" and req.method == "GET":
            return httpx.Response(200, json=[])
        if p == "/search/issues":
            return httpx.Response(200, json={"items": []})
        if p == "/repos/upstream-org/demo/issues" and req.method == "POST":
            return httpx.Response(201, json={"number": 42, "html_url": "https://github.com/upstream-org/demo/issues/42"})
        if p == "/repos/upstream-org/demo/commits/main":
            return httpx.Response(200, json={"sha": head})
        if p == "/repos/upstream-org/demo/pulls" and req.method == "POST":
            return httpx.Response(201, json={"number": 99, "html_url": "https://github.com/upstream-org/demo/pull/99", "head": {"sha": commit_holder["sha"]}})
        return httpx.Response(404, json={"message": "Not Found"})

    gh = GitHubAuthInspector(
        token="ghp_test_token_123456",
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        use_gh_cli=False,
    )
    orch = ContributionOrchestrator(store=store, inspector=gh, sandbox=_PassingSandbox())

    def fake_push(ws_dir, sess):
        commit_holder["sha"] = sess.commit_sha
        commit_holder["pushed"] = "1"
        return sess.commit_sha

    sess = orch.execute_plan(
        plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, authorization=auth, dry_run=False, push_transport_override=fake_push
    )
    assert sess.stage == ContributionStage.HANDOFF_READY, sess.errors
    assert sess.branch_name == f"{plan.branch_name}-2"
    assert sess.issue_number == 42
    assert sess.pr_number == 99
    assert sess.pr_url == "https://github.com/upstream-org/demo/pull/99"
    # Never merge target PR
    assert not any(path.endswith("/merge") for _, path in calls)
    # Original repo completely unchanged
    assert compute_content_manifest_digest(repo) == before

    # Restart recovery: resuming completed session must NOT create duplicate issue/PR
    post_count_before = sum(1 for m, _ in calls if m == "POST")
    loaded = orch.load_session(plan.run_id)
    assert loaded is not None
    resumed = orch.execute_plan(
        plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, authorization=auth, dry_run=False, existing_session=loaded
    )
    assert resumed.pr_number == 99
    assert sum(1 for m, _ in calls if m == "POST") == post_count_before


def test_wrong_fork_parent_and_failed_final_verification_block(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    head = _init_repo(repo)
    store = ForgeStore(db_path=tmp_path / "f.sqlite3")
    dossier, elig = _fixtures(repo, head, store)
    plan = build_contribution_plan(eligibility=elig, dossier=dossier)
    auth = _auth_for(plan)

    # Wrong fork parent -> BLOCKED
    bad_fork_gh = GitHubAuthInspector(
        token="ghp_test_123",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda req: (
                    httpx.Response(200, json={"login": "contrib-user"}) if req.url.path == "/user"
                    else httpx.Response(200, json={"id": 1, "fork": False, "visibility": "public"}) if req.url.path == "/repos/upstream-org/demo"
                    else httpx.Response(200, json={"id": 2, "fork": True, "visibility": "public", "parent": {"full_name": "other-org/demo"}})
                )
            )
        ),
        use_gh_cli=False,
    )
    s1 = ContributionOrchestrator(store=store, inspector=bad_fork_gh, sandbox=_PassingSandbox()).execute_plan(
        plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, authorization=auth, dry_run=False
    )
    assert s1.stage == ContributionStage.BLOCKED
    assert any("parent" in e.lower() for e in s1.errors), s1.errors

    # Failed final verification -> BLOCKED before commit/push
    ok_gh = GitHubAuthInspector(
        token="ghp_test_123",
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda req: (
                    httpx.Response(200, json={"login": "contrib-user"}) if req.url.path == "/user"
                    else httpx.Response(200, json={"id": 1, "fork": False, "visibility": "public"}) if req.url.path == "/repos/upstream-org/demo"
                    else httpx.Response(200, json={"id": 2, "fork": True, "visibility": "public", "parent": {"full_name": "upstream-org/demo"}, "permissions": {"push": True}}) if req.url.path == "/repos/contrib-user/demo"
                    else httpx.Response(404, json={})
                )
            )
        ),
        use_gh_cli=False,
    )
    s2 = ContributionOrchestrator(store=store, inspector=ok_gh, sandbox=_PassingSandbox(pass_check=False)).execute_plan(
        plan=plan, dossier=dossier, eligibility=elig, repo_root=repo, authorization=auth, dry_run=False
    )
    assert s2.stage == ContributionStage.BLOCKED
    assert s2.commit_sha is None
    assert s2.pr_url is None
