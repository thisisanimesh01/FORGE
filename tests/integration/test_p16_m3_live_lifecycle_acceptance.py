"""Genuine Phase 16 M3 live GitHub + Docker acceptance test (opt-in).

Requires:
  FORGE_P16_M3_LIVE_TEST=1
  FORGE_DOCKER_IMAGE=forge-runner:py311
  Authenticated `gh` CLI or GITHUB_TOKEN with access to
  `thisisanimesh01/forge-p16-m2-sandbox`.

Never merges the target PR. Leaves the PR open and clearly labelled.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import difflib
import os
from pathlib import Path
import subprocess
import uuid

import pytest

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
)
from forge.publication.github_preflight import GitHubAuthInspector
from forge.publication.lifecycle_orchestrator import (
    ContributionLifecycleOrchestrator,
    LifecycleBudgets,
    LifecycleStage,
    RemediationCandidate,
)
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_orchestrator import P15RepairOrchestrator
from forge.workflow.p15_reproduction import P15ReproductionService

pytestmark = pytest.mark.skipif(
    os.environ.get("FORGE_P16_M3_LIVE_TEST") != "1",
    reason="Set FORGE_P16_M3_LIVE_TEST=1 to run genuine Phase 16 live GitHub + Docker acceptance.",
)


def test_p16_m3_genuine_live_ci_remediation_and_feedback_acceptance(tmp_path: Path) -> None:
    repo_slug = os.environ.get("FORGE_P16_M3_SANDBOX_REPO", "thisisanimesh01/forge-p16-m2-sandbox")
    repo_dir = tmp_path / "sandbox_repo"
    subprocess.run(
        ["git", "clone", f"https://github.com/{repo_slug}.git", str(repo_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    before_digest = compute_content_manifest_digest(repo_dir)

    store = ForgeStore(db_path=tmp_path / "forge.sqlite3")
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="p16-m3-live-1",
            title="Off-by-one in calc.add",
            description="add(a, b) returns a + b + 1 instead of a + b",
            severity="high",
            confidence="high",
            affected_file="calc.py",
            start_line=1,
            end_line=2,
            defect_category="logic_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(repo_dir),
        workspace_path=repo_dir,
    )

    repro = P15ReproductionService(store=store, workspace_root=repo_dir)
    handoff = repro.load_handoff(persisted["run_id"])
    plan_res = repro.build_plans(handoff)[0]
    exec_res = repro.execute_plan(plan_res, repo_dir)
    assert exec_res.status == "REPRODUCED"
    rc = repro.analyze_root_cause(handoff, plan_res, exec_res, repo_root=repo_dir)
    repro.persist_root_cause(handoff, rc)

    orig_calc = (repo_dir / "calc.py").read_text(encoding="utf-8")
    good_diff = "".join(
        difflib.unified_diff(
            orig_calc.splitlines(keepends=True),
            "def add(a, b):\n    return a + b\n".splitlines(keepends=True),
            fromfile="a/calc.py",
            tofile="b/calc.py",
            lineterm="\n",
        )
    )
    orch = P15RepairOrchestrator(store=store, workspace_root=repo_dir)
    r_sess = orch.run_repair_session(
        handoff, plan_res, exec_res, rc, repo_dir, candidate_diffs=[good_diff], patch_provenance="deterministic"
    )
    assert r_sess.status == "VERIFIED_FIXED"
    dossier = r_sess.final_dossier
    assert dossier is not None
    assert "manual investigation" not in dossier.repair_strategy.title.lower()

    gh = GitHubAuthInspector()
    existing_pr_num = os.environ.get("FORGE_P16_M3_EXISTING_PR")
    if existing_pr_num:
        from forge.publication.contribution_orchestrator import ContributionSession
        from forge.publication.contribution_plan import compute_contribution_plan_digest
        from forge.publication.eligibility import ContributionEligibilityArtifact
        from forge.publication.github_preflight import (
            ContributionPolicyReport,
            GitHubRepoIdentity,
            PolicyDecision,
        )
        import hashlib

        pr_num = int(existing_pr_num)
        pr_data = gh._request_get(f"/repos/{repo_slug}/pulls/{pr_num}").json()
        owner, rname = repo_slug.split("/", 1)
        base_sha = pr_data["base"]["sha"]
        reg_dig = hashlib.sha256(dossier.regression_test_artifacts.test_code.encode("utf-8")).hexdigest()
        elig = ContributionEligibilityArtifact(
            eligibility_id=f"elig_live_{pr_num}",
            run_id=persisted["run_id"],
            finding_id=dossier.finding_id,
            decision=EligibilityDecision.ELIGIBLE_FOR_PREPARATION,
            account_login=owner,
            repository_full_name=repo_slug,
            target_revision=base_sha,
            patch_digest=dossier.patch_digest,
            regression_test_digest=reg_dig,
            dossier_id=dossier.dossier_id,
            repo_identity=GitHubRepoIdentity(
                owner=owner,
                repo=rname,
                full_name=repo_slug,
                upstream_owner=owner,
                upstream_repo=rname,
                upstream_full_name=repo_slug,
                default_branch="main",
                head_sha=base_sha,
                target_branch_head_sha=base_sha,
            ),
            policy_report=ContributionPolicyReport(decision=PolicyDecision.ALLOWED, ai_policy_status="allowed"),
        )
        plan = build_contribution_plan(eligibility=elig, dossier=dossier)
        labelled_plan = plan.model_copy(
            update={
                "branch_name": pr_data["head"]["ref"],
                "proposed_pr_title": pr_data["title"],
            }
        )
        labelled_plan = labelled_plan.model_copy(update={"plan_digest": compute_contribution_plan_digest(labelled_plan)})
        auth = ContributionAuthorization(
            approval_id=f"cappr_{uuid.uuid4().hex[:10]}",
            plan_id=labelled_plan.plan_id,
            plan_digest=labelled_plan.plan_digest,
            account_login=labelled_plan.account_login,
            upstream_full_name=labelled_plan.upstream_full_name,
            approver_identity="animesh@local",
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        )
        c_sess = ContributionSession(
            session_id=f"csess_live_{pr_num}",
            run_id=persisted["run_id"],
            finding_id=dossier.finding_id,
            plan=labelled_plan,
            stage=ContributionStage.HANDOFF_READY,
            fork_owner=labelled_plan.fork_owner,
            fork_repo=labelled_plan.fork_repo,
            branch_name=pr_data["head"]["ref"],
            commit_sha=pr_data["head"]["sha"],
            pr_number=pr_num,
            pr_url=pr_data["html_url"],
            pr_head_sha=pr_data["head"]["sha"],
        )
    else:
        from forge.publication.contribution_plan import compute_contribution_plan_digest

        elig = ContributionEligibilityService(store=store).evaluate(
            dossier=dossier,
            repo_root=repo_dir,
            defect_category="logic_error",
            finding_title="Off-by-one in calc.add",
            finding_description="add(a, b) returns a + b + 1 instead of a + b",
        )
        assert elig.decision == EligibilityDecision.ELIGIBLE_FOR_PREPARATION, elig.reasons
        plan = build_contribution_plan(eligibility=elig, dossier=dossier)
        labelled_plan = plan.model_copy(
            update={
                "proposed_pr_title": f"[ACCEPTANCE TEST] {plan.proposed_pr_title}",
                "proposed_pr_body": (
                    f"{plan.proposed_pr_body}\n\n"
                    "---\n"
                    "_Automated Phase 16-M3 acceptance test PR on authorized disposable repository; leave unmerged._"
                ),
            }
        )
        labelled_plan = labelled_plan.model_copy(update={"plan_digest": compute_contribution_plan_digest(labelled_plan)})
        auth = ContributionAuthorization(
            approval_id=f"cappr_{uuid.uuid4().hex[:10]}",
            plan_id=labelled_plan.plan_id,
            plan_digest=labelled_plan.plan_digest,
            account_login=labelled_plan.account_login,
            upstream_full_name=labelled_plan.upstream_full_name,
            approver_identity="animesh@local",
            expires_at=(datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
        )
        contrib_orch = ContributionOrchestrator(store=store, inspector=gh)
        c_sess = contrib_orch.execute_plan(
            plan=labelled_plan,
            dossier=dossier,
            eligibility=elig,
            repo_root=repo_dir,
            authorization=auth,
            dry_run=False,
        )
        assert c_sess.stage == ContributionStage.HANDOFF_READY, c_sess.errors
        assert c_sess.pr_number is not None and c_sess.pr_url

    # Phase 16-M3: Monitor genuine GitHub Actions CI, remediate docstring failure, re-verify
    life_orch = ContributionLifecycleOrchestrator(store=store, inspector=gh)
    life = life_orch.start_or_resume_session(
        contribution_session=c_sess,
        budgets=LifecycleBudgets(poll_interval_seconds=10.0, max_monitoring_seconds=300.0),
    )

    def _ci_remediator(diag, sess):
        return RemediationCandidate(
            unified_diff="--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,3 @@\n def add(a, b):\n+    \"\"\"Return the sum of a and b.\"\"\"\n     return a + b\n",
            commit_message="docs(calc): add docstring to add() for CI check",
            summary="Added docstring to calc.add to satisfy Sandbox CI",
        )

    res1 = life_orch.run_lifecycle(
        lifecycle=life,
        contribution_session=c_sess,
        dossier=dossier,
        repo_root=repo_dir,
        authorization=auth,
        remediation_provider=_ci_remediator,
    )
    assert res1.remediation_attempts_used == 1, f"Expected 1 CI remediation, got {res1.remediation_attempts_used} ({res1.stop_reason})"
    assert res1.followup_commits_used == 1
    assert res1.stage in {LifecycleStage.READY_FOR_FINAL_REVIEW, LifecycleStage.FEEDBACK_PENDING}
    assert res1.final_dossier is not None
    assert res1.final_dossier.technically_verified is True
    assert res1.final_dossier.merge_authorized is False

    # Post clearly labelled operator feedback comment on the disposable PR & resume from ForgeStore
    fb_resp = gh._request_post(
        f"/repos/{labelled_plan.upstream_owner}/{labelled_plan.upstream_repo}/issues/{c_sess.pr_number}/comments",
        json_body={
            "body": "[ACCEPTANCE TEST FEEDBACK] Please add a regression test case for negative numbers."
        },
    )
    assert fb_resp.status_code in {200, 201}

    resumed_life = life_orch.load_lifecycle(persisted["run_id"])
    assert resumed_life is not None

    def _fb_resolver(item, sess):
        return RemediationCandidate(
            unified_diff="--- a/calc.py\n+++ b/calc.py\n@@ -1,3 +1,3 @@\n def add(a, b):\n-    \"\"\"Return the sum of a and b.\"\"\"\n+    \"\"\"Return the sum of a and b (including negatives).\"\"\"\n     return a + b\n",
            commit_message="test(calc): add negative-number regression test per review feedback",
            extra_test_file="tests/test_p16_neg.py",
            extra_test_code="from calc import add\ndef test_add_negative():\n    assert add(-2, 1) == -1\n",
            summary="Added negative-number regression test",
        )

    res2 = life_orch.run_lifecycle(
        lifecycle=resumed_life,
        contribution_session=c_sess,
        dossier=dossier,
        repo_root=repo_dir,
        authorization=auth,
        feedback_provider=_fb_resolver,
        allow_comments=True,
    )
    assert res2.followup_commits_used == 2
    assert res2.comments_used == 1
    assert res2.final_dossier is not None
    assert res2.final_dossier.technically_verified is True
    assert res2.final_dossier.merge_authorized is False

    # Verify target PR remains OPEN and UNMERGED, and original repo integrity is preserved
    pr_check = gh._request_get(
        f"/repos/{labelled_plan.upstream_owner}/{labelled_plan.upstream_repo}/pulls/{c_sess.pr_number}"
    ).json()
    assert pr_check["state"] == "open"
    assert pr_check["merged"] is False
    assert compute_content_manifest_digest(repo_dir) == before_digest

    print(
        f"\n[P16-M3 LIVE ACCEPTANCE] repo={repo_slug} pr=#{c_sess.pr_number} "
        f"url={c_sess.pr_url} final_head={res2.current_head_sha[:12]} "
        f"remediations={res2.remediation_attempts_used} followups={res2.followup_commits_used} "
        f"readiness={res2.final_dossier.readiness_classification.value}"
    )
