"""Opt-in genuine end-to-end P16-M2 GitHub publication acceptance test.

Uses an explicitly authorized disposable test repository
(thisisanimesh01/forge-p16-m2-sandbox) and genuine Docker verification.
Leaves the created test PR unmerged and clearly labelled.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import difflib
import os
from pathlib import Path
import subprocess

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
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_orchestrator import P15RepairOrchestrator
from forge.workflow.p15_reproduction import P15ReproductionService


pytestmark = pytest.mark.skipif(
    not os.environ.get("FORGE_P16_M2_LIVE_TEST"),
    reason="Set FORGE_P16_M2_LIVE_TEST=1 to run genuine live GitHub publication acceptance.",
)


def test_p16_m2_genuine_live_github_publication_acceptance(tmp_path: Path) -> None:
    repo_slug = os.environ.get("FORGE_P16_M2_SANDBOX_REPO", "thisisanimesh01/forge-p16-m2-sandbox")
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
            finding_id="p16-m2-live-1",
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

    elig_svc = ContributionEligibilityService(store=store)
    elig = elig_svc.evaluate(
        dossier=dossier,
        repo_root=repo_dir,
        defect_category="logic_error",
        finding_title="Off-by-one in calc.add",
        finding_description="add(a, b) returns a + b + 1 instead of a + b",
    )
    assert elig.decision == EligibilityDecision.ELIGIBLE_FOR_PREPARATION, elig.reasons
    elig_svc.persist_eligibility(elig)

    c_plan = build_contribution_plan(eligibility=elig, dossier=dossier, draft_pr=False)
    c_plan = c_plan.model_copy(
        update={"proposed_pr_title": f"[ACCEPTANCE TEST] {c_plan.proposed_pr_title}"}
    )
    from forge.publication.contribution_plan import compute_contribution_plan_digest

    c_plan = c_plan.model_copy(update={"plan_digest": compute_contribution_plan_digest(c_plan)})
    auth = ContributionAuthorization(
        approval_id="cauth_live_acceptance",
        plan_id=c_plan.plan_id,
        plan_digest=c_plan.plan_digest,
        account_login=c_plan.account_login,
        upstream_full_name=c_plan.upstream_full_name,
        allowed_operations=set(c_plan.expected_operations),
        approver_identity="thisisanimesh01",
        expires_at=(datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    )

    pub_orch = ContributionOrchestrator(store=store)
    pub_sess = pub_orch.execute_plan(
        plan=c_plan,
        dossier=dossier,
        eligibility=elig,
        repo_root=repo_dir,
        authorization=auth,
        dry_run=False,
    )
    assert pub_sess.stage == ContributionStage.HANDOFF_READY, pub_sess.errors
    assert pub_sess.pr_url is not None
    assert pub_sess.commit_sha is not None
    assert pub_sess.pushed_remote_sha == pub_sess.commit_sha
    assert compute_content_manifest_digest(repo_dir) == before_digest
    print(
        f"\n[P16-M2 LIVE ACCEPTANCE] repo={repo_slug} branch={pub_sess.branch_name} "
        f"commit={pub_sess.commit_sha[:12]} pr=#{pub_sess.pr_number} url={pub_sess.pr_url}"
    )
