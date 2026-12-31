"""Focused tests for final interactive workflow integration (Issue #71)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.publication.contribution_plan import build_contribution_plan
from forge.publication.eligibility import ContributionEligibilityArtifact, EligibilityDecision
from forge.publication.github_preflight import (
    ContributionPolicyReport,
    GitHubRepoIdentity,
    PolicyDecision,
)
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.causality.schemas import CausalStatus, RootCauseReport
from forge.diagnosis.schemas import DefectCategory
from forge.schemas import FindingConfidence
from forge.repair_planning.strategies import RepairStrategyGenerator
from forge.workflow.p14_selection import compute_content_manifest_digest
from forge.workflow.p15_repair import (
    P15BeforeAfterVerification,
    P15CandidatePatchRecord,
    P15CheckOutcomeRecord,
    P15RegressionTestArtifact,
    P15RepairDossier,
    P15RepairStrategySummary,
)

runner = CliRunner()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_syntax_defect_strategy_and_pr_description_are_accurate(tmp_path):
    rc = RootCauseReport(
        report_id="rc_syn_01",
        run_id="run_syn_01",
        status=CausalStatus.PROVEN,
        confidence=FindingConfidence.HIGH,
        confidence_score=0.9,
    )
    gen = RepairStrategyGenerator(workspace_path=tmp_path)
    strategies = gen.generate_strategies(
        root_cause_report=rc,
        diagnosis=None,
        file_path="calculator.py",
        failing_symbol="add",
        error_message="SyntaxError: '(' was never closed",
    )
    assert strategies
    top = strategies[0]
    assert "syntax error" in top.title.lower()
    assert "internal calculations" not in top.description.lower()

    diff = "--- a/calculator.py\n+++ b/calculator.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return (a + b\n+    return (a + b)\n"
    p_digest = compute_patch_digest(diff)
    test_code = "import pathlib\ndef test_compiles():\n    compile(pathlib.Path('calculator.py').read_text(), 'calculator.py', 'exec')\n"
    t_digest = hashlib.sha256(test_code.encode("utf-8")).hexdigest()

    dossier = P15RepairDossier(
        dossier_id="dos_syn_01",
        run_id="run_syn_01",
        finding_id="find_syn_01",
        root_cause_report_id="rc_syn_01",
        repair_strategy=P15RepairStrategySummary(
            plan_id="plan_syn_01",
            strategy_id=top.strategy_id,
            title=top.title,
            description=top.description,
            approach=top.approach.value,
            affected_files=["calculator.py"],
            affected_symbols=["add"],
            expected_behavior="Fails at compile check before fix",
        ),
        candidate_patch=P15CandidatePatchRecord(
            patch_id="pat_syn_01",
            patch_digest=p_digest,
            base_snapshot_digest="snap_01",
            affected_files=["calculator.py"],
            unified_diff=diff,
            provenance="deterministic",
            reproduction_evidence_id="ev_1",
            root_cause_report_id="rc_syn_01",
        ),
        patch_digest=p_digest,
        regression_test_artifacts=P15RegressionTestArtifact(
            test_file="tests/test_p15_regression_calculator.py",
            test_names=["test_compiles"],
            test_code=test_code,
            test_digest=t_digest,
        ),
        actual_verification_status="VERIFIED_FIXED",
    )
    elig = ContributionEligibilityArtifact(
        eligibility_id="elig_syn_01",
        run_id="run_syn_01",
        finding_id="find_syn_01",
        decision=EligibilityDecision.ELIGIBLE_FOR_PREPARATION,
        account_login="dev-user",
        repository_full_name="dev-user/calc",
        target_revision="a" * 40,
        patch_digest=p_digest,
        regression_test_digest=t_digest,
        dossier_id="dos_syn_01",
        repo_identity=GitHubRepoIdentity(
            remote_name="origin",
            remote_url="https://github.com/dev-user/calc.git",
            host="github.com",
            owner="dev-user",
            repo="calc",
            full_name="dev-user/calc",
            upstream_owner="dev-user",
            upstream_repo="calc",
            upstream_full_name="dev-user/calc",
            default_branch="main",
            head_sha="a" * 40,
            target_branch_head_sha="a" * 40,
        ),
        policy_report=ContributionPolicyReport(
            decision=PolicyDecision.ALLOWED,
            ai_policy_status="allowed",
        ),
    )
    plan = build_contribution_plan(eligibility=elig, dossier=dossier)
    assert "syntax" in plan.proposed_pr_title.lower()
    assert "internal calculations" not in plan.proposed_pr_body.lower()
    assert "parse and compile without SyntaxError" in plan.proposed_pr_body


def _setup_simulated_cli_pipeline(monkeypatch, *, dco_required: bool = False):
    dry_run_calls = []
    live_calls = []

    class _FakeReproService:
        def __init__(self, store, workspace_root):
            pass

        def load_handoff(self, run_id):
            return SimpleNamespace(
                run_id=run_id,
                finding_id="find_1",
                finding_title="SyntaxError in broken.py",
                finding_classification="confirmed",
                model_dump=lambda mode=None: {"run_id": run_id, "finding_id": "find_1"},
            )

        def verify_handoff(self, handoff, repo_root):
            return None

        def build_plans(self, handoff):
            return [
                SimpleNamespace(
                    plan=SimpleNamespace(plan_id="plan_1"),
                    strategy="pytest",
                    executable=True,
                    validation=SimpleNamespace(violations=[]),
                )
            ]

        def execute_plan(self, plan, workspace_path):
            return SimpleNamespace(
                plan_id="plan_1",
                status="REPRODUCED",
                classification_outcome="reproduced",
                reason="SyntaxError reproduced",
            )

        def analyze_root_cause(self, handoff, plan, execution, repo_root):
            return SimpleNamespace(model_dump=lambda mode=None: {"root_cause_summary": "Missing ')'"})

        def persist_root_cause(self, handoff, report):
            return None

    diff = "--- a/broken.py\n+++ b/broken.py\n@@ -1,2 +1,2 @@\n-def broken(:\n+def broken():\n     pass\n"
    p_digest = compute_patch_digest(diff)
    dossier = P15RepairDossier(
        dossier_id="dos_sim",
        run_id="run_sim",
        finding_id="find_1",
        root_cause_report_id="rc_1",
        repair_strategy=P15RepairStrategySummary(
            plan_id="plan_1",
            strategy_id="strat_local_logic_01",
            title="Fix syntax error in 'broken.py'",
            description="Correct the Python syntax defect in 'broken.py'.",
            approach="local_logic_correction",
            affected_files=["broken.py"],
            affected_symbols=["broken"],
            expected_behavior="Parses and compiles cleanly.",
        ),
        candidate_patch=P15CandidatePatchRecord(
            patch_id="pat_1",
            patch_digest=p_digest,
            base_snapshot_digest="snap_1",
            affected_files=["broken.py"],
            unified_diff=diff,
            provenance="deterministic",
            reproduction_evidence_id="ev_1",
            root_cause_report_id="rc_1",
        ),
        patch_digest=p_digest,
        before_and_after_results=P15BeforeAfterVerification(
            original_snapshot_digest="snap_1",
            candidate_patch_digest=p_digest,
            regression_classification="improved",
            baseline_failure_evidence=P15CheckOutcomeRecord(
                check_id="reg_1", category="regression", outcome="failed", tests_passed=0, tests_failed=1
            ),
            patched_passing_evidence=P15CheckOutcomeRecord(
                check_id="reg_1", category="regression", outcome="passed", tests_passed=1, tests_failed=0
            ),
        ),
        actual_verification_status="VERIFIED_FIXED",
    )

    class _FakeRepairOrchestrator:
        def __init__(self, store, workspace_root):
            pass

        def run_repair_session(self, *args, **kwargs):
            return SimpleNamespace(
                final_dossier=dossier,
                model_dump=lambda mode=None: {"session_id": "sess_sim", "status": "VERIFIED_FIXED", "attempts": [1]},
            )

    elig_obj = ContributionEligibilityArtifact(
        eligibility_id="elig_sim",
        run_id="run_sim",
        finding_id="find_1",
        decision=EligibilityDecision.ELIGIBLE_FOR_PREPARATION,
        account_login="dev-user",
        repository_full_name="dev-user/demo",
        target_revision="a" * 40,
        patch_digest=p_digest,
        regression_test_digest="b" * 64,
        dossier_id="dos_sim",
        repo_identity=GitHubRepoIdentity(
            remote_name="origin",
            remote_url="https://github.com/dev-user/demo.git",
            host="github.com",
            owner="dev-user",
            repo="demo",
            full_name="dev-user/demo",
            upstream_owner="dev-user",
            upstream_repo="demo",
            upstream_full_name="dev-user/demo",
            default_branch="main",
            head_sha="a" * 40,
            target_branch_head_sha="a" * 40,
        ),
        policy_report=ContributionPolicyReport(
            decision=PolicyDecision.ALLOWED,
            dco_required=dco_required,
            ai_policy_status="allowed",
        ),
    )

    class _FakeEligibilityService:
        def __init__(self, store):
            pass

        def evaluate(self, **kwargs):
            return elig_obj

        def persist_eligibility(self, elig):
            return None

    class _FakeContribOrchestrator:
        def __init__(self, store):
            pass

        def execute_plan(self, **kwargs):
            is_dry = kwargs.get("dry_run", True)
            if is_dry:
                dry_run_calls.append(kwargs)
                return SimpleNamespace(
                    stage=SimpleNamespace(value="PREPARED"),
                    pr_url=None,
                    errors=[],
                    model_dump=lambda mode=None: {
                        "session_id": "csess_sim",
                        "stage": "PREPARED",
                        "authorization_id": None,
                        "errors": [],
                    },
                )
            auth = kwargs.get("authorization")
            assert auth is not None
            assert auth.plan_digest == kwargs["plan"].plan_digest
            live_calls.append(kwargs)
            return SimpleNamespace(
                stage=SimpleNamespace(value="HANDOFF_READY"),
                pr_url="https://github.com/dev-user/demo/pull/7",
                errors=[],
                model_dump=lambda mode=None: {
                    "session_id": "csess_sim",
                    "stage": "HANDOFF_READY",
                    "authorization_id": auth.approval_id,
                    "pr_url": "https://github.com/dev-user/demo/pull/7",
                    "commit_sha": "c" * 40,
                    "errors": [],
                },
            )

    monkeypatch.setattr("forge.workflow.p15_reproduction.P15ReproductionService", _FakeReproService)
    monkeypatch.setattr("forge.workflow.p15_orchestrator.P15RepairOrchestrator", _FakeRepairOrchestrator)
    monkeypatch.setattr("forge.publication.eligibility.ContributionEligibilityService", _FakeEligibilityService)
    monkeypatch.setattr("forge.publication.contribution_orchestrator.ContributionOrchestrator", _FakeContribOrchestrator)
    return dry_run_calls, live_calls


def test_in_session_review_and_explicit_approval_publishes_and_preserves_repo(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge.sqlite3"))
    repo = tmp_path / "calc_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")
    before = compute_content_manifest_digest(repo)

    dry_calls, live_calls = _setup_simulated_cli_pipeline(monkeypatch, dco_required=False)

    # Select finding 1, then approve contribution plan ('y')
    res = runner.invoke(app, ["inspect-path", str(repo)], input="1\ny\n")
    assert res.exit_code == 0, res.output
    assert "=== Contribution Review ===" in res.output
    assert "Source changes (broken.py):" in res.output
    assert "Regression test results:" in res.output
    assert "Baseline: failed (passed=0, failed=1, errored=0)" in res.output
    assert "Patched:  passed (passed=1, failed=0, errored=0)" in res.output
    assert "Target repository & branch: dev-user/demo (main)" in res.output
    assert "Proposed PR title: fix: Fix syntax error in 'broken.py'" in res.output
    assert "Required permissions/operations: fork, branch, commit, push, pull_request" in res.output
    assert "Publication status: HANDOFF_READY" in res.output
    assert "PR URL: https://github.com/dev-user/demo/pull/7 (never auto-merged)" in res.output
    assert len(dry_calls) == 1
    assert len(live_calls) == 1
    assert compute_content_manifest_digest(repo) == before


def test_in_session_decline_and_dry_run_prevent_external_writes(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge.sqlite3"))
    repo = tmp_path / "calc_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

    # 1. Declining DCO prevents live publication
    dry_calls, live_calls = _setup_simulated_cli_pipeline(monkeypatch, dco_required=True)
    res_decline = runner.invoke(app, ["inspect-path", str(repo)], input="1\ny\nn\n")
    assert res_decline.exit_code == 0, res_decline.output
    assert "DCO sign-off required" in res_decline.output
    assert "DCO certification declined" in res_decline.output
    assert len(live_calls) == 0

    # 2. --dry-run skips prompting and never performs live publication
    dry_calls2, live_calls2 = _setup_simulated_cli_pipeline(monkeypatch, dco_required=False)
    res_dry = runner.invoke(app, ["inspect-path", str(repo), "--dry-run"], input="1\n")
    assert res_dry.exit_code == 0, res_dry.output
    assert "Dry-run mode: external publication skipped" in res_dry.output
    assert len(dry_calls2) == 1
    assert len(live_calls2) == 0
