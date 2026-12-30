"""Tests for the refined interactive `forge <folder_name>` CLI experience."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from forge.cli import AnalysisResult, app
from forge.workflow.p14_selection import select_finding_interactively

runner = CliRunner()


@pytest.fixture(autouse=True)
def _isolated_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge_test.db"))


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _scripted_provider(findings_payload):
    from forge.llm.fake import FakeLLMProvider
    from forge.llm.models import LLMResponse

    payload = json.dumps({"execution": "mock", "findings": findings_payload})
    return FakeLLMProvider(
        response_generator=lambda _req: LLMResponse(
            content=payload,
            finish_reason="stop",
            prompt_tokens=10,
            completion_tokens=20,
            total_tokens=30,
            model="forge-fake-model",
        )
    )


class _FakeInput:
    def __init__(self, lines):
        self._lines = list(lines)
        self._idx = 0

    def readline(self):
        if self._idx < len(self._lines):
            val = self._lines[self._idx]
            self._idx += 1
            return val
        return ""


def test_concise_default_output_with_progress_and_no_architecture_dump(tmp_path):
    repo = tmp_path / "sample_repo"
    _write(repo / "ok.py", "def ok():\n    return 1\n")

    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm"])
    assert res.exit_code == 0, res.output
    assert "[1/5] Acquiring and indexing repository..." in res.output
    assert "[2/5] Running bounded defect discovery (static-only)..." in res.output
    assert "[3/5] Validating and prioritizing findings..." in res.output
    assert "FORGE Summary" in res.output
    assert "Symbol Index Overview" not in res.output
    assert "# Repository Architecture" not in res.output


def test_detailed_flag_preserves_full_markdown_report(tmp_path):
    repo = tmp_path / "sample_repo"
    _write(repo / "ok.py", "def ok():\n    return 1\n")

    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--detailed"])
    assert res.exit_code == 0, res.output
    assert "# Analysis Result:" in res.output
    assert "**Mode**: static-only" in res.output
    assert "# Repository Architecture:" in res.output
    assert "## Symbol Index Overview" in res.output


def test_json_flag_remains_pure_json_without_progress_or_prompt(tmp_path):
    repo = tmp_path / "sample_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--json"], input="1\n")
    assert res.exit_code == 0, res.output
    data = json.loads(res.stdout)
    assert data["completed"] is True
    assert data["analysis_mode"] == "static-only"
    assert len(data["findings"]) == 1
    assert data["selected_finding"] is None


def test_prioritized_findings_display_severity_and_confidence(tmp_path, monkeypatch):
    repo = tmp_path / "multi_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")
    _write(repo / "app.py", "def risky():\n    return 1\n")

    provider = _scripted_provider(
        [
            {
                "title": "Critical command risk",
                "description": "Simulated critical finding",
                "affected_file": "app.py",
                "start_line": 1,
                "end_line": 2,
                "severity": "critical",
                "confidence": "high",
                "defect_category": "command_injection",
            }
        ]
    )
    monkeypatch.setattr("forge.llm.factory.get_provider", lambda provider_name=None, model=None: provider)

    res = runner.invoke(app, ["inspect-path", str(repo)], input="q\n")
    assert res.exit_code == 0, res.output
    assert "Prioritized findings (2):" in res.output
    assert "1. [critical | confidence: high] Critical command risk (app.py:1-2)" in res.output
    assert "2. [medium | confidence: medium] SyntaxError in broken.py (broken.py:1-1)" in res.output
    assert "Selection cancelled." in res.output
    assert "Selection: cancelled (no finding persisted)" in res.output


def test_selection_restart_and_cancel_behavior(capsys):
    entries = [
        {
            "number": 1,
            "severity": "high",
            "confidence": "high",
            "title": "First issue",
            "source_location": "a.py:1-2",
            "evidence_classification": "confirmed",
        },
        {
            "number": 2,
            "severity": "low",
            "confidence": "medium",
            "title": "Second issue",
            "source_location": "b.py:3-4",
            "evidence_classification": "suspected",
        },
    ]

    # Restart ('r') re-displays list, then selects '2'
    idx = select_finding_interactively(entries, input_stream=_FakeInput(["r\n", "2\n"]))
    out = capsys.readouterr().out
    assert idx == 1
    assert out.count("Prioritized findings (2):") == 2
    assert "Restarting finding selection..." in out

    # Explicit 'q' cancels cleanly
    idx_cancel = select_finding_interactively(entries, input_stream=_FakeInput(["q\n"]))
    out_cancel = capsys.readouterr().out
    assert idx_cancel is None
    assert "Selection cancelled." in out_cancel


def test_workflow_verification_and_contribution_summary_rendering():
    result = AnalysisResult(
        repository_identity={"target": "/tmp/demo"},
        analysis_mode="model-backed",
        files_discovered=5,
        files_analyzed=3,
        files_excluded=2,
        duration_seconds=1.25,
        completed=True,
        run_id="run_demo_1",
        findings=[{"finding_id": "f1"}],
        selected_finding={
            "run_id": "run_demo_1",
            "finding_id": "f1",
            "finding_title": "Null check missing",
        },
        p15_results={
            "plans": [{"plan_id": "plan_1", "strategy": "pytest", "executable": True, "violations": []}],
            "executions": [{"plan_id": "plan_1", "status": "REPRODUCED", "classification_outcome": "reproduced"}],
            "root_cause": {"root_cause_summary": "Missing guard"},
            "repair_session": {"session_id": "sess_1", "status": "COMPLETED", "attempts": [{"attempt": 1}]},
            "repair_dossier": {
                "dossier_id": "dos_1",
                "actual_verification_status": "VERIFIED_FIXED",
                "patch_digest": "abcdef1234567890",
                "approval_required": True,
                "approval_status": "pending",
                "required_next_actions": ["Review patch diff", "Authorize contribution"],
                "before_and_after_results": {
                    "baseline_failure_evidence": {"outcome": "FAILED", "tests_passed": 0, "tests_failed": 1, "tests_errored": 0},
                    "patched_passing_evidence": {"outcome": "PASSED", "tests_passed": 2, "tests_failed": 0, "tests_errored": 0},
                    "regression_classification": "NO_REGRESSION",
                },
            },
            "contribution_eligibility": {
                "decision": "ELIGIBLE_FOR_PREPARATION",
                "approval_required": True,
                "reasons": ["Verified repair and clean policy check"],
                "required_actions": ["Operator must approve external publication"],
            },
            "contribution_plan": {
                "plan_id": "cplan_1",
                "dco_required": True,
                "cla_required": False,
                "issue_first_required": True,
                "policy_conditions": ["Signed-off-by trailer"],
            },
            "contribution_session": {
                "session_id": "csess_1",
                "stage": "PREPARED",
                "authorization_id": None,
                "errors": [],
            },
        },
    )

    summary = result.to_concise_summary()
    assert "Workflow: plans=1 | executions=REPRODUCED | root_cause=identified" in summary
    assert "Verification status: VERIFIED_FIXED" in summary
    assert "Baseline check: FAILED (passed=0, failed=1, errored=0)" in summary
    assert "Patched check: PASSED (passed=2, failed=0, errored=0)" in summary
    assert "Regression check: NO_REGRESSION" in summary
    assert "Patch digest: abcdef123456" in summary
    assert "Repair approval: pending (required=yes)" in summary
    assert "Contribution eligibility: ELIGIBLE_FOR_PREPARATION" in summary
    assert "Contribution preparation: stage=PREPARED (dry-run; no external publication)" in summary
    assert "Authorization: required=yes — pending explicit operator authorization" in summary
    assert "Policy requirements: DCO sign-off, linked issue required, Signed-off-by trailer" in summary

    detailed_md = result.to_markdown()
    assert "## Workflow & Verification Summary" in detailed_md
    assert "## Contribution Preparation & Authorization" in detailed_md


def test_resume_flag_reuses_persisted_handoff_and_preserves_boundaries(tmp_path, monkeypatch):
    from forge.schemas import FindingConfidence, FindingSeverity
    from forge.storage.store import ForgeStore
    from forge.workflow.p14_selection import CandidateFinding, persist_selected_finding

    repo = tmp_path / "resume_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

    store = ForgeStore(db_path=tmp_path / "forge_test.db")
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="find_syntax_broken.py:1",
            title="SyntaxError in broken.py",
            description="SyntaxError: invalid syntax (line 1)",
            severity=FindingSeverity.MEDIUM,
            confidence=FindingConfidence.MEDIUM,
            affected_file="broken.py",
            start_line=1,
            end_line=1,
            defect_category="syntax_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(repo),
        workspace_path=repo,
    )
    run_id = persisted["run_id"]

    # Resume via --resume <run_id>
    resumed = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--resume", run_id, "--json"])
    assert resumed.exit_code == 0, resumed.output
    data = json.loads(resumed.stdout)
    assert data["run_id"] == run_id
    assert data["completed"] is True
    assert data["selected_finding"]["run_id"] == run_id
    assert data["p15_results"]["handoff"]["run_id"] == run_id


def test_end_to_end_simulated_workflow_with_contribution_prep(tmp_path, monkeypatch):
    """Simulate a verified repair + dry-run contribution prep without external calls."""
    repo = tmp_path / "sim_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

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

    class _FakeDossier:
        actual_verification_status = "VERIFIED_FIXED"

        def model_dump(self, mode=None):
            return {
                "dossier_id": "dos_sim",
                "actual_verification_status": "VERIFIED_FIXED",
                "patch_digest": "1234567890abcdef",
                "approval_required": True,
                "approval_status": "pending",
                "before_and_after_results": {
                    "baseline_failure_evidence": {"outcome": "FAILED", "tests_passed": 0, "tests_failed": 1, "tests_errored": 0},
                    "patched_passing_evidence": {"outcome": "PASSED", "tests_passed": 1, "tests_failed": 0, "tests_errored": 0},
                    "regression_classification": "NO_REGRESSION",
                },
            }

    class _FakeRepairOrchestrator:
        def __init__(self, store, workspace_root):
            pass

        def run_repair_session(self, *args, **kwargs):
            dossier = _FakeDossier()
            return SimpleNamespace(
                final_dossier=dossier,
                model_dump=lambda mode=None: {"session_id": "sess_sim", "status": "COMPLETED", "attempts": [1]},
            )

    class _FakeEligibilityService:
        def __init__(self, store):
            pass

        def evaluate(self, **kwargs):
            return SimpleNamespace(
                decision=SimpleNamespace(value="ELIGIBLE_FOR_PREPARATION"),
                model_dump=lambda mode=None: {
                    "decision": "ELIGIBLE_FOR_PREPARATION",
                    "approval_required": True,
                    "reasons": ["All checks passed"],
                    "required_actions": ["Run contribution-publish with explicit approval"],
                },
            )

        def persist_eligibility(self, elig):
            return None

    class _FakeContribOrchestrator:
        def __init__(self, store):
            pass

        def execute_plan(self, **kwargs):
            assert kwargs.get("dry_run") is True
            return SimpleNamespace(
                model_dump=lambda mode=None: {
                    "session_id": "csess_sim",
                    "stage": "PREPARED",
                    "authorization_id": None,
                    "errors": [],
                }
            )

    monkeypatch.setattr("forge.workflow.p15_reproduction.P15ReproductionService", _FakeReproService)
    monkeypatch.setattr("forge.workflow.p15_orchestrator.P15RepairOrchestrator", _FakeRepairOrchestrator)
    monkeypatch.setattr("forge.publication.eligibility.ContributionEligibilityService", _FakeEligibilityService)
    monkeypatch.setattr(
        "forge.publication.contribution_plan.build_contribution_plan",
        lambda **kwargs: SimpleNamespace(
            model_dump=lambda mode=None: {
                "plan_id": "cplan_sim",
                "dco_required": True,
                "cla_required": False,
                "issue_first_required": False,
                "policy_conditions": [],
            }
        ),
    )
    monkeypatch.setattr("forge.publication.contribution_orchestrator.ContributionOrchestrator", _FakeContribOrchestrator)

    res = runner.invoke(app, ["inspect-path", str(repo)], input="1\n")
    assert res.exit_code == 0, res.output
    assert "[4/5] Running reproduction, root-cause, and repair verification..." in res.output
    assert "[5/5] Checking contribution preparation and authorization..." in res.output
    assert "Verification status: VERIFIED_FIXED" in res.output
    assert "overall=VERIFIED" in res.output
    assert "Contribution eligibility: ELIGIBLE_FOR_PREPARATION" in res.output
    assert "Contribution preparation: stage=PREPARED (dry-run; no external publication)" in res.output
    assert "Authorization: required=yes — pending explicit operator authorization" in res.output


def test_status_breakdown_distinguishes_blocked_failed_and_verified():
    blocked = AnalysisResult(
        repository_identity={"target": "/tmp/demo"},
        analysis_mode="static-only",
        completed=True,
        run_id="run_b",
        p15_results={
            "plans": [{"plan_id": "p1", "strategy": "s", "executable": True, "violations": []}],
            "executions": [{"plan_id": "p1", "status": "BLOCKED", "reason": "Docker socket permission denied"}],
        },
    )
    b_summary = blocked.to_concise_summary()
    assert "overall=BLOCKED" in b_summary
    assert "workflow=blocked" in b_summary
    assert "completed=True" not in b_summary
    assert "Execution BLOCKED: Docker socket permission denied" in b_summary

    failed_verif = AnalysisResult(
        repository_identity={"target": "/tmp/demo"},
        analysis_mode="model-backed",
        completed=True,
        run_id="run_f",
        p15_results={
            "plans": [{"plan_id": "p1", "strategy": "s", "executable": True, "violations": []}],
            "executions": [{"plan_id": "p1", "status": "REPRODUCED"}],
            "repair_dossier": {
                "dossier_id": "d1",
                "actual_verification_status": "REJECTED",
                "failure_reason": "Regression test failed",
            },
        },
    )
    f_summary = failed_verif.to_concise_summary()
    assert "overall=FAILED" in f_summary
    assert "verification=REJECTED" in f_summary
    assert "Failure reason: Regression test failed" in f_summary


def test_interactive_run_then_resume_roundtrip_and_tamper_rejection(tmp_path):
    repo = tmp_path / "roundtrip_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

    interactive = runner.invoke(app, ["inspect-path", str(repo), "--no-llm"], input="1\n")
    assert interactive.exit_code == 0, interactive.output
    run_line = [ln for ln in interactive.output.splitlines() if ln.startswith("Resume command:")]
    assert len(run_line) == 1
    run_id = run_line[0].split("forge p15-resume ")[1].split(" ")[0]

    resumed = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--resume", run_id, "--json"])
    assert resumed.exit_code == 0, resumed.output
    data = json.loads(resumed.stdout)
    assert data["run_id"] == run_id
    assert data["analysis_mode"] == "static-only"

    # Modifying repo invalidates snapshot and fails closed
    _write(repo / "broken.py", "def ok():\n    return 1\n")
    tampered = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--resume", run_id])
    assert tampered.exit_code != 0
    assert "Cannot resume run" in tampered.output
