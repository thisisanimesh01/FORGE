"""Focused regression tests for P15-M1 planning and evidence binding."""

from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from forge.reproduction.classifier import ClassificationOutcome, ReproductionOutcomeClassifier
from forge.reproduction.manager import ReproductionCaseManager
from forge.reproduction.models import FieldProvenance, ReproductionAttempt, ReproductionCase
from forge.sandbox.contracts import ReproductionCommand, ReproductionOutcome, ReproductionRequest
from forge.analysis.evidence import create_evidence
from forge.schemas import EvidenceType
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import CandidateFinding, persist_selected_finding
from forge.workflow.p15_reproduction import (
    P15PlanBuilder,
    P15ReproductionService,
    _module_index,
    _test_reaches_source,
    detect_environment_spec,
    map_classification_status,
)


def _handoff(repo: Path, *locations: str) -> SimpleNamespace:
    return SimpleNamespace(
        finding_id="finding-selected",
        finding_title="Selected defect",
        repository_revision="snapshot",
        original_repository_path=str(repo),
        repository_identity=SimpleNamespace(content_manifest_digest="snapshot"),
        source_locations=[
            SimpleNamespace(file_path=path, start_line=1, end_line=1)
            for path in locations
        ],
    )


def test_map_classification_status():
    assert map_classification_status(ClassificationOutcome.REPRODUCED) == "REPRODUCED"
    assert map_classification_status(ClassificationOutcome.UNRELATED_FAILURE) == "INCONCLUSIVE"
    assert map_classification_status(ClassificationOutcome.ENVIRONMENT_BLOCKED) == "BLOCKED"


def test_environment_spec_detects_pytest_requirements(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text("pytest>=8\n", encoding="utf-8")

    spec = detect_environment_spec(tmp_path)

    assert spec.test_frameworks == ["pytest"]
    assert "requirements-dev.txt" in spec.dependency_files


def test_test_discovery_follows_imports_and_disambiguates_duplicate_basenames(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src/alpha").mkdir(parents=True)
    (repo / "src/beta").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src/alpha/calc.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")
    (repo / "src/beta/calc.py").write_text("def add(a, b): return a - b\n", encoding="utf-8")
    (repo / "tests/test_alpha.py").write_text(
        "from alpha.calc import add\n\ndef test_add(): assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    (repo / "tests/test_beta.py").write_text(
        "from beta.calc import add\n\ndef test_add(): assert add(2, 3) == -1\n",
        encoding="utf-8",
    )
    (repo / "tests/test_unrelated.py").write_text(
        "def test_something(): assert 2 + 2 == 4\n",
        encoding="utf-8",
    )
    index = _module_index(repo)

    assert _test_reaches_source(
        repo / "tests/test_alpha.py", "src/alpha/calc.py", repo, index
    )
    assert not _test_reaches_source(
        repo / "tests/test_beta.py", "src/alpha/calc.py", repo, index
    )
    assert not _test_reaches_source(
        repo / "tests/test_unrelated.py", "src/alpha/calc.py", repo, index
    )


def test_plan_builder_uses_imported_test_and_specific_failure_oracle(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src/pkg").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src/pkg/math_ops.py").write_text(
        "def add(a, b): return a + b + 1\n", encoding="utf-8"
    )
    (repo / "tests/test_math_ops.py").write_text(
        "from pkg.math_ops import add\n"
        "\ndef test_add():\n"
        "    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )

    plans = P15PlanBuilder(repo).build(_handoff(repo, "src/pkg/math_ops.py"))

    assert len(plans) == 1
    assert plans[0].plan.command.args[-1] == "tests/test_math_ops.py::test_add"
    assert plans[0].plan.expected_output_patterns[0] == (
        r"FAILED\s+tests/test_math_ops\.py::test_add\s+-"
    )
    assert plans[0].plan.expected_output_patterns[1] == re.escape(
        "assert add(1, 2) == 3"
    )
    assert all("ERROR" not in pattern for pattern in plans[0].plan.expected_output_patterns)


def test_plan_builder_does_not_match_unrelated_same_basename_test(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "src/alpha").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src/alpha/calc.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")
    (repo / "tests/test_calc.py").write_text(
        "def test_add(): assert 1 + 1 == 2\n", encoding="utf-8"
    )

    assert P15PlanBuilder(repo).build(_handoff(repo, "src/alpha/calc.py")) == []


def test_unrelated_assertion_failure_is_not_reproduction():
    classifier = ReproductionOutcomeClassifier()
    case = ReproductionCase(
        case_id="case-test",
        finding_id="finding-selected",
        run_id="run-test",
        target_repo="/repo",
        target_commit_sha="snapshot",
        contract={
            "request_id": "request-test",
            "finding_id": "finding-selected",
            "target_repo": "/repo",
            "commit_sha": "snapshot",
            "hypothesis": "test defect",
            "command": {
                "args": ["pytest", "tests/test_target.py::test_target"],
                "expected_exit_codes": [1],
                "expected_output_patterns": [
                    r"FAILED\s+tests/test_target\.py::test_target\s+-",
                    r"assert target() == expected",
                    r"(?m)^1 failed in [0-9.]+s$",
                ],
            },
        },
        provenance_map={"expected_behavior": FieldProvenance.STATIC_ANALYSIS},
    )
    attempt = ReproductionAttempt(
        attempt_id="attempt-test",
        case_id=case.case_id,
        attempt_number=1,
        run_id=case.run_id,
        outcome=ReproductionOutcome.FAILED,
        exit_code=1,
        stderr_excerpt="FAILED tests/test_other.py::test_other - AssertionError: assert 1 == 2",
        matched_patterns=[case.contract.command.expected_output_patterns[2]],
        provenance={"execution": FieldProvenance.SANDBOX_EXECUTION},
    )

    result = classifier.classify_attempt(attempt, case=case)

    assert result.outcome == ClassificationOutcome.UNRELATED_FAILURE
    assert result.is_reproduced is False


@pytest.mark.parametrize(
    ("outcome", "exit_code", "stderr", "expected"),
    [
        (
            ReproductionOutcome.FAILED,
            2,
            "ERROR collecting tests/test_target.py: ModuleNotFoundError: No module named 'missing_dep'",
            ClassificationOutcome.UNRELATED_FAILURE,
        ),
        (
            ReproductionOutcome.BLOCKED,
            None,
            "Docker daemon unavailable",
            ClassificationOutcome.ENVIRONMENT_BLOCKED,
        ),
    ],
)
def test_collection_and_infrastructure_errors_do_not_confirm_defect(
    outcome: ReproductionOutcome,
    exit_code: int | None,
    stderr: str,
    expected: ClassificationOutcome,
):
    classifier = ReproductionOutcomeClassifier()
    case = ReproductionCase(
        case_id="case-test",
        finding_id="finding-selected",
        run_id="run-test",
        target_repo="/repo",
        target_commit_sha="snapshot",
        contract={
            "request_id": "request-test",
            "finding_id": "finding-selected",
            "target_repo": "/repo",
            "commit_sha": "snapshot",
            "hypothesis": "test defect",
            "command": {
                "args": ["pytest", "tests/test_target.py::test_target"],
                "expected_exit_codes": [1],
                "expected_output_patterns": [
                    r"FAILED\s+tests/test_target\.py::test_target\s+-\s+assert",
                    r"(?m)^1 failed in [0-9.]+s$",
                ],
            },
        },
        provenance_map={"expected_behavior": FieldProvenance.STATIC_ANALYSIS},
    )
    attempt = ReproductionAttempt(
        attempt_id="attempt-test",
        case_id=case.case_id,
        attempt_number=1,
        run_id=case.run_id,
        outcome=outcome,
        exit_code=exit_code,
        stderr_excerpt=stderr,
        matched_patterns=[],
        provenance={"execution": FieldProvenance.SANDBOX_EXECUTION},
    )

    result = classifier.classify_attempt(attempt, case=case)

    assert result.outcome == expected
    assert result.is_reproduced is False


def test_root_cause_binding_rejects_plan_id_mismatch():
    service = P15ReproductionService(workspace_root=Path("/repo"))
    handoff = _handoff(Path("/repo"), "src/selected.py")
    plan_result = SimpleNamespace(
        plan=SimpleNamespace(
            plan_id="plan-success",
            finding_id=handoff.finding_id,
            commit_sha=handoff.repository_revision,
            target_repo=handoff.original_repository_path,
        )
    )
    execution = SimpleNamespace(
        status="REPRODUCED",
        plan_id="plan-other",
    )

    with pytest.raises(ValueError, match="plan ID mismatch"):
        service._verify_causal_binding(handoff, plan_result, execution, Path("/repo"))


def test_root_cause_binding_rejects_wrong_finding_and_nonreproduction(tmp_path: Path):
    service = P15ReproductionService(workspace_root=tmp_path)
    handoff = _handoff(tmp_path, "selected.py")
    plan_result = SimpleNamespace(
        plan=SimpleNamespace(
            plan_id="plan-success",
            finding_id="another-finding",
            commit_sha=handoff.repository_revision,
            target_repo=handoff.original_repository_path,
        )
    )
    execution = SimpleNamespace(status="REPRODUCED", plan_id="plan-success")

    with pytest.raises(ValueError, match="finding ID mismatch"):
        service._verify_causal_binding(handoff, plan_result, execution, tmp_path)

    plan_result.plan.finding_id = handoff.finding_id
    execution.status = "INCONCLUSIVE"
    with pytest.raises(ValueError, match="status is not reproduced"):
        service._verify_causal_binding(handoff, plan_result, execution, tmp_path)


def test_root_cause_binding_rejects_repository_snapshot_mismatch(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "selected.py").write_text("value = 1\n", encoding="utf-8")
    handoff = _handoff(repo, "selected.py")
    plan_result = SimpleNamespace(
        plan=SimpleNamespace(
            plan_id="plan-success",
            finding_id=handoff.finding_id,
            commit_sha=handoff.repository_revision,
            target_repo=handoff.original_repository_path,
        )
    )
    execution = SimpleNamespace(status="REPRODUCED", plan_id="plan-success")
    service = P15ReproductionService(workspace_root=repo)

    with pytest.raises(ValueError, match="repository content snapshot mismatch"):
        service._verify_causal_binding(handoff, plan_result, execution, repo)


def test_root_cause_binding_rejects_foreign_evidence_provenance(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "calc.py").write_text("def add(a, b): return a + b\n", encoding="utf-8")
    store = ForgeStore(db_path=tmp_path / "store.sqlite3")
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="finding-selected",
            title="Addition defect",
            description="Incorrect addition result",
            severity="high",
            confidence="high",
            affected_file="calc.py",
            start_line=1,
            end_line=1,
            defect_category="logic_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(repo),
        workspace_path=repo,
    )
    handoff = P15ReproductionService(store=store, workspace_root=repo).load_handoff(
        persisted["run_id"]
    )
    plan = SimpleNamespace(
        plan_id="plan-selected",
        finding_id=handoff.finding_id,
        commit_sha=handoff.repository_revision,
        target_repo=handoff.original_repository_path,
    )
    contract = ReproductionRequest(
        request_id="request-selected",
        plan_id=plan.plan_id,
        finding_id=handoff.finding_id,
        target_repo=str(repo),
        commit_sha=handoff.repository_revision,
        hypothesis="trusted selected plan",
        command=ReproductionCommand(args=["pytest", "tests/test_calc.py::test_add"]),
    )
    case = ReproductionCaseManager(store=store).create_case(
        finding_id=handoff.finding_id,
        target_repo=str(repo),
        target_commit_sha=handoff.repository_revision,
        contract=contract,
    )
    evidence = create_evidence(
        run_id=handoff.run_id,
        evidence_type=EvidenceType.REPRODUCTION_RESULT,
        description="reproduction from a different case",
        content="reproduced",
        finding_id=handoff.finding_id,
        details={
            "case_id": case.case_id,
            "plan_id": plan.plan_id,
            "attempt_id": "attempt-selected",
            "outcome": "reproduced",
        },
        provenance="forge:sandbox:foreign-case",
    )
    store.attach_evidence(evidence)
    attempt = SimpleNamespace(
        case_id=case.case_id,
        run_id=handoff.run_id,
        attempt_id="attempt-selected",
        outcome=ReproductionOutcome.REPRODUCED,
        evidence_id=evidence.evidence_id,
        matched_patterns=["selected assertion"],
        provenance={"execution": FieldProvenance.SANDBOX_EXECUTION},
    )
    classification = SimpleNamespace(
        case_id=case.case_id,
        plan_id=plan.plan_id,
        attempt_id=attempt.attempt_id,
        evidence_id=evidence.evidence_id,
        outcome=ClassificationOutcome.REPRODUCED,
        is_reproduced=True,
        oracle_verified=True,
    )
    execution = SimpleNamespace(
        status="REPRODUCED",
        plan_id=plan.plan_id,
        case_id=case.case_id,
        attempt=attempt,
        classification=classification,
    )

    with pytest.raises(ValueError, match="persisted reproduction evidence provenance mismatch"):
        P15ReproductionService(store=store, workspace_root=repo)._verify_causal_binding(
            handoff,
            SimpleNamespace(plan=plan),
            execution,
            repo,
        )
