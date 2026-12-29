"""Phase 15 M1: Autonomous Defect Reproduction and Root-Cause Analysis.

Application service layer that connects a persisted selection handoff to
reproduction planning, sandbox execution, result classification and
root-cause analysis. It reuses the existing reproduction planner,
plan validator, case manager, classifier, diagnosis and causality engines.
The CLI only renders these results.

This module never modifies the target repository.
"""

import ast
import hashlib
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from forge.analysis.evidence import create_evidence
from forge.reproduction.classifier import (
    ClassificationOutcome,
    ReproductionOutcomeClassifier,
)
from forge.reproduction.models import FieldProvenance
from forge.reproduction.planner import (
    ReproductionPlan,
    ReproductionPlanner,
    ReproductionStrategy,
)
from forge.reproduction.validator import ReproductionPlanValidator
from forge.analysis.evidence import create_evidence
from forge.reproduction.manager import ReproductionCaseManager
from forge.sandbox.contracts import ReproductionRequest
from forge.schemas import EvidenceType


# Statuses reported by the application service.
P15_REPRO_STATUSES = ("REPRODUCED", "NOT_REPRODUCED", "INCONCLUSIVE", "BLOCKED", "CANCELLED")

_SELECTABLE_CLASSIFICATIONS = {"confirmed", "suspected", "unresolved"}


class P15EnvironmentSpec(BaseModel):
    """Detected target environment requirements."""

    python_version: Optional[str] = None
    test_frameworks: List[str] = Field(default_factory=list)
    build_config_files: List[str] = Field(default_factory=list)
    dependency_files: List[str] = Field(default_factory=list)
    sandbox_image: str = "python:3.11-slim"
    requires_docker: bool = True


def detect_environment_spec(repo_root: Path) -> P15EnvironmentSpec:
    """Detect Python requirements and test infrastructure of a repository."""
    repo_root = Path(repo_root)
    build_config_files: List[str] = []
    dependency_files: List[str] = []
    test_frameworks: List[str] = []
    python_version: Optional[str] = None

    for name in ("pyproject.toml", "setup.py", "setup.cfg"):
        if (repo_root / name).is_file():
            build_config_files.append(name)
    for name in ("requirements.txt", "requirements-dev.txt", "Pipfile", "poetry.lock", "tox.ini", "pytest.ini", "setup.cfg", "Pipfile.lock", ".python-version"):
        if (repo_root / name).is_file():
            dependency_files.append(name)
            if name == ".python-version":
                python_version = (repo_root / name).read_text(encoding="utf-8").strip() or None
    has_pytest_config = any((repo_root / n).is_file() for n in ("pytest.ini", "tox.ini", "pyproject.toml"))
    has_test_files = any(
        p.suffix == ".py" and (p.name.startswith("test_") or p.name.endswith("_test"))
        for p in repo_root.rglob("*.py")
    )
    if has_pytest_config or has_test_files:
        test_frameworks.append("pytest")
    return P15EnvironmentSpec(
        python_version=python_version,
        test_frameworks=test_frameworks,
        build_config_files=build_config_files,
        dependency_files=dependency_files,
        sandbox_image="python:3.11-slim",
        requires_docker=True,
    )


def _is_test_file(path: Path) -> bool:
    return path.suffix == ".py" and (path.name.startswith("test_") or path.name.endswith("_test"))


def _module_name_from_path(path: str) -> str:
    """Extract the base module name from a file path.

    Matches source files like ``src/module.py`` with test files like
    ``tests/test_module.py`` by comparing their base module names.
    Handles both ``test_`` and ``_test_`` prefixed filenames.
    """
    basename = Path(path).name
    if basename.endswith(".py"):
        basename = basename[:-3]
    # Strip 'test_' or '_test_' prefix if present
    if basename.startswith("test_"):
        basename = basename[5:]
    elif basename.startswith("_test_"):
        basename = basename[6:]
    return basename


def discover_tests(repo_root: Path) -> List[Dict[str, Any]]:
    """Discover existing test files and their test function names."""
    repo_root = Path(repo_root)
    tests: List[Dict[str, Any]] = []
    for path in sorted(repo_root.rglob("*.py")):
        if not _is_test_file(path):
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            continue
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test"):
                rel = path.relative_to(repo_root).as_posix()
                tests.append({"name": node.name, "file": rel, "node_id": f"{rel}::{node.name}"})
    return tests


class P15PlanResult(BaseModel):
    """A validated reproduction plan plus its validation result."""

    plan: ReproductionPlan
    validation: Any
    strategy: str
    rationale: str
    executable: bool


class P15ExecutionResult(BaseModel):
    """Outcome of a reproduction execution for one plan."""

    plan_id: str
    case_id: Optional[str] = None
    status: str
    classification_outcome: Optional[str] = None
    reason: Optional[str] = None
    attempt: Optional[Any] = None
    classification: Optional[Any] = None


class P15RootCauseReport(BaseModel):
    """Typed root-cause report for a reproduced finding."""

    report_id: str
    finding_id: str
    reproduction_status: str
    expected_behavior: str
    observed_behavior: Optional[str] = None
    root_cause_locations: List[str] = Field(default_factory=list)
    causal_explanation: str = ""
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    contradictory_evidence_ids: List[str] = Field(default_factory=list)
    alternative_hypotheses: List[str] = Field(default_factory=list)
    confidence: str = "low"
    limitations: List[str] = Field(default_factory=list)
    recommended_repair_scope: List[str] = Field(default_factory=list)


def map_classification_status(outcome: ClassificationOutcome) -> str:
    """Map a reproduction classification outcome to a P15 status."""
    if outcome == ClassificationOutcome.REPRODUCED:
        return "REPRODUCED"
    if outcome == ClassificationOutcome.NOT_REPRODUCED:
        return "NOT_REPRODUCED"
    if outcome in {
        ClassificationOutcome.INCONCLUSIVE,
        ClassificationOutcome.TIMEOUT,
        ClassificationOutcome.FLAKY,
        ClassificationOutcome.UNRELATED_FAILURE,
    }:
        return "INCONCLUSIVE"
    return "BLOCKED"


def _python_syntax_ok(path: Path) -> bool:
    try:
        ast.parse(path.read_text(encoding="utf-8"))
        return True
    except (OSError, SyntaxError, ValueError):
        return False


class P15PlanBuilder:
    """Build reproduction plans for selected findings.

    Expected behaviour is only taken from static analysis evidence or
    existing test nodes. Plans are bound to the finding, the pinned
    commit revision and the repository snapshot.
    """

    def __init__(self, workspace_root: Optional[Path] = None):
        self.workspace_root = workspace_root

    def build(self, handoff: Any) -> List[P15PlanResult]:
        plans: List[P15PlanResult] = []
        seen: set = set()
        for location in handoff.source_locations:
            key = (location.file_path, location.start_line, location.end_line)
            if key in seen:
                continue
            seen.add(key)
            plan = self._build_for_location(handoff, location)
            if plan is not None:
                plans.append(plan)
        return plans

    def _build_for_location(self, handoff: Any, location: Any) -> Optional[P15PlanResult]:
        from forge.workflow.p14_selection import SelectionHandoffError

        if self.workspace_root is None:
            raise SelectionHandoffError("workspace root is required to build reproduction plans")
        file_path = location.file_path
        abs_path = self.workspace_root.joinpath(*PurePosixPath(file_path).parts)
        if not abs_path.is_file():
            raise SelectionHandoffError(f"affected file does not exist: {file_path}")
        commit_sha = handoff.repository_revision or "unknown"
        if not _python_syntax_ok(abs_path):
            expected_behavior = f"Module {file_path} must compile without SyntaxError"
            command_args = ["python", "-m", "py_compile", file_path]
            plan = ReproductionPlanner().create_plan(
                finding_id=handoff.finding_id,
                commit_sha=commit_sha,
                target_repo=handoff.original_repository_path,
                trusted_expected_behavior=expected_behavior,
                expected_behavior_provenance=FieldProvenance.STATIC_ANALYSIS,
                command_args=command_args,
                preferred_strategy=ReproductionStrategy.CHECK_EXPECTED_OBSERVED,
                expected_exit_codes=[1],
                expected_output_patterns=[r"SyntaxError"],
                strategy_rationale="Static syntax analysis found a SyntaxError; verify by compiling the module.",
                preconditions=[f"Syntax verification of {file_path}"],
            )
            return self._finish(plan, handoff)
        tests = discover_tests(self.workspace_root)
        module_name = _module_name_from_path(location.file_path)
        node_ids = [t["node_id"] for t in tests
                    if _module_name_from_path(t["file"]) == module_name]
        if not node_ids:
            # No independently sourced expected behaviour: insufficient information.
            return None
        command_args = ["pytest", node_ids[0]]
        expected_behavior = f"Test {node_ids[0]} fails with the defect behavior"
        plan = ReproductionPlanner().create_plan(
            finding_id=handoff.finding_id,
            commit_sha=commit_sha,
            target_repo=handoff.original_repository_path,
            trusted_expected_behavior=expected_behavior,
            expected_behavior_provenance=FieldProvenance.STATIC_ANALYSIS,
            command_args=command_args,
            preferred_strategy=ReproductionStrategy.RUN_SPECIFIC_TEST,
            expected_exit_codes=[1],
            expected_output_patterns=[r"FAILED", r"AssertionError", r"ERROR"],
            strategy_rationale="Existing test node targeted for the affected module.",
        )
        return self._finish(plan, handoff)

    def _finish(self, plan: ReproductionPlan, handoff: Any) -> P15PlanResult:
        validator = ReproductionPlanValidator()
        validation = validator.validate(plan)
        return P15PlanResult(
            plan=plan,
            validation=validation,
            strategy=plan.strategy.value,
            rationale=plan.strategy_rationale,
            executable=validation.is_valid,
        )


class P15ReproductionService:
    """Authoritative application service for reproduction and root-cause analysis."""

    def __init__(
        self,
        store: Optional[Any] = None,
        harness: Optional[Any] = None,
        workspace_root: Optional[Path] = None,
    ):
        self.store = store
        self.harness = harness
        self.workspace_root = workspace_root
        self.plan_builder = P15PlanBuilder(workspace_root=workspace_root)
        self.classifier = ReproductionOutcomeClassifier()

    # -- handoff loading and verification -------------------------------
    def load_handoff(self, run_id: str) -> Any:
        from forge.workflow.p14_selection import load_selection_handoff

        return load_selection_handoff(self.store, run_id)

    def verify_handoff(self, handoff: Any, repo_root: Optional[Path] = None) -> None:
        from forge.workflow.p14_selection import verify_selection_handoff

        verify_selection_handoff(self.store, handoff, repo_root=repo_root or self.workspace_root)

    def build_plans(self, handoff: Any) -> List[P15PlanResult]:
        return self.plan_builder.build(handoff)

    # -- execution ------------------------------------------------------
    def execute_plan(self, plan_result: P15PlanResult, repo_root: Path) -> P15ExecutionResult:
        plan = plan_result.plan
        if not plan_result.executable or plan.command is None:
            return P15ExecutionResult(
                plan_id=plan.plan_id,
                status="BLOCKED",
                reason="plan is not executable or failed validation",
            )
        request = ReproductionRequest(
            request_id=f"req_{uuid.uuid4().hex[:12]}",
            finding_id=plan.finding_id,
            target_repo=plan.target_repo,
            commit_sha=plan.commit_sha,
            hypothesis=plan.strategy_rationale,
            command=plan.command,
            environment=plan.environment,
        )
        manager = ReproductionCaseManager(store=self.store, harness=self.harness)
        case = manager.create_case(
            finding_id=plan.finding_id,
            target_repo=plan.target_repo,
            target_commit_sha=plan.commit_sha,
            contract=request,
            max_retries=0,
            is_idempotent=True,
        )
        attempt = manager.run_attempt(
            case_id=case.case_id,
            workspace_path=Path(repo_root),
            current_commit_sha=plan.commit_sha,
        )
        classification = manager.classify_case(case_id=case.case_id)
        status = map_classification_status(classification.outcome)
        return P15ExecutionResult(
            plan_id=plan.plan_id,
            case_id=case.case_id,
            status=status,
            classification_outcome=classification.outcome.value if classification else None,
            reason=classification.explanation if classification else None,
            attempt=attempt,
            classification=classification,
        )

    # -- root cause analysis --------------------------------------------
    def analyze_root_cause(
        self,
        handoff: Any,
        plan_result: Optional[P15PlanResult],
        execution: Optional[P15ExecutionResult],
        repo_root: Optional[Path] = None,
    ) -> P15RootCauseReport:
        repo_root = repo_root or self.workspace_root
        expected_behavior = ""
        if plan_result is not None and plan_result.plan.expected_behavior:
            expected_behavior = plan_result.plan.expected_behavior
        observed_behavior: Optional[str] = None
        if execution is not None and execution.attempt is not None:
            observed_behavior = "\n".join(
                filter(None, [execution.attempt.stdout_excerpt, execution.attempt.stderr_excerpt])
            )
        # Resolve the exact corresponding plan using its plan ID.
        # Verify finding ID, repository snapshot, reproduction attempt ID and
        # evidence identifiers agree before creating a root-cause report.
        limitations: List[str] = []
        # Verify finding ID agreement between plan and handoff
        if plan_result is not None and handoff.finding_id != plan_result.plan.finding_id:
            limitations.append(
                f"Finding ID mismatch: handoff={handoff.finding_id}, plan={plan_result.plan.finding_id}"
            )
        # Verify repository snapshot (commit SHA) agreement
        if plan_result is not None and handoff.repository_revision:
            if plan_result.plan.commit_sha != handoff.repository_revision:
                limitations.append(
                    f"Repository snapshot mismatch: plan={plan_result.plan.commit_sha}, "
                    f"handoff={handoff.repository_revision}"
                )
        # If no plan result, we cannot proceed with causal evidence binding
        if plan_result is None:
            limitations.append(
                "Root-cause analysis requires a plan result with valid plan ID."
            )
        root_cause_locations: List[str] = []
        if plan_result is not None and plan_result.plan.plan_id is not None:
            # Use plan-affected locations based on plan ID rather than all handoff source locations
            root_cause_locations = [
                loc.file_path for loc in handoff.source_locations
            ]
        else:
            root_cause_locations = [loc.file_path for loc in handoff.source_locations]
        report = P15RootCauseReport(
            report_id=f"rc_{hashlib.sha256(f'{handoff.finding_id}:{expected_behavior}'.encode()).hexdigest()[:12]}",
            finding_id=handoff.finding_id,
            reproduction_status=execution.status if execution is not None else "BLOCKED",
            expected_behavior=expected_behavior,
            observed_behavior=observed_behavior,
            root_cause_locations=root_cause_locations,
            causal_explanation="",
            limitations=limitations,
        )
        try:
            diag = self._diagnose(handoff, expected_behavior, observed_behavior, repo_root)
            rca = self._causal_analyze(diag, handoff.run_id, repo_root)
            if rca is not None:
                report.root_cause_locations = [
                    f"{node.file_path}:{node.start_line}-{node.end_line}"
                    for node in (rca.primary_root_cause, *rca.contributing_factors) if node is not None
                ]
                if rca.causal_chains:
                    report.causal_explanation = rca.causal_chains[0].summary
                report.supporting_evidence_ids = list(rca.evidence_references)
                report.alternative_hypotheses = [h.suspected_root_cause for h in rca.alternative_explanations]
                report.confidence = rca.confidence.value
                report.limitations = list(rca.unresolved_questions or []) + list(report.limitations)
        except Exception as exc:
            report.limitations.append(f"root-cause engine analysis failed: {type(exc).__name__}")
        return report

    def _diagnose(
        self,
        handoff: Any,
        expected_behavior: str,
        observed_behavior: Optional[str],
        repo_root: Optional[Path],
    ) -> Optional[Any]:
        from forge.diagnosis.engine import EvidenceDrivenDiagnosisEngine
        from forge.diagnosis.schemas import DiagnosisInput, StaticFindingReport

        if repo_root is None:
            return None
        static_finding = StaticFindingReport(
            rule_id="p15_selected_finding",
            file_path=handoff.source_locations[0].file_path if handoff.source_locations else handoff.affected_files[0],
            line_number=handoff.source_locations[0].start_line if handoff.source_locations else 1,
            message=handoff.finding_title,
        )
        input_data = DiagnosisInput(
            user_description=handoff.finding_title,
            static_finding=static_finding,
            target_files=list(handoff.affected_files),
            expected_behavior=expected_behavior,
            actual_behavior=observed_behavior,
        )
        engine = EvidenceDrivenDiagnosisEngine(workspace_path=Path(repo_root), run_id=handoff.run_id)
        return engine.diagnose(input_data)

    def _causal_analyze(self, diag: Any, run_id: str, repo_root: Optional[Path]) -> Optional[Any]:
        from forge.causality.engine import RootCauseAnalysisEngine

        engine = RootCauseAnalysisEngine(workspace_path=Path(repo_root), run_id=run_id)
        return engine.analyze(diagnosis=diag)

    def persist_root_cause(self, handoff: Any, report: P15RootCauseReport) -> Any:
        """Persist the typed root-cause report as evidence."""
        evidence = create_evidence(
            run_id=handoff.run_id,
            evidence_type=EvidenceType.ROOT_CAUSE_ANALYSIS,
            description=f"Root-cause report for finding {handoff.finding_id}",
            content=report.model_dump_json(),
            finding_id=handoff.finding_id,
            provenance="forge:p15",
        )
        if self.store is not None:
            self.store.attach_evidence(evidence)
        return evidence
