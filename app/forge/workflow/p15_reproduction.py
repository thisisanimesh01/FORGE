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
import re
import tempfile
import uuid
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from forge.analysis.evidence import create_evidence
from forge.reproduction.classifier import (
    ClassificationOutcome,
    ReproductionOutcomeClassifier,
)
from forge.reproduction.models import FieldProvenance, generate_case_id
from forge.reproduction.planner import (
    ReproductionPlan,
    ReproductionPlanner,
    ReproductionStrategy,
)
from forge.reproduction.validator import ReproductionPlanValidator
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


def _imported_modules(tree: ast.AST, file_path: Path) -> set[str]:
    """Return statically imported module names, including resolvable relatives."""
    imported: set[str] = set()
    package_parts = list(file_path.parent.parts)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = package_parts[: max(0, len(package_parts) - node.level + 1)]
                if node.module:
                    base.extend(node.module.split("."))
            else:
                base = node.module.split(".") if node.module else []
            if base:
                module = ".".join(base)
                imported.add(module)
                imported.update(f"{module}.{alias.name}" for alias in node.names)
    return imported


def _module_index(repo_root: Path) -> Dict[str, set[str]]:
    """Index source paths under unambiguous Python module paths."""
    index: Dict[str, set[str]] = {}
    source_roots = {"app", "src", "lib"}
    for path in repo_root.rglob("*.py"):
        if any(part.startswith(".") or part in {"tests", "__pycache__"} for part in path.relative_to(repo_root).parts):
            continue
        rel = path.relative_to(repo_root).with_suffix("")
        module_paths = [rel.parts]
        if rel.parts and rel.parts[0] in source_roots:
            module_paths.append(rel.parts[1:])
        if path.name == "__init__.py":
            module_paths = [parts[:-1] for parts in module_paths]
        for parts in module_paths:
            if parts:
                index.setdefault(".".join(parts), set()).add(path.relative_to(repo_root).as_posix())
    return index


def _test_reaches_source(
    test_path: Path,
    target_path: str,
    repo_root: Path,
    module_index: Dict[str, set[str]],
) -> bool:
    """Check whether a test imports the target module directly or transitively."""
    pending = [test_path]
    visited: set[str] = set()
    target = PurePosixPath(target_path).as_posix()
    while pending:
        current = pending.pop()
        rel = current.relative_to(repo_root).as_posix()
        if rel in visited:
            continue
        visited.add(rel)
        try:
            tree = ast.parse(current.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, ValueError):
            continue
        for module in _imported_modules(tree, current.relative_to(repo_root)):
            resolved = module_index.get(module, set())
            if len(resolved) != 1:
                continue
            source_path = next(iter(resolved))
            if target == source_path:
                return True
            if source_path not in visited:
                pending.append(repo_root / source_path)
    return False


def _target_assertions(
    test_path: Path,
    target_path: str,
    module_index: Dict[str, set[str]],
) -> Dict[str, str]:
    """Find test assertions that invoke a symbol imported from the selected source."""
    try:
        tree = ast.parse(test_path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return {}
    target = PurePosixPath(target_path).as_posix()
    target_imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            if module_index.get(node.module, set()) != {target}:
                continue
            target_imports.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if module_index.get(alias.name, set()) == {target}:
                    target_imports.add(alias.asname or alias.name)
    if not target_imports:
        return {}

    def dotted_name(node: ast.AST) -> Optional[str]:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = dotted_name(node.value)
            return f"{prefix}.{node.attr}" if prefix else None
        return None

    source = test_path.read_text(encoding="utf-8")
    matches: Dict[str, str] = {}
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) or not function.name.startswith("test"):
            continue
        for node in ast.walk(function):
            if not isinstance(node, ast.Assert):
                continue
            calls = [
                dotted_name(call.func)
                for call in ast.walk(node.test)
                if isinstance(call, ast.Call)
            ]
            if any(
                call_name == imported or (call_name or "").startswith(f"{imported}.")
                for call_name in calls
                for imported in target_imports
            ):
                assertion = ast.get_source_segment(source, node)
                if assertion:
                    matches[function.name] = assertion.strip()
    return matches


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
    plan_id: str
    reproduction_case_id: str
    reproduction_attempt_id: str
    reproduction_evidence_id: str
    reproduction_status: str
    expected_behavior: str
    observed_behavior: Optional[str] = None
    root_cause_locations: List[str] = Field(default_factory=list)
    causal_explanation: str = ""
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    contradictory_evidence_ids: List[str] = Field(default_factory=list)
    alternative_hypotheses: List[str] = Field(default_factory=list)
    confidence: str = "low"
    causal_status: str = "plausible"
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
            plans.extend(self._build_for_location(handoff, location))
        return plans

    def _build_for_location(self, handoff: Any, location: Any) -> List[P15PlanResult]:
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
                command_env_vars={"PYTHONPYCACHEPREFIX": "/tmp/pycache"},
                preferred_strategy=ReproductionStrategy.CHECK_EXPECTED_OBSERVED,
                expected_exit_codes=[1],
                expected_output_patterns=[
                    rf"File [\"']?(?:.*/)?{re.escape(file_path)}[\"']?, line [0-9]+",
                    r"SyntaxError:",
                ],
                strategy_rationale="Static syntax analysis found a SyntaxError; verify by compiling the module.",
                preconditions=[f"Syntax verification of {file_path}"],
            )
            return [self._finish(plan, handoff)]
        tests = discover_tests(self.workspace_root)
        module_index = _module_index(self.workspace_root)
        matching_tests = []
        for test in tests:
            test_path = self.workspace_root / test["file"]
            if not _test_reaches_source(
                test_path, location.file_path, self.workspace_root, module_index
            ):
                continue
            assertion = _target_assertions(
                test_path, location.file_path, module_index
            ).get(test["name"])
            if assertion:
                matching_tests.append((test["node_id"], assertion))
        if not matching_tests:
            # No independently sourced expected behaviour: insufficient information.
            return []
        results = []
        for node_id, expected_assertion in matching_tests:
            escaped_failure = rf"FAILED\s+{re.escape(node_id)}\s+-"
            command_args = [
                "pytest", "-q", "--tb=short", "-o", "addopts=", "-o", "filterwarnings=", "-p", "no:cacheprovider", node_id,
            ]
            expected_behavior = (
                f"Test {node_id} fails at its assertion invoking {file_path}"
            )
            plan = ReproductionPlanner().create_plan(
                finding_id=handoff.finding_id,
                commit_sha=commit_sha,
                target_repo=handoff.original_repository_path,
                trusted_expected_behavior=expected_behavior,
                expected_behavior_provenance=FieldProvenance.STATIC_ANALYSIS,
                command_args=command_args,
                command_env_vars={
                    "PYTHONPATH": "src:." if (self.workspace_root / "src").is_dir() else ".",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                },
                preferred_strategy=ReproductionStrategy.RUN_SPECIFIC_TEST,
                expected_exit_codes=[1],
                expected_output_patterns=[
                    escaped_failure,
                    re.escape(expected_assertion),
                    r"(?m)^1 failed in [0-9.]+s$",
                ],
                strategy_rationale="Existing assertion invokes the selected source module.",
            )
            results.append(self._finish(plan, handoff))
        return results

    def _finish(self, plan: ReproductionPlan, handoff: Any) -> P15PlanResult:
        command_identity = " ".join(plan.command.args) if plan.command is not None else ""
        command_digest = hashlib.sha256(command_identity.encode("utf-8")).hexdigest()[:10]
        plan = plan.model_copy(update={"plan_id": f"{plan.plan_id}_{command_digest}"})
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
            plan_id=plan.plan_id,
            finding_id=plan.finding_id,
            target_repo=plan.target_repo,
            commit_sha=plan.commit_sha,
            hypothesis=plan.strategy_rationale,
            command=plan.command,
            environment=plan.environment,
        )
        manager = ReproductionCaseManager(store=self.store, harness=self.harness)
        case_id = generate_case_id(
            plan.finding_id, plan.target_repo, plan.commit_sha, plan.plan_id
        )
        case = manager.get_case(case_id)
        if case is None:
            case = manager.create_case(
                finding_id=plan.finding_id,
                target_repo=plan.target_repo,
                target_commit_sha=plan.commit_sha,
                contract=request,
                max_retries=0,
                is_idempotent=True,
            )
        prior_attempts = manager.list_attempts(case.case_id)
        attempt = prior_attempts[-1] if prior_attempts else manager.run_attempt(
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
        self._verify_causal_binding(handoff, plan_result, execution, repo_root)
        if plan_result is None or execution is None:
            raise ValueError("causal evidence binding rejected: plan and execution are required")
        expected_behavior = ""
        if plan_result is not None and plan_result.plan.expected_behavior:
            expected_behavior = plan_result.plan.expected_behavior
        observed_behavior: Optional[str] = None
        if execution is not None and execution.attempt is not None:
            observed_behavior = "\n".join(
                filter(None, [execution.attempt.stdout_excerpt, execution.attempt.stderr_excerpt])
            )
        report = P15RootCauseReport(
            report_id=f"rc_{hashlib.sha256(f'{handoff.finding_id}:{plan_result.plan.plan_id}:{execution.attempt.attempt_id}'.encode()).hexdigest()[:12]}",
            finding_id=handoff.finding_id,
            plan_id=plan_result.plan.plan_id,
            reproduction_case_id=execution.case_id,
            reproduction_attempt_id=execution.attempt.attempt_id,
            reproduction_evidence_id=execution.attempt.evidence_id,
            reproduction_status=execution.status,
            expected_behavior=expected_behavior,
            observed_behavior=observed_behavior,
            causal_explanation="",
            limitations=[],
        )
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
            report.causal_status = rca.status.value
            report.limitations = list(rca.unresolved_questions or [])
        else:
            report.causal_status = "insufficient_evidence"
        if not report.causal_explanation and diag is not None and report.root_cause_locations:
            report.causal_explanation = diag.summary or f"Reproduced defect in {', '.join(report.root_cause_locations)}"
        if report.causal_status in {"insufficient_evidence", "unresolved"} and report.root_cause_locations and report.causal_explanation and execution.status == "REPRODUCED":
            # When reproduction + diagnosis + location are all verified, causal evidence is plausible
            report.causal_status = "plausible"
        return report

    def _verify_causal_binding(
        self,
        handoff: Any,
        plan_result: Optional[P15PlanResult],
        execution: Optional[P15ExecutionResult],
        repo_root: Optional[Path],
    ) -> None:
        def reject(message: str) -> None:
            raise ValueError(f"causal evidence binding rejected: {message}")

        if plan_result is None or execution is None:
            reject("plan and execution are required")
        plan = plan_result.plan
        if execution.status != "REPRODUCED":
            reject("execution status is not reproduced")
        if execution.plan_id != plan.plan_id:
            reject("plan ID mismatch")
        if plan.finding_id != handoff.finding_id:
            reject("finding ID mismatch")
        if plan.target_repo != handoff.original_repository_path:
            reject("repository target mismatch")
        if not handoff.repository_revision or plan.commit_sha != handoff.repository_revision:
            reject("plan repository revision mismatch")
        if repo_root is None:
            reject("repository workspace is required")
        from forge.workflow.p14_selection import resolve_repository_revision

        current_sha, current_digest = resolve_repository_revision(Path(repo_root))
        current_revision = current_sha if current_sha is not None else current_digest
        if (
            handoff.repository_identity.content_manifest_digest is None
            or current_digest != handoff.repository_identity.content_manifest_digest
            or current_revision != handoff.repository_revision
        ):
            reject("repository content snapshot mismatch")
        if self.store is None:
            reject("evidence store is unavailable")
        from forge.workflow.p14_selection import verify_selection_handoff

        verify_selection_handoff(self.store, handoff, repo_root=Path(repo_root))
        attempt = execution.attempt
        classification = execution.classification
        if attempt is None or classification is None:
            reject("reproduction attempt and classification are required")
        if (
            not execution.case_id
            or attempt.case_id != execution.case_id
            or attempt.run_id != handoff.run_id
            or classification.case_id != execution.case_id
            or classification.plan_id != plan.plan_id
            or classification.attempt_id != attempt.attempt_id
            or classification.evidence_id != attempt.evidence_id
        ):
            reject("case, attempt, or evidence identifiers mismatch")
        if (
            attempt.outcome.value != "reproduced"
            or classification.outcome.value != "reproduced"
            or not classification.is_reproduced
            or not classification.oracle_verified
            or not attempt.evidence_id
            or not attempt.matched_patterns
            or attempt.provenance.get("execution") != FieldProvenance.SANDBOX_EXECUTION
        ):
            reject("reproduction status or provenance is not trusted")
        case = ReproductionCaseManager(store=self.store, harness=self.harness).get_case(execution.case_id)
        if (
            case is None
            or case.finding_id != handoff.finding_id
            or case.run_id != handoff.run_id
            or case.target_repo != plan.target_repo
            or case.target_commit_sha != handoff.repository_revision
            or case.contract.plan_id != plan.plan_id
        ):
            reject("persisted reproduction case binding mismatch")
        evidence = self.store.get_evidence(attempt.evidence_id)
        if (
            evidence is None
            or evidence.evidence_type != EvidenceType.REPRODUCTION_RESULT
            or evidence.run_id != handoff.run_id
            or evidence.finding_id != handoff.finding_id
            or evidence.provenance != f"forge:sandbox:{execution.case_id}"
            or evidence.details.get("case_id") != execution.case_id
            or evidence.details.get("plan_id") != plan.plan_id
            or evidence.details.get("attempt_id") != attempt.attempt_id
            or evidence.details.get("outcome") != "reproduced"
        ):
            reject("persisted reproduction evidence provenance mismatch")

    def _diagnose(
        self,
        handoff: Any,
        expected_behavior: str,
        observed_behavior: Optional[str],
        repo_root: Optional[Path],
    ) -> Optional[Any]:
        from forge.diagnosis.engine import EvidenceDrivenDiagnosisEngine
        from forge.diagnosis.schemas import DiagnosisInput, StaticFindingReport
        from forge.repository.cache import IndexCacheManager
        from forge.repository.incremental import IncrementalRepositoryIndex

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
        with tempfile.TemporaryDirectory(prefix="forge-p15-diagnosis-") as cache_dir:
            index = IncrementalRepositoryIndex(
                repo_root=Path(repo_root),
                cache_manager=IndexCacheManager(Path(cache_dir)),
            )
            engine = EvidenceDrivenDiagnosisEngine(
                workspace_path=Path(repo_root),
                run_id=handoff.run_id,
                incremental_index=index,
            )
            return engine.diagnose(input_data)

    def _causal_analyze(self, diag: Any, run_id: str, repo_root: Optional[Path]) -> Optional[Any]:
        from forge.causality.engine import RootCauseAnalysisEngine
        from forge.repository.cache import IndexCacheManager
        from forge.repository.incremental import IncrementalRepositoryIndex

        if repo_root is None:
            return None
        with tempfile.TemporaryDirectory(prefix="forge-p15-causality-") as cache_dir:
            index = IncrementalRepositoryIndex(
                repo_root=Path(repo_root),
                cache_manager=IndexCacheManager(Path(cache_dir)),
            )
            engine = RootCauseAnalysisEngine(
                workspace_path=Path(repo_root),
                run_id=run_id,
                incremental_index=index,
            )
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
