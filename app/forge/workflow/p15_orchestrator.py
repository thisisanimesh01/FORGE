"""Phase 15 M3: Comprehensive Verification and Controlled Repair Retries.

Bounded, evidence-driven autonomous repair orchestration service that reuses:
- P15RepairService (handoff validation, planning, patch validation, regression test, verification)
- IntelligentTestSelector & discover_tests (risk-based comprehensive check selection)
- VerificationSandbox & DeterministicRegressionEngine (isolated baseline vs patched checks)
- ForgeStore (restart-safe session & dossier persistence)

This module never modifies target production files on the host repository.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import resource
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
import uuid

from pydantic import BaseModel, ConfigDict, Field

from forge.analysis.evidence import create_evidence
from forge.config import redact_secrets
from forge.llm.models import LLMRequest
from forge.llm.provider import LLMProvider, LLMTimeoutError, LLMUnavailableError
from forge.repair_execution.schemas import RepairPatch
from forge.repair_planning.schemas import RepairPlan
from forge.repair_verification.schemas import (
    SelectedCheck,
    TestScopeCategory,
    VerificationPolicy,
)
from forge.repair_verification.test_selection import IntelligentTestSelector
from forge.sandbox.adapter import Sandbox
from forge.schemas import EvidenceType
from forge.workflow.p14_selection import SelectionHandoff, compute_content_manifest_digest
from forge.workflow.p15_repair import (
    P15CandidatePatchRecord,
    P15RegressionTestArtifact,
    P15RepairDossier,
    P15RepairHandoffError,
    P15RepairService,
    _bound_log,
)
from forge.workflow.p15_reproduction import (
    P15ExecutionResult,
    P15PlanResult,
    P15RootCauseReport,
    _module_index,
    _test_reaches_source,
    discover_tests,
)

P15_REPAIR_SESSION_PROVENANCE = "forge:p15:repair_session"
MAX_FEEDBACK_CHARS = 1_200


class P15FailureCause(str, Enum):
    """Structured failure classification for repair attempts."""

    NONE = "none"
    WRONG_PATCH = "wrong_patch"
    INTRODUCED_REGRESSION = "introduced_regression"
    MALFORMED_PATCH = "malformed_patch"
    OUT_OF_SCOPE_PATCH = "out_of_scope_patch"
    DUPLICATE_PATCH = "duplicate_patch"
    PROVIDER_FAILURE = "provider_failure"
    PROVIDER_TIMEOUT = "provider_timeout"
    SANDBOX_UNAVAILABLE = "sandbox_unavailable"
    MISSING_DEPENDENCY = "missing_dependency"
    UNRELATED_BASELINE_FAILURE = "unrelated_baseline_failure"
    STALE_EVIDENCE = "stale_evidence"
    SNAPSHOT_CHANGED = "snapshot_changed"
    VERIFICATION_TIMEOUT = "verification_timeout"
    BUDGET_EXHAUSTED = "budget_exhausted"


_RETRYABLE_CAUSES = {
    P15FailureCause.WRONG_PATCH,
    P15FailureCause.INTRODUCED_REGRESSION,
    P15FailureCause.MALFORMED_PATCH,
    P15FailureCause.OUT_OF_SCOPE_PATCH,
    P15FailureCause.DUPLICATE_PATCH,
    P15FailureCause.PROVIDER_FAILURE,
}


class P15RepairBudgetConfig(BaseModel):
    """Conservative, configurable resource and retry limits."""

    model_config = ConfigDict(extra="forbid")

    max_attempts: int = Field(default=3, ge=1, le=5)
    model_timeout_seconds: float = Field(default=180.0, gt=0.0)
    verification_command_timeout_seconds: float = Field(default=180.0, gt=0.0)
    total_session_timeout_seconds: float = Field(default=900.0, gt=0.0)


class P15ComprehensiveVerificationPlan(BaseModel):
    """Risk-based verification plan binding checks, snapshot, and policy."""

    plan_digest: str
    snapshot_digest: str
    regression_test_digest: str
    selected_checks: List[SelectedCheck] = Field(default_factory=list)
    excluded_checks: Dict[str, str] = Field(default_factory=dict)
    rationale: str = ""


class P15RepairAttemptRecord(BaseModel):
    """Evidence-bound record for a single candidate repair attempt."""

    attempt_number: int
    patch_id: Optional[str] = None
    patch_digest: Optional[str] = None
    regression_test_digest: Optional[str] = None
    verification_status: str
    failure_cause: P15FailureCause = P15FailureCause.NONE
    failure_reason: Optional[str] = None
    sanitized_feedback: Optional[str] = None
    verification_commands: List[List[str]] = Field(default_factory=list)
    check_outcomes: Dict[str, Dict[str, str]] = Field(default_factory=dict)
    duration_ms: float = 0.0
    model_latency_ms: float = 0.0
    verification_duration_ms: float = 0.0
    provider_name: Optional[str] = None
    model_name: Optional[str] = None
    provenance: str = "deterministic"


class P15RepairSession(BaseModel):
    """Restart-safe persisted state for a bounded autonomous repair session."""

    session_id: str
    run_id: str
    finding_id: str
    reproduction_evidence_ids: List[str] = Field(default_factory=list)
    root_cause_report_id: str
    repository_snapshot_digest: str
    repair_strategy_id: str
    budget: P15RepairBudgetConfig = Field(default_factory=P15RepairBudgetConfig)
    remaining_attempts: int
    request_count: int = 0
    provider_name: Optional[str] = None
    model_name: Optional[str] = None
    seen_patch_digests: List[str] = Field(default_factory=list)
    attempts: List[P15RepairAttemptRecord] = Field(default_factory=list)
    status: str = Field(
        default="IN_PROGRESS",
        description="IN_PROGRESS, VERIFIED_FIXED, EXHAUSTED, BLOCKED, SANDBOX_UNAVAILABLE, or CANCELLED",
    )
    termination_reason: Optional[str] = None
    total_duration_ms: float = 0.0
    peak_process_rss_bytes: int = 0
    final_dossier: Optional[P15RepairDossier] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _process_peak_rss_bytes() -> int:
    """Return host Python process peak RSS in bytes (not total host or Docker memory)."""
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return int(rss)
    return int(rss) * 1024


def build_comprehensive_verification_plan(
    handoff: SelectionHandoff,
    regression_test: P15RegressionTestArtifact,
    repo_root: Path,
    policy: VerificationPolicy,
) -> P15ComprehensiveVerificationPlan:
    """Construct a risk-based verification plan from repository structure and policy."""
    repo_root = Path(repo_root).resolve()
    snapshot_digest = compute_content_manifest_digest(repo_root)
    reg_digest = regression_test.test_digest or hashlib.sha256(
        regression_test.test_code.encode("utf-8")
    ).hexdigest()

    checks: List[SelectedCheck] = [
        SelectedCheck(
            check_id=f"reg_{Path(regression_test.test_file).stem}",
            category=TestScopeCategory.REGRESSION,
            command=[
                "pytest", "-q", "--tb=short",
                "-o", "addopts=", "-o", "filterwarnings=",
                "-p", "no:cacheprovider",
                regression_test.test_file,
            ],
            target_files=list(handoff.affected_files),
            is_required=True,
            rationale="Defect-specific regression test verifying expected behaviour.",
        )
    ]
    excluded: Dict[str, str] = {}

    py_affected = [f for f in handoff.affected_files if f.endswith(".py")]
    if py_affected:
        checks.append(
            SelectedCheck(
                check_id="static_py_compile",
                category=TestScopeCategory.STATIC_ANALYSIS,
                command=["python", "-m", "py_compile", *py_affected],
                target_files=py_affected,
                is_required=True,
                rationale="Verify Python syntax compilation of affected source files.",
            )
        )

    module_index = _module_index(repo_root)
    node_ids: List[str] = []
    seen_nodes: set[str] = set()
    file_reaches: Dict[str, bool] = {}
    for test in discover_tests(repo_root):
        tfile = test["file"]
        reaches = file_reaches.get(tfile)
        if reaches is None:
            test_path = repo_root / tfile
            reaches = any(_test_reaches_source(test_path, af, repo_root, module_index) for af in handoff.affected_files)
            file_reaches[tfile] = reaches
        if reaches:
            nid = test["node_id"]
            if nid not in seen_nodes:
                seen_nodes.add(nid)
                node_ids.append(nid)

    batch_size = 120
    for idx in range(0, len(node_ids), batch_size):
        batch = node_ids[idx : idx + batch_size]
        batch_num = (idx // batch_size) + 1
        checks.append(
            SelectedCheck(
                check_id=f"targeted_batch_{batch_num}",
                category=TestScopeCategory.TARGETED,
                command=[
                    "pytest", "-q", "--tb=short",
                    "-o", "addopts=", "-o", "filterwarnings=",
                    "-p", "no:cacheprovider",
                    *batch,
                ],
                target_files=list(handoff.affected_files),
                is_required=False,
                rationale=f"Batched existing unit/integration tests reaching affected module ({len(batch)} tests).",
            )
        )

    selector = IntelligentTestSelector(workspace_path=repo_root, policy=policy)
    _, _, sel_excluded, _, sel_rationale = selector.select_checks(modified_files=list(handoff.affected_files))
    excluded.update(sel_excluded)

    seed = json.dumps(
        {
            "snapshot": snapshot_digest,
            "reg_digest": reg_digest,
            "commands": [c.command for c in checks],
            "timeout": policy.timeout_seconds,
            "network_disabled": policy.network_disabled,
        },
        sort_keys=True,
    )
    plan_digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return P15ComprehensiveVerificationPlan(
        plan_digest=plan_digest,
        snapshot_digest=snapshot_digest,
        regression_test_digest=reg_digest,
        selected_checks=checks,
        excluded_checks=excluded,
        rationale=sel_rationale,
    )


def _classify_failure(dossier: P15RepairDossier) -> P15FailureCause:
    status = dossier.actual_verification_status
    reason = (dossier.failure_reason or "").lower()
    if status == "VERIFIED_FIXED":
        return P15FailureCause.NONE
    if status == "SANDBOX_UNAVAILABLE":
        return P15FailureCause.SANDBOX_UNAVAILABLE
    if "missing testing dependencies" in reason:
        return P15FailureCause.MISSING_DEPENDENCY
    if "regression in existing tests" in reason:
        return P15FailureCause.INTRODUCED_REGRESSION
    if "did not fail on defective baseline" in reason or "collection_error does not match" in reason:
        return P15FailureCause.UNRELATED_BASELINE_FAILURE
    if "timed out" in reason or "crashed" in reason:
        return P15FailureCause.VERIFICATION_TIMEOUT
    if "scope violation" in reason:
        return P15FailureCause.OUT_OF_SCOPE_PATCH
    return P15FailureCause.WRONG_PATCH


def _sanitize_feedback(attempt: P15RepairAttemptRecord) -> str:
    """Construct bounded, secret-redacted feedback for the next model attempt."""
    msg = (
        f"Previous attempt #{attempt.attempt_number} failed "
        f"({attempt.failure_cause.value}): {attempt.failure_reason or 'verification failed'}."
    )
    return _bound_log(msg, MAX_FEEDBACK_CHARS)


class P15RepairOrchestrator:
    """Bounded, restart-safe orchestrator for comprehensive verification and retries."""

    def __init__(
        self,
        store: Optional[Any] = None,
        workspace_root: Optional[Path] = None,
        sandbox: Optional[Sandbox] = None,
        budget: Optional[P15RepairBudgetConfig] = None,
    ) -> None:
        self.store = store
        self.workspace_root = workspace_root.resolve() if workspace_root else None
        self.sandbox = sandbox
        self.budget = budget or P15RepairBudgetConfig()
        self._baseline_cache: Dict[str, Any] = {}
        self.repair_service = P15RepairService(
            store=store,
            workspace_root=self.workspace_root,
            sandbox=sandbox,
        )

    def run_repair_session(
        self,
        handoff: SelectionHandoff,
        plan_result: P15PlanResult,
        execution: P15ExecutionResult,
        root_cause: P15RootCauseReport,
        repo_root: Path,
        *,
        provider: Optional[LLMProvider] = None,
        provider_name: Optional[str] = None,
        model_name: Optional[str] = None,
        candidate_diffs: Optional[List[str]] = None,
        patch_provenance: Optional[str] = None,
        existing_session: Optional[P15RepairSession] = None,
        cancel_check: Optional[Callable[[], bool]] = None,
    ) -> P15RepairSession:
        """Execute or resume a bounded autonomous repair session."""
        repo_root = Path(repo_root).resolve()
        session_t0 = time.perf_counter()

        # Validate handoff before touching anything
        try:
            self.repair_service.validate_reproduction_to_repair_handoff(
                handoff, plan_result, execution, root_cause, repo_root=repo_root
            )
        except P15RepairHandoffError as exc:
            snapshot_digest = compute_content_manifest_digest(repo_root) if repo_root.is_dir() else ""
            session = P15RepairSession(
                session_id=f"rsess_{uuid.uuid4().hex[:12]}",
                run_id=handoff.run_id,
                finding_id=handoff.finding_id,
                reproduction_evidence_ids=[root_cause.reproduction_evidence_id],
                root_cause_report_id=root_cause.report_id,
                repository_snapshot_digest=snapshot_digest,
                repair_strategy_id="none",
                budget=self.budget,
                remaining_attempts=0,
                provider_name=provider_name,
                model_name=model_name,
                status="BLOCKED",
                termination_reason=redact_secrets(str(exc)),
                peak_process_rss_bytes=_process_peak_rss_bytes(),
            )
            self.persist_repair_session(handoff, session)
            return session

        repair_plan: RepairPlan = self.repair_service.build_repair_plan(
            handoff, root_cause, repo_root=repo_root
        )
        baseline_snapshot_digest = compute_content_manifest_digest(repo_root)

        if existing_session is not None:
            if existing_session.repository_snapshot_digest != baseline_snapshot_digest:
                raise ValueError("Cannot resume repair session: repository snapshot digest changed.")
            if existing_session.status in {"VERIFIED_FIXED", "EXHAUSTED", "BLOCKED", "TIMEOUT"}:
                return existing_session
            session = existing_session.model_copy(deep=True)
        else:
            session = P15RepairSession(
                session_id=f"rsess_{uuid.uuid4().hex[:12]}",
                run_id=handoff.run_id,
                finding_id=handoff.finding_id,
                reproduction_evidence_ids=[root_cause.reproduction_evidence_id],
                root_cause_report_id=root_cause.report_id,
                repository_snapshot_digest=baseline_snapshot_digest,
                repair_strategy_id=repair_plan.selected_strategy_id or "strat_default",
                budget=self.budget,
                remaining_attempts=self.budget.max_attempts,
                provider_name=provider_name,
                model_name=model_name,
                status="IN_PROGRESS",
            )
            self.persist_repair_session(handoff, session)

        consumed_prior_s = max(0.0, session.total_duration_ms / 1000.0)
        remaining_budget_s = max(0.0, self.budget.total_session_timeout_seconds - consumed_prior_s)
        session_deadline = time.monotonic() + remaining_budget_s

        policy = VerificationPolicy(
            timeout_seconds=int(min(600, max(1, self.budget.verification_command_timeout_seconds))),
        )
        feedback: Optional[str] = (
            session.attempts[-1].sanitized_feedback if session.attempts else None
        )

        while session.remaining_attempts > 0:
            if cancel_check is not None and cancel_check():
                session.status = "CANCELLED"
                session.termination_reason = "Repair session cancelled by operator."
                break

            if time.monotonic() >= session_deadline:
                session.status = "TIMEOUT"
                session.termination_reason = "Total repair session timeout budget exceeded."
                break

            # Re-verify snapshot hasn't changed between attempts
            if compute_content_manifest_digest(repo_root) != session.repository_snapshot_digest:
                session.status = "BLOCKED"
                session.termination_reason = "Repository snapshot changed during repair session."
                break

            attempt_num = len(session.attempts) + 1
            attempt_t0 = time.perf_counter()
            model_ms = 0.0
            verif_ms = 0.0

            # Determine candidate diff (scripted list or provider/deterministic)
            custom_diff: Optional[str] = None
            if candidate_diffs is not None:
                idx = attempt_num - 1
                if idx < len(candidate_diffs):
                    custom_diff = candidate_diffs[idx]

            # 1. Generate & validate candidate patch
            patch: Optional[RepairPatch] = None
            patch_rec: Optional[P15CandidatePatchRecord] = None
            model_test_code: Optional[str] = None
            try:
                m_t0 = time.perf_counter()
                remaining_for_model = session_deadline - time.monotonic()
                if provider is not None and custom_diff is None and remaining_for_model <= 0:
                    session.status = "TIMEOUT"
                    session.termination_reason = "Total repair session timeout budget exceeded before model generation."
                    break
                effective_model_timeout = min(self.budget.model_timeout_seconds, max(0.05, remaining_for_model))
                if custom_diff is None and provider is not None and feedback:
                    patch, patch_rec, model_test_code = self._generate_with_feedback(
                        handoff=handoff,
                        root_cause=root_cause,
                        repair_plan=repair_plan,
                        repo_root=repo_root,
                        provider=provider,
                        provider_name=provider_name,
                        model_name=model_name,
                        feedback=feedback,
                        timeout_seconds=effective_model_timeout,
                        deadline_monotonic=session_deadline,
                    )
                else:
                    patch, patch_rec, model_test_code = self.repair_service.generate_candidate_patch(
                        handoff,
                        root_cause,
                        repair_plan,
                        repo_root,
                        provider=provider if custom_diff is None else None,
                        provider_name=provider_name,
                        model_name=model_name,
                        custom_diff=custom_diff,
                        patch_provenance=patch_provenance,
                        timeout_seconds=effective_model_timeout,
                        deadline_monotonic=session_deadline,
                    )
                if provider is not None and custom_diff is None:
                    session.request_count += 1
                    model_ms = (time.perf_counter() - m_t0) * 1000.0
            except (LLMTimeoutError, LLMUnavailableError) as exc:
                cause = (
                    P15FailureCause.PROVIDER_TIMEOUT
                    if isinstance(exc, LLMTimeoutError)
                    else P15FailureCause.PROVIDER_FAILURE
                )
                if provider is not None and custom_diff is None:
                    session.request_count += 1
                rec = P15RepairAttemptRecord(
                    attempt_number=attempt_num,
                    verification_status="BLOCKED",
                    failure_cause=cause,
                    failure_reason=redact_secrets(str(exc)),
                    duration_ms=round((time.perf_counter() - attempt_t0) * 1000.0, 2),
                    model_latency_ms=round((time.perf_counter() - m_t0) * 1000.0, 2),
                    provider_name=provider_name,
                    model_name=model_name,
                    provenance="genuine_model" if provider_name != "fake" else "simulated_fixture",
                )
                rec.sanitized_feedback = _sanitize_feedback(rec)
                feedback = rec.sanitized_feedback
                session.attempts.append(rec)
                session.remaining_attempts -= 1
                if cause == P15FailureCause.PROVIDER_TIMEOUT:
                    session.status = "TIMEOUT" if time.monotonic() >= session_deadline else "BLOCKED"
                    session.termination_reason = rec.failure_reason
                    break
                self.persist_repair_session(handoff, session)
                continue
            except Exception as exc:
                msg = redact_secrets(str(exc))
                if provider is not None and custom_diff is None:
                    session.request_count += 1
                cause = (
                    P15FailureCause.OUT_OF_SCOPE_PATCH
                    if "scope" in msg.lower() or "protected" in msg.lower() or "traversal" in msg.lower()
                    else P15FailureCause.MALFORMED_PATCH
                )
                rec = P15RepairAttemptRecord(
                    attempt_number=attempt_num,
                    verification_status="REJECTED",
                    failure_cause=cause,
                    failure_reason=msg,
                    duration_ms=round((time.perf_counter() - attempt_t0) * 1000.0, 2),
                    provider_name=provider_name,
                    model_name=model_name,
                    provenance=patch_provenance or ("genuine_model" if provider and provider_name != "fake" else "deterministic"),
                )
                rec.sanitized_feedback = _sanitize_feedback(rec)
                feedback = rec.sanitized_feedback
                session.attempts.append(rec)
                session.remaining_attempts -= 1
                self.persist_repair_session(handoff, session)
                continue

            # 2. Duplicate candidate detection
            if patch.patch_digest in session.seen_patch_digests:
                rec = P15RepairAttemptRecord(
                    attempt_number=attempt_num,
                    patch_id=patch.patch_id,
                    patch_digest=patch.patch_digest,
                    verification_status="REJECTED",
                    failure_cause=P15FailureCause.DUPLICATE_PATCH,
                    failure_reason=f"Duplicate candidate patch digest '{patch.patch_digest[:12]}' rejected.",
                    duration_ms=round((time.perf_counter() - attempt_t0) * 1000.0, 2),
                    model_latency_ms=round(model_ms, 2),
                    provider_name=provider_name,
                    model_name=model_name,
                    provenance=patch_rec.provenance,
                )
                rec.sanitized_feedback = _sanitize_feedback(rec)
                feedback = rec.sanitized_feedback
                session.attempts.append(rec)
                session.remaining_attempts -= 1
                self.persist_repair_session(handoff, session)
                continue

            session.seen_patch_digests.append(patch.patch_digest)

            # 3. Generate/validate evidence-bound regression test
            try:
                reg_test = self.repair_service.generate_regression_test(
                    handoff,
                    plan_result,
                    root_cause,
                    repo_root,
                    custom_test_code=model_test_code,
                    provenance="genuine_model" if model_test_code else "deterministic",
                )
            except ValueError:
                reg_test = self.repair_service.generate_regression_test(
                    handoff,
                    plan_result,
                    root_cause,
                    repo_root,
                    custom_test_code=None,
                    provenance="deterministic",
                )

            comp_plan = build_comprehensive_verification_plan(
                handoff=handoff,
                regression_test=reg_test,
                repo_root=repo_root,
                policy=policy,
            )

            # 4. Run isolated before-and-after verification executing comp_plan
            v_t0 = time.perf_counter()
            remaining_for_verif = session_deadline - time.monotonic()
            if remaining_for_verif <= 0:
                session.status = "TIMEOUT"
                session.termination_reason = "Total session timeout exceeded before verification."
                break
            verif_policy = VerificationPolicy(
                timeout_seconds=max(1, min(int(self.budget.verification_command_timeout_seconds), int(remaining_for_verif))),
                network_disabled=policy.network_disabled if policy else True,
                memory_limit_mb=policy.memory_limit_mb if policy else 512,
                cpu_quota=policy.cpu_quota if policy else 1.0,
                pids_limit=policy.pids_limit if policy else 64,
                allowed_executables=policy.allowed_executables if policy else ["pytest", "python", "python3"],
            )
            dossier = self.repair_service.verify_candidate_repair(
                handoff,
                plan_result,
                root_cause,
                repair_plan,
                patch,
                patch_rec,
                reg_test,
                repo_root,
                policy=verif_policy,
                checks_override=comp_plan.selected_checks,
                baseline_cache=getattr(self, "_baseline_cache", None),
                deadline_monotonic=session_deadline,
            )
            verif_ms = (time.perf_counter() - v_t0) * 1000.0

            cause = _classify_failure(dossier)
            check_outcomes = (
                dict(dossier.before_and_after_results.relevant_existing_outcomes)
                if dossier.before_and_after_results is not None
                else {}
            )
            executed_cmds = (
                [c.command for c in comp_plan.selected_checks]
                if dossier.before_and_after_results is not None
                else []
            )
            rec = P15RepairAttemptRecord(
                attempt_number=attempt_num,
                patch_id=patch.patch_id,
                patch_digest=patch.patch_digest,
                regression_test_digest=reg_test.test_digest,
                verification_status=dossier.actual_verification_status,
                failure_cause=cause,
                failure_reason=dossier.failure_reason,
                verification_commands=executed_cmds,
                check_outcomes=check_outcomes,
                duration_ms=round((time.perf_counter() - attempt_t0) * 1000.0, 2),
                model_latency_ms=round(model_ms, 2),
                verification_duration_ms=round(verif_ms, 2),
                provider_name=provider_name,
                model_name=model_name,
                provenance=patch_rec.provenance,
            )
            if cause != P15FailureCause.NONE:
                rec.sanitized_feedback = _sanitize_feedback(rec)
                feedback = rec.sanitized_feedback

            session.attempts.append(rec)
            session.remaining_attempts -= 1
            session.final_dossier = dossier
            session.total_duration_ms = round((consumed_prior_s + (time.perf_counter() - session_t0)) * 1000.0, 2)

            if dossier.actual_verification_status == "VERIFIED_FIXED":
                session.status = "VERIFIED_FIXED"
                session.termination_reason = f"Verified fixed on attempt #{attempt_num}."
                self.repair_service.persist_repair_dossier(handoff, dossier)
                break

            if time.monotonic() >= session_deadline and cause == P15FailureCause.TIMEOUT:
                session.status = "TIMEOUT"
                session.termination_reason = dossier.failure_reason or "Total repair session timeout budget exceeded."
                break

            if cause not in _RETRYABLE_CAUSES:
                session.status = (
                    "SANDBOX_UNAVAILABLE"
                    if cause == P15FailureCause.SANDBOX_UNAVAILABLE
                    else "BLOCKED"
                )
                session.termination_reason = dossier.failure_reason or cause.value
                break

            self.persist_repair_session(handoff, session)

        if session.status == "IN_PROGRESS":
            session.status = "EXHAUSTED"
            session.termination_reason = (
                f"Exhausted {self.budget.max_attempts} repair attempt(s) without verified fix."
            )

        session.total_duration_ms = round((consumed_prior_s + (time.perf_counter() - session_t0)) * 1000.0, 2)
        session.peak_process_rss_bytes = _process_peak_rss_bytes()
        session.updated_at = datetime.now(timezone.utc).isoformat()
        if session.final_dossier is not None and session.status != "VERIFIED_FIXED":
            self.repair_service.persist_repair_dossier(handoff, session.final_dossier)
        self.persist_repair_session(handoff, session)
        return session

    def _generate_with_feedback(
        self,
        *,
        handoff: SelectionHandoff,
        root_cause: P15RootCauseReport,
        repair_plan: RepairPlan,
        repo_root: Path,
        provider: LLMProvider,
        provider_name: Optional[str],
        model_name: Optional[str],
        feedback: str,
        timeout_seconds: Optional[float] = None,
        deadline_monotonic: Optional[float] = None,
    ) -> Tuple[RepairPatch, P15CandidatePatchRecord, Optional[str]]:
        """Invoke provider with sanitized failure feedback from previous attempt."""
        augmented_rc = root_cause.model_copy(
            update={
                "observed_behavior": f"{root_cause.observed_behavior or ''}\n\nPrevious attempt feedback:\n{feedback}"
            }
        )
        return self.repair_service.generate_candidate_patch(
            handoff,
            augmented_rc,
            repair_plan,
            repo_root,
            provider=provider,
            provider_name=provider_name,
            model_name=model_name,
            timeout_seconds=timeout_seconds,
            deadline_monotonic=deadline_monotonic,
        )

    def persist_repair_session(self, handoff: SelectionHandoff, session: P15RepairSession) -> None:
        """Persist tamper-evident P15RepairSession to ForgeStore."""
        if self.store is None:
            return
        session.updated_at = datetime.now(timezone.utc).isoformat()
        payload_json = session.model_dump_json()
        digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        ev = create_evidence(
            run_id=handoff.run_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            description=f"P15-M3 repair session {session.session_id} ({session.status})",
            content=payload_json,
            finding_id=handoff.finding_id,
            details={
                "session_id": session.session_id,
                "status": session.status,
                "attempts_count": len(session.attempts),
                "remaining_attempts": session.remaining_attempts,
                "session_digest": digest,
            },
            provenance=P15_REPAIR_SESSION_PROVENANCE,
        )
        self.store.attach_evidence(ev)

    def load_repair_session(self, run_id: str) -> Optional[P15RepairSession]:
        """Load and integrity-verify the latest persisted P15RepairSession."""
        if self.store is None:
            return None
        records = [
            ev for ev in self.store.list_evidence_for_run(run_id)
            if ev.evidence_type == EvidenceType.VERIFICATION_RESULT
            and ev.provenance == P15_REPAIR_SESSION_PROVENANCE
        ]
        if not records:
            return None
        record = records[-1]
        expected_digest = record.details.get("session_digest")
        actual_digest = hashlib.sha256(record.content.encode("utf-8")).hexdigest()
        if expected_digest and actual_digest != expected_digest:
            raise ValueError("Persisted repair session digest integrity check failed.")
        session = P15RepairSession.model_validate_json(record.content)
        if session.run_id != run_id or session.finding_id != record.finding_id:
            raise ValueError("Persisted repair session run/finding binding mismatch.")
        return session
