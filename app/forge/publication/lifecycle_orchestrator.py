"""Phase 16 M3: Bounded Contribution Lifecycle Orchestration & Final Readiness Gate.

Coordinates post-PR CI monitoring, failure diagnosis, verified follow-up
remediation, maintainer feedback resolution, durable budget persistence, and
the Final Review Readiness Gate. Never auto-merges target contribution PRs.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from enum import Enum
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import uuid

from pydantic import BaseModel, ConfigDict, Field

from forge.analysis.evidence import EvidenceType, create_evidence
from forge.config import redact_secrets
from forge.llm.model_output_contract import (
    _contains_prompt_injection,
    _looks_truncated,
    extract_json_payload,
)
from forge.llm.models import ChatMessage, LLMRequest, MessageRole
from forge.llm.provider import LLMProvider
from forge.publication.ci_monitor import (
    CIFailureCategory,
    CIFailureClassifier,
    CIFailureDiagnosis,
    CIHeadState,
    CILogFetcher,
    CIMonitorConfig,
    CIPollSnapshot,
    GitHubCIMonitor,
)
from forge.publication.contribution_orchestrator import (
    _PROTECTED_BRANCHES,
    _run_git,
    _sanitized_git_env,
    ContributionSession,
)
from forge.publication.contribution_plan import (
    ContributionAuthorization,
    ScopedContributionPolicy,
    validate_contribution_authorization,
)
from forge.publication.feedback_intelligence import (
    FeedbackItem,
    FeedbackReport,
    GitHubFeedbackInspector,
)
from forge.publication.github_preflight import GitHubAuthInspector, _sanitize_text
from forge.repair_execution.patch_applier import ControlledPatchApplier
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.repair_verification.result_parser import PytestResultParser
from forge.repair_verification.sandbox import VerificationSandbox
from forge.repair_verification.schemas import (
    CheckOutcome,
    SelectedCheck,
    TestScopeCategory,
    VerificationPolicy,
)
from forge.repository.protection import is_protected_name, is_protected_path
from forge.repository.validation import assert_contained_path
from forge.sandbox.adapter import Sandbox
from forge.workflow.p15_repair import P15RepairDossier

P16_LIFECYCLE_PROVENANCE = "forge:p16_m3:lifecycle_session"


class LifecycleStage(str, Enum):
    """Durable state machine for post-PR contribution lifecycle."""

    PR_CREATED = "PR_CREATED"
    CI_PENDING = "CI_PENDING"
    CI_FAILED = "CI_FAILED"
    FAILURE_DIAGNOSED = "FAILURE_DIAGNOSED"
    REMEDIATION_PENDING = "REMEDIATION_PENDING"
    UPDATE_VERIFIED = "UPDATE_VERIFIED"
    UPDATE_PUSHED = "UPDATE_PUSHED"
    FEEDBACK_PENDING = "FEEDBACK_PENDING"
    FEEDBACK_ADDRESSED = "FEEDBACK_ADDRESSED"
    READY_FOR_FINAL_REVIEW = "READY_FOR_FINAL_REVIEW"
    BLOCKED = "BLOCKED"
    EXHAUSTED = "EXHAUSTED"
    CLOSED = "CLOSED"
    MERGED_EXTERNALLY = "MERGED_EXTERNALLY"


class ReadinessClassification(str, Enum):
    """Explicit separation between technical verification and maintainer merge authority."""

    READY_FOR_FINAL_REVIEW = "READY_FOR_FINAL_REVIEW"
    TECHNICALLY_VERIFIED_AWAITING_APPROVAL = "TECHNICALLY_VERIFIED_AWAITING_APPROVAL"
    BLOCKED_OR_INCOMPLETE = "BLOCKED_OR_INCOMPLETE"
    CLOSED_OR_MERGED = "CLOSED_OR_MERGED"


class LifecycleBudgets(BaseModel):
    """Conservative, persisted retry and monitoring budgets."""

    model_config = ConfigDict(extra="forbid")

    max_remediation_attempts: int = Field(default=3, ge=0, le=10)
    max_followup_commits: int = Field(default=3, ge=0, le=10)
    max_workflow_reruns: int = Field(default=2, ge=0, le=5)
    max_comments: int = Field(default=3, ge=0, le=10)
    poll_interval_seconds: float = Field(default=30.0, ge=0.0, le=300.0)
    max_monitoring_seconds: float = Field(default=3600.0, ge=1.0, le=7200.0)


class FollowupCommitRecord(BaseModel):
    """Record of an authorized, verified follow-up commit."""

    commit_sha: str
    patch_digest: str
    reason: str
    provenance: str = "deterministic_callback"
    affected_files: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class FeedbackResolutionRecord(BaseModel):
    """Record of how an authorized maintainer feedback item was addressed."""

    comment_id: str
    category: str
    resolution_summary: str
    commit_sha: Optional[str] = None
    reply_posted: bool = False
    reply_digest: Optional[str] = None


class P16FinalContributionDossier(BaseModel):
    """Final Phase 16 contribution dossier distinguishing verification from merge authority."""

    pr_url: str
    pr_number: int
    repo_full_name: str
    final_head_sha: str
    original_finding_id: str
    reproduction_evidence_ids: List[str] = Field(default_factory=list)
    root_cause_report_id: str
    verified_source_files: List[str] = Field(default_factory=list)
    regression_test_file: Optional[str] = None
    ci_history: List[CIPollSnapshot] = Field(default_factory=list)
    followup_commits: List[FollowupCommitRecord] = Field(default_factory=list)
    feedback_resolutions: List[FeedbackResolutionRecord] = Field(default_factory=list)
    outstanding_requirements: List[str] = Field(default_factory=list)
    technically_verified: bool = False
    maintainers_approved: bool = False
    merge_authorized: bool = False  # Always False; FORGE never auto-merges target PRs
    readiness_classification: ReadinessClassification


class ContributionLifecycleSession(BaseModel):
    """Restart-safe persistent state for post-PR monitoring and remediation."""

    lifecycle_id: str
    contribution_session_id: str
    run_id: str
    finding_id: str
    repo_full_name: str
    upstream_owner: str
    upstream_repo: str
    fork_owner: str
    fork_repo: str
    branch_name: str
    pr_number: int
    pr_url: str
    current_head_sha: str
    stage: LifecycleStage = LifecycleStage.PR_CREATED
    budgets: LifecycleBudgets = Field(default_factory=LifecycleBudgets)
    remediation_attempts_used: int = 0
    followup_commits_used: int = 0
    workflow_reruns_used: int = 0
    comments_used: int = 0
    seen_failure_signatures: List[str] = Field(default_factory=list)
    seen_patch_digests: List[str] = Field(default_factory=list)
    seen_comment_digests: List[str] = Field(default_factory=list)
    addressed_feedback_ids: List[str] = Field(default_factory=list)
    ci_history: List[CIPollSnapshot] = Field(default_factory=list)
    diagnoses: List[CIFailureDiagnosis] = Field(default_factory=list)
    followup_commits: List[FollowupCommitRecord] = Field(default_factory=list)
    feedback_resolutions: List[FeedbackResolutionRecord] = Field(default_factory=list)
    active_monitor_id: Optional[str] = None
    stop_reason: Optional[str] = None
    final_dossier: Optional[P16FinalContributionDossier] = None
    errors: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class RemediationCandidate(BaseModel):
    """Candidate follow-up patch + optional test update supplied by model or test."""

    unified_diff: str
    commit_message: str
    extra_test_file: Optional[str] = None
    extra_test_code: Optional[str] = None
    summary: str = ""
    provenance: str = "deterministic_callback"


class ModelBackedLifecycleProvider:
    """Bounded, fail-closed LLM provider adapter for CI failure and feedback resolution."""

    def __init__(
        self,
        *,
        provider: LLMProvider,
        provider_name: str,
        model_name: Optional[str],
        repo_root: Path,
        allowed_files: Set[str],
        inspector: Optional[GitHubAuthInspector] = None,
        max_requests: int = 3,
        request_timeout_seconds: float = 180.0,
    ) -> None:
        self.provider = provider
        self.provider_name = provider_name
        self.model_name = model_name or "default"
        self.repo_root = Path(repo_root).resolve()
        self.allowed_files = sorted(allowed_files)
        self.inspector = inspector
        self.max_requests = max_requests
        self.request_timeout_seconds = request_timeout_seconds
        self.requests_used = 0

    def _read_bounded_context(self, session: Optional[ContributionLifecycleSession] = None) -> str:
        parts: List[str] = []
        budget = 10000
        for rel in self.allowed_files:
            if budget <= 0:
                break
            text: Optional[str] = None
            if self.inspector is not None and session is not None and session.fork_owner and session.fork_repo and session.current_head_sha:
                try:
                    resp = self.inspector._request_get(
                        f"/repos/{session.fork_owner}/{session.fork_repo}/contents/{rel}",
                        params={"ref": session.current_head_sha},
                    )
                    if resp.status_code == 200:
                        b64 = resp.json().get("content") or ""
                        if b64:
                            text = base64.b64decode(b64).decode("utf-8", errors="replace")[:3500]
                except Exception:
                    text = None
            if text is None:
                p = (self.repo_root / rel).resolve()
                if not p.is_file():
                    continue
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")[:3500]
                except Exception:
                    continue
            chunk = f"=== {rel} ===\n{text}\n"
            parts.append(chunk[:budget])
            budget -= len(chunk)
        return redact_secrets("\n".join(parts))

    def _invoke(self, prompt: str) -> Optional[RemediationCandidate]:
        if self.requests_used >= self.max_requests:
            return None
        self.requests_used += 1
        req = LLMRequest(
            messages=[
                ChatMessage(
                    role=MessageRole.SYSTEM,
                    content=(
                        "You are a software maintenance engineer. Respond ONLY with valid JSON containing keys: "
                        "unified_diff (string; may be empty if only adding extra_test_file), commit_message (string), extra_test_file (string or null), "
                        "extra_test_code (string or null), summary (string). "
                        "Modify ONLY the allowed source files; never touch .github/workflows or secrets."
                    ),
                ),
                ChatMessage(role=MessageRole.USER, content=prompt),
            ],
            temperature=0.1,
            max_tokens=1600,
        )
        try:
            resp = self.provider.generate(req)
        except Exception:
            return None
        raw = (getattr(resp, "text", None) or getattr(resp, "content", None) or "").strip()
        if not raw or _looks_truncated(raw) or _contains_prompt_injection(raw):
            return None
        try:
            payload = extract_json_payload(raw)
        except Exception:
            return None
        if not isinstance(payload, dict) or not payload.get("commit_message"):
            return None
        has_diff = bool(str(payload.get("unified_diff") or "").strip())
        has_test = bool(payload.get("extra_test_file") and payload.get("extra_test_code"))
        if not has_diff and not has_test:
            return None
        return RemediationCandidate(
            unified_diff=str(payload.get("unified_diff") or ""),
            commit_message=str(payload["commit_message"]),
            extra_test_file=payload.get("extra_test_file"),
            extra_test_code=payload.get("extra_test_code"),
            summary=str(payload.get("summary") or ""),
            provenance=f"model:{self.provider_name}:{self.model_name}",
        )

    def generate_for_ci_failure(
        self, diagnosis: CIFailureDiagnosis, session: ContributionLifecycleSession
    ) -> Optional[RemediationCandidate]:
        ctx = self._read_bounded_context(session)
        prompt = (
            f"CI failed on PR #{session.pr_number} ({session.repo_full_name}) head {diagnosis.head_sha[:12]}.\n"
            f"Failure category: {diagnosis.category.value}\n"
            f"Failing checks: {', '.join(diagnosis.failing_check_names)}\n"
            f"Sanitized failure excerpt:\n{redact_secrets(diagnosis.sanitized_excerpt[:2000])}\n\n"
            f"Allowed files: {self.allowed_files}\n"
            f"Current repository files:\n{ctx}\n"
        )
        return self._invoke(prompt)

    def generate_for_feedback(
        self, item: FeedbackItem, session: ContributionLifecycleSession
    ) -> Optional[RemediationCandidate]:
        ctx = self._read_bounded_context(session)
        prompt = (
            f"Maintainer ({item.author_login}) left feedback on PR #{session.pr_number} ({session.repo_full_name}):\n"
            f"Category: {item.category.value}\n"
            f"Comment: {redact_secrets(item.body[:1500])}\n\n"
            f"Allowed files: {self.allowed_files}\n"
            f"Current repository files:\n{ctx}\n"
        )
        return self._invoke(prompt)


class ContributionLifecycleOrchestrator:
    """Bounded, restart-safe controller for CI monitoring, remediation, and feedback."""

    def __init__(
        self,
        *,
        store: Optional[Any] = None,
        inspector: Optional[GitHubAuthInspector] = None,
        sandbox: Optional[Sandbox] = None,
        sleep_fn: Optional[Callable[[float], None]] = None,
        now_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.store = store
        self.inspector = inspector
        self.sandbox = VerificationSandbox(sandbox=sandbox)
        self._sleep = sleep_fn
        self._now = now_fn

    def start_or_resume_session(
        self,
        *,
        contribution_session: ContributionSession,
        budgets: Optional[LifecycleBudgets] = None,
        existing_lifecycle: Optional[ContributionLifecycleSession] = None,
    ) -> ContributionLifecycleSession:
        if existing_lifecycle is not None:
            return existing_lifecycle.model_copy(deep=True)
        if not contribution_session.pr_number or not contribution_session.pr_url:
            raise ValueError("ContributionSession has no created PR to monitor.")
        plan = contribution_session.plan
        head_sha = contribution_session.pr_head_sha or contribution_session.commit_sha or ""
        return ContributionLifecycleSession(
            lifecycle_id=f"clife_{uuid.uuid4().hex[:12]}",
            contribution_session_id=contribution_session.session_id,
            run_id=contribution_session.run_id,
            finding_id=contribution_session.finding_id,
            repo_full_name=plan.upstream_full_name,
            upstream_owner=plan.upstream_owner,
            upstream_repo=plan.upstream_repo,
            fork_owner=contribution_session.fork_owner or plan.fork_owner,
            fork_repo=contribution_session.fork_repo or plan.fork_repo,
            branch_name=contribution_session.branch_name or plan.branch_name,
            pr_number=contribution_session.pr_number,
            pr_url=contribution_session.pr_url,
            current_head_sha=head_sha,
            budgets=budgets or LifecycleBudgets(),
        )

    def run_lifecycle(
        self,
        *,
        lifecycle: ContributionLifecycleSession,
        contribution_session: ContributionSession,
        dossier: P15RepairDossier,
        repo_root: Path,
        authorization: Optional[ContributionAuthorization] = None,
        scoped_policy: Optional[ScopedContributionPolicy] = None,
        remediation_provider: Optional[Callable[[CIFailureDiagnosis, ContributionLifecycleSession], Optional[RemediationCandidate]]] = None,
        feedback_provider: Optional[Callable[[FeedbackItem, ContributionLifecycleSession], Optional[RemediationCandidate]]] = None,
        llm_provider: Optional[LLMProvider] = None,
        provider_name: Optional[str] = None,
        model_name: Optional[str] = None,
        authorized_maintainers: Optional[Set[str]] = None,
        allow_comments: bool = False,
        push_transport_override: Optional[Any] = None,
        cancel_requested: Optional[Callable[[], bool]] = None,
    ) -> ContributionLifecycleSession:
        """Run bounded CI monitoring, failure remediation, and feedback handling."""
        repo_root = Path(repo_root).resolve()
        session = lifecycle.model_copy(deep=True)
        monitor_id = f"mon_{uuid.uuid4().hex[:8]}"

        if session.active_monitor_id is not None:
            session.stage = LifecycleStage.BLOCKED
            session.stop_reason = f"Concurrent lifecycle monitor active ({session.active_monitor_id})."
            session.errors.append(session.stop_reason)
            self.persist_lifecycle(session)
            return session

        if session.stage in {LifecycleStage.CLOSED, LifecycleStage.MERGED_EXTERNALLY, LifecycleStage.EXHAUSTED}:
            return session

        gh = self.inspector or GitHubAuthInspector()
        auth_status = gh.inspect_auth()
        if not auth_status.authenticated or auth_status.account_login != contribution_session.plan.account_login:
            session.stage = LifecycleStage.BLOCKED
            session.stop_reason = "GitHub authentication missing or account identity changed."
            session.errors.append(session.stop_reason)
            self.persist_lifecycle(session)
            return session

        ok, auth_errs = validate_contribution_authorization(
            contribution_session.plan,
            authorization=authorization,
            scoped_policy=scoped_policy,
        )
        if not ok:
            session.stage = LifecycleStage.BLOCKED
            session.stop_reason = f"Authorization invalid or expired: {'; '.join(auth_errs)}"
            session.errors.extend(auth_errs)
            self.persist_lifecycle(session)
            return session

        session.active_monitor_id = monitor_id
        self.persist_lifecycle(session)

        ci_mon = GitHubCIMonitor(gh, sleep_fn=self._sleep, now_fn=self._now)
        log_fetcher = CILogFetcher(gh)
        fb_inspector = GitHubFeedbackInspector(gh)
        allowed_files = set(dossier.candidate_patch.affected_files) if dossier.candidate_patch else set()
        if dossier.regression_test_artifacts is not None:
            allowed_files.add(dossier.regression_test_artifacts.test_file)

        if llm_provider is not None and (remediation_provider is None or feedback_provider is None):
            model_adapter = ModelBackedLifecycleProvider(
                provider=llm_provider,
                provider_name=provider_name or "llm",
                model_name=model_name,
                repo_root=repo_root,
                allowed_files=allowed_files,
                inspector=gh,
                max_requests=max(1, session.budgets.max_remediation_attempts + session.budgets.max_followup_commits),
            )
            if remediation_provider is None:
                remediation_provider = model_adapter.generate_for_ci_failure
            if feedback_provider is None:
                feedback_provider = model_adapter.generate_for_feedback

        try:
            poll_cfg = CIMonitorConfig(
                poll_interval_seconds=session.budgets.poll_interval_seconds,
                max_monitoring_seconds=session.budgets.max_monitoring_seconds,
            )

            # Bounded outer loop for CI -> remediate -> re-poll -> feedback -> re-poll
            for _cycle in range(max(1, session.budgets.max_followup_commits + session.budgets.max_workflow_reruns + 2)):
                snap = ci_mon.poll_until_settled(
                    session.upstream_owner,
                    session.upstream_repo,
                    session.pr_number,
                    config=poll_cfg,
                    expected_head_sha=session.current_head_sha,
                    cancel_requested=cancel_requested,
                )
                session.current_head_sha = snap.head_sha
                session.ci_history.append(snap)

                if snap.merged:
                    session.stage = LifecycleStage.MERGED_EXTERNALLY
                    session.stop_reason = "PR was merged externally."
                    break
                if snap.pr_state == "closed":
                    session.stage = LifecycleStage.CLOSED
                    session.stop_reason = "PR was closed externally."
                    break

                if snap.aggregate_state == CIHeadState.FAILED:
                    session.stage = LifecycleStage.CI_FAILED
                    excerpt_parts: List[str] = []
                    inj_detected = False
                    for run in snap.workflow_runs:
                        if (run.conclusion or "").lower() in {"failure", "timed_out", "cancelled"}:
                            ex, inj = log_fetcher.fetch_failed_job_logs(
                                session.upstream_owner, session.upstream_repo, run.run_id
                            )
                            excerpt_parts.append(ex)
                            inj_detected = inj_detected or inj
                    diag = CIFailureClassifier.classify(
                        snap,
                        log_excerpt="\n".join(excerpt_parts),
                        changed_files=sorted(allowed_files),
                        prompt_injection_detected=inj_detected,
                    )
                    session.diagnoses.append(diag)
                    session.stage = LifecycleStage.FAILURE_DIAGNOSED
                    self.persist_lifecycle(session)

                    if diag.failure_signature in session.seen_failure_signatures:
                        session.stage = LifecycleStage.EXHAUSTED
                        session.stop_reason = f"Duplicate failure signature '{diag.failure_signature}' detected; stopping retries."
                        break
                    session.seen_failure_signatures.append(diag.failure_signature)

                    # Transient rerun path
                    if diag.is_transient_rerunnable and diag.failing_run_ids:
                        if session.workflow_reruns_used >= session.budgets.max_workflow_reruns:
                            session.stage = LifecycleStage.EXHAUSTED
                            session.stop_reason = "Workflow rerun budget exhausted."
                            break
                        rerun_id = diag.failing_run_ids[0]
                        rr = gh._request_post(
                            f"/repos/{session.upstream_owner}/{session.upstream_repo}/actions/runs/{rerun_id}/rerun-failed-jobs"
                        )
                        if rr.status_code not in {200, 201, 202, 204}:
                            session.stage = LifecycleStage.BLOCKED
                            session.stop_reason = f"Workflow rerun failed (HTTP {rr.status_code})."
                            break
                        session.workflow_reruns_used += 1
                        session.stage = LifecycleStage.CI_PENDING
                        self.persist_lifecycle(session)
                        continue

                    # Repairable CI failure path
                    if not diag.is_repairable or remediation_provider is None:
                        session.stage = LifecycleStage.BLOCKED
                        session.stop_reason = (
                            f"CI failure '{diag.category.value}' is not autonomously repairable or no provider supplied."
                        )
                        break

                    if (
                        session.remediation_attempts_used >= session.budgets.max_remediation_attempts
                        or session.followup_commits_used >= session.budgets.max_followup_commits
                    ):
                        session.stage = LifecycleStage.EXHAUSTED
                        session.stop_reason = "Remediation or follow-up commit budget exhausted."
                        break

                    session.remediation_attempts_used += 1
                    session.stage = LifecycleStage.REMEDIATION_PENDING
                    cand = remediation_provider(diag, session)
                    if cand is None:
                        session.stage = LifecycleStage.BLOCKED
                        session.stop_reason = "Remediation provider returned no candidate patch."
                        break

                    ok_up, new_sha, up_err = self._verify_and_push_followup(
                        gh=gh,
                        session=session,
                        contribution_session=contribution_session,
                        dossier=dossier,
                        repo_root=repo_root,
                        candidate=cand,
                        allowed_files=allowed_files,
                        authorization=authorization,
                        scoped_policy=scoped_policy,
                        reason=f"ci_remediation:{diag.category.value}",
                        push_transport_override=push_transport_override,
                    )
                    if not ok_up:
                        session.stage = LifecycleStage.BLOCKED
                        session.stop_reason = up_err or "Follow-up remediation verification failed."
                        session.errors.append(session.stop_reason)
                        break
                    session.current_head_sha = new_sha  # type: ignore[assignment]
                    session.followup_commits_used += 1
                    session.stage = LifecycleStage.UPDATE_PUSHED
                    self.persist_lifecycle(session)
                    continue

                if snap.aggregate_state in {CIHeadState.PENDING, CIHeadState.UNKNOWN}:
                    session.stage = LifecycleStage.CI_PENDING if snap.aggregate_state == CIHeadState.PENDING else LifecycleStage.BLOCKED
                    session.stop_reason = (
                        "CI checks remain pending within monitoring budget."
                        if snap.aggregate_state == CIHeadState.PENDING
                        else "Required CI check status is unknown or unavailable."
                    )
                    break

                # CIHeadState.PASSED -> inspect maintainer feedback
                fb_report = fb_inspector.inspect_feedback(
                    session.upstream_owner,
                    session.upstream_repo,
                    session.pr_number,
                    current_head_sha=session.current_head_sha,
                    allowed_files=allowed_files,
                    authorized_maintainers=authorized_maintainers,
                )
                pending_actionable = [
                    it
                    for it in fb_report.actionable_items
                    if it.comment_id not in session.addressed_feedback_ids
                    and not (it.body or "").startswith("Addressed in follow-up commit ")
                ]
                if pending_actionable:
                    session.stage = LifecycleStage.FEEDBACK_PENDING
                    if feedback_provider is None:
                        session.stop_reason = "Actionable maintainer feedback requires resolution."
                        break
                    if session.followup_commits_used >= session.budgets.max_followup_commits:
                        session.stage = LifecycleStage.EXHAUSTED
                        session.stop_reason = "Follow-up commit budget exhausted while addressing feedback."
                        break

                    item = pending_actionable[0]
                    cand = feedback_provider(item, session)
                    if cand is None:
                        session.stage = LifecycleStage.BLOCKED
                        session.stop_reason = f"Unable to generate verified resolution for feedback {item.comment_id}."
                        break

                    ok_up, new_sha, up_err = self._verify_and_push_followup(
                        gh=gh,
                        session=session,
                        contribution_session=contribution_session,
                        dossier=dossier,
                        repo_root=repo_root,
                        candidate=cand,
                        allowed_files=allowed_files,
                        authorization=authorization,
                        scoped_policy=scoped_policy,
                        reason=f"feedback:{item.comment_id}",
                        push_transport_override=push_transport_override,
                    )
                    if not ok_up:
                        session.stage = LifecycleStage.BLOCKED
                        session.stop_reason = up_err or "Feedback resolution verification failed."
                        session.errors.append(session.stop_reason)
                        break

                    session.current_head_sha = new_sha  # type: ignore[assignment]
                    session.followup_commits_used += 1
                    session.addressed_feedback_ids.append(item.comment_id)

                    reply_posted = False
                    reply_digest: Optional[str] = None
                    if allow_comments and session.comments_used < session.budgets.max_comments:
                        reply_text = redact_secrets(
                            f"Addressed in follow-up commit `{new_sha[:12]}`: {cand.summary or cand.commit_message.splitlines()[0]} "
                            f"(verified in isolated sandbox)."
                        )
                        r_dig = hashlib.sha256(reply_text.encode("utf-8")).hexdigest()[:16]
                        if r_dig not in session.seen_comment_digests:
                            c_resp = gh._request_post(
                                f"/repos/{session.upstream_owner}/{session.upstream_repo}/issues/{session.pr_number}/comments",
                                json_body={"body": reply_text},
                            )
                            if c_resp.status_code in {200, 201}:
                                reply_posted = True
                                reply_digest = r_dig
                                session.seen_comment_digests.append(r_dig)
                                session.comments_used += 1
                                try:
                                    posted_id = c_resp.json().get("id")
                                    if posted_id is not None:
                                        session.addressed_feedback_ids.append(f"icomment_{posted_id}")
                                except Exception:
                                    pass

                    session.feedback_resolutions.append(
                        FeedbackResolutionRecord(
                            comment_id=item.comment_id,
                            category=item.category.value,
                            resolution_summary=cand.summary or cand.commit_message.splitlines()[0],
                            commit_sha=new_sha,
                            reply_posted=reply_posted,
                            reply_digest=reply_digest,
                        )
                    )
                    session.stage = LifecycleStage.FEEDBACK_ADDRESSED
                    self.persist_lifecycle(session)
                    continue

                # Evaluate Final Review Readiness Gate
                final_dossier = self.evaluate_final_readiness(
                    session=session,
                    snapshot=snap,
                    feedback_report=fb_report,
                    dossier=dossier,
                )
                session.final_dossier = final_dossier
                if final_dossier.readiness_classification == ReadinessClassification.READY_FOR_FINAL_REVIEW:
                    session.stage = LifecycleStage.READY_FOR_FINAL_REVIEW
                    session.stop_reason = "PR is technically verified and meets all observable review readiness gates."
                else:
                    session.stage = LifecycleStage.FEEDBACK_PENDING if final_dossier.technically_verified else LifecycleStage.BLOCKED
                    session.stop_reason = "; ".join(final_dossier.outstanding_requirements) or "Pending final review requirements."
                break

            return session
        finally:
            session.active_monitor_id = None
            if session.final_dossier is None and session.ci_history:
                last_snap = session.ci_history[-1]
                session.final_dossier = self.evaluate_final_readiness(
                    session=session,
                    snapshot=last_snap,
                    feedback_report=FeedbackReport(
                        repo_full_name=session.repo_full_name,
                        pr_number=session.pr_number,
                        current_head_sha=session.current_head_sha,
                    ),
                    dossier=dossier,
                )
            self.persist_lifecycle(session)

    @staticmethod
    def _validate_followup_extra_test(
        *,
        extra_test_file: str,
        extra_test_code: str,
        ws_dir: Path,
        repo_root: Path,
        affected_files: List[str],
    ) -> Tuple[bool, Optional[str]]:
        et_rel = extra_test_file.strip()
        if et_rel.startswith(".github/workflows") or et_rel.startswith(".git"):
            return False, "Cannot modify GitHub Actions workflows or git internals."
        if is_protected_path(et_rel, base_dir=ws_dir) or is_protected_name(Path(et_rel).name):
            return False, f"Forbidden protected file '{et_rel}'."
        et_name = Path(et_rel).name
        if not et_rel.endswith(".py") or not (et_name.startswith("test_") or et_name.endswith("_test.py")):
            return False, f"Follow-up test '{et_rel}' must be a valid pytest test file."
        from forge.workflow.p15_repair import _validate_regression_test_code

        valid_code, _, code_errs = _validate_regression_test_code(
            extra_test_code,
            affected_files=affected_files,
            is_syntax_defect=False,
        )
        if not valid_code:
            return False, f"Follow-up test failed static safety/quality validation: {'; '.join(code_errs)}"
        if re.search(r"^\s*assert\s+True\s*$", extra_test_code, re.MULTILINE):
            return False, "Follow-up test contains unconditional 'assert True'."
        et_path = assert_contained_path(ws_dir / et_rel, ws_dir)
        if et_path.exists() or (repo_root / et_rel).exists():
            return False, f"Follow-up test '{et_rel}' would overwrite an existing file."
        return True, None

    def _verify_and_push_followup(
        self,
        *,
        gh: GitHubAuthInspector,
        session: ContributionLifecycleSession,
        contribution_session: ContributionSession,
        dossier: P15RepairDossier,
        repo_root: Path,
        candidate: RemediationCandidate,
        allowed_files: Set[str],
        authorization: Optional[ContributionAuthorization],
        scoped_policy: Optional[ScopedContributionPolicy],
        reason: str,
        push_transport_override: Optional[Any] = None,
    ) -> Tuple[bool, Optional[str], Optional[str]]:
        ok, errs = validate_contribution_authorization(
            contribution_session.plan,
            authorization=authorization,
            scoped_policy=scoped_policy,
        )
        if not ok:
            return False, None, f"Authorization revalidation failed: {'; '.join(errs)}"
        if session.branch_name in _PROTECTED_BRANCHES:
            return False, None, "Refusing to push to protected branch."

        p_digest = compute_patch_digest(candidate.unified_diff)
        if p_digest in session.seen_patch_digests:
            return False, None, f"Duplicate follow-up patch digest '{p_digest[:12]}' rejected."
        session.seen_patch_digests.append(p_digest)

        ws_dir = Path(tempfile.mkdtemp(prefix=f"forge_followup_ws_{session.lifecycle_id}_"))
        try:
            applier = ControlledPatchApplier()
            if push_transport_override is None:
                token = getattr(gh, "_token", None)
                if not token:
                    return False, None, "Missing GitHub token for follow-up workspace fetch."
                remote_url = f"https://github.com/{session.fork_owner}/{session.fork_repo}.git"
                askpass_dir = Path(tempfile.mkdtemp(prefix="forge_askpass_fufetch_"))
                askpass = askpass_dir / "askpass.sh"
                try:
                    askpass.write_text("#!/bin/sh\necho \"$FORGE_PUSH_TOKEN\"\n", encoding="utf-8")
                    os.chmod(askpass, stat.S_IRWXU)
                    env = _sanitized_git_env(
                        {"GIT_ASKPASS": str(askpass), "FORGE_PUSH_TOKEN": token, "GIT_USERNAME": "x-access-token"}
                    )
                    _run_git(ws_dir, ["init"])
                    _run_git(ws_dir, ["remote", "add", "fork_remote", remote_url])
                    _run_git(
                        ws_dir,
                        ["-c", "submodule.recurse=false", "fetch", "--no-recurse-submodules", "--depth=1", "fork_remote", f"refs/heads/{session.branch_name}"],
                        env=env,
                        token=token,
                    )
                    _run_git(ws_dir, ["checkout", "-b", session.branch_name, "FETCH_HEAD"])
                    _run_git(ws_dir, ["remote", "remove", "fork_remote"])
                finally:
                    shutil.rmtree(askpass_dir, ignore_errors=True)
            else:
                # Build clean isolated workspace at base + current PR changes (unit-test transport)
                _run_git(ws_dir, ["init"])
                _run_git(ws_dir, ["remote", "add", "local_source", str(repo_root)])
                _run_git(
                    ws_dir,
                    [
                        "-c", "protocol.file.allow=always",
                        "-c", "submodule.recurse=false",
                        "fetch", "--no-recurse-submodules", "--depth=1",
                        "local_source", contribution_session.plan.verified_base_sha,
                    ],
                )
                _run_git(ws_dir, ["checkout", "--detach", contribution_session.plan.verified_base_sha])
                _run_git(ws_dir, ["remote", "remove", "local_source"])
                _run_git(ws_dir, ["checkout", "-b", session.branch_name])

                if dossier.candidate_patch is not None:
                    orig_out = applier.apply_patch(
                        workspace_path=ws_dir,
                        unified_diff=dossier.candidate_patch.unified_diff,
                        allowed_files=list(dossier.candidate_patch.affected_files),
                    )
                    if not orig_out.success:
                        return False, None, f"Failed to reconstruct base repair: {'; '.join(orig_out.errors)}"
                if dossier.regression_test_artifacts is not None:
                    reg = dossier.regression_test_artifacts
                    rp = assert_contained_path(ws_dir / reg.test_file, ws_dir)
                    rp.parent.mkdir(parents=True, exist_ok=True)
                    rp.write_text(reg.test_code, encoding="utf-8")

            # Enforce strict scope & forbidden path checks on follow-up diff
            src_allowed = sorted(f for f in allowed_files if not f.startswith(".github/workflows"))
            for f in src_allowed:
                if is_protected_path(f, base_dir=ws_dir) or is_protected_name(Path(f).name):
                    return False, None, f"Forbidden protected file '{f}'."

            staged_files: List[str] = []
            if candidate.unified_diff.strip():
                f_out = applier.apply_patch(
                    workspace_path=ws_dir,
                    unified_diff=candidate.unified_diff,
                    allowed_files=src_allowed,
                )
                if not f_out.success:
                    return False, None, f"Follow-up patch rejected: {'; '.join(f_out.errors)}"
                if (
                    dossier.regression_test_artifacts is not None
                    and dossier.regression_test_artifacts.test_file in f_out.modified_files
                ):
                    return False, None, "Follow-up patch cannot modify or delete the original regression test."
                staged_files.extend(f_out.modified_files)
            if dossier.candidate_patch is not None:
                staged_files.extend(dossier.candidate_patch.affected_files)
            if dossier.regression_test_artifacts is not None:
                staged_files.append(dossier.regression_test_artifacts.test_file)

            test_files_to_run: List[str] = []
            if dossier.regression_test_artifacts is not None:
                test_files_to_run.append(dossier.regression_test_artifacts.test_file)
            if candidate.extra_test_file and candidate.extra_test_code:
                et_rel = candidate.extra_test_file.strip()
                ok_et, et_err = self._validate_followup_extra_test(
                    extra_test_file=et_rel,
                    extra_test_code=candidate.extra_test_code,
                    ws_dir=ws_dir,
                    repo_root=repo_root,
                    affected_files=list(dossier.candidate_patch.affected_files) if dossier.candidate_patch else [],
                )
                if not ok_et:
                    return False, None, et_err
                et_path = assert_contained_path(ws_dir / et_rel, ws_dir)
                et_path.parent.mkdir(parents=True, exist_ok=True)
                et_path.write_text(candidate.extra_test_code, encoding="utf-8")
                staged_files.append(et_rel)
                test_files_to_run.append(et_rel)

            # Verify in sandbox: comprehensive verification plan against exact final tree
            healthy, h_msg = self.sandbox.check_health()
            if not healthy:
                return False, None, f"Sandbox unavailable for follow-up verification: {h_msg}"
            from types import SimpleNamespace
            from forge.workflow.p15_orchestrator import build_comprehensive_verification_plan
            from forge.workflow.p15_repair import P15RegressionTestArtifact

            affected_for_plan = sorted(set(f for f in (dossier.candidate_patch.affected_files if dossier.candidate_patch else []) if f))
            if not affected_for_plan:
                affected_for_plan = sorted(f for f in set(staged_files) if f.endswith(".py"))
            reg_art = dossier.regression_test_artifacts
            if reg_art is None and test_files_to_run:
                reg_art = P15RegressionTestArtifact(
                    test_file=test_files_to_run[0],
                    test_names=[],
                    test_code="",
                )
            if reg_art is not None:
                comp_plan = build_comprehensive_verification_plan(
                    handoff=SimpleNamespace(finding_id=dossier.finding_id, affected_files=affected_for_plan),  # type: ignore[arg-type]
                    regression_test=reg_art,
                    repo_root=ws_dir,
                    policy=VerificationPolicy(),
                )
                checks_to_run = list(comp_plan.selected_checks)
            else:
                checks_to_run = []

            if candidate.extra_test_file and candidate.extra_test_code:
                et_rel_chk = candidate.extra_test_file.strip()
                if not any(et_rel_chk in c.command for c in checks_to_run):
                    checks_to_run.append(
                        SelectedCheck(
                            check_id="followup_extra_test",
                            category=TestScopeCategory.REGRESSION,
                            command=["pytest", "-q", "--tb=short", "-p", "no:cacheprovider", et_rel_chk],
                            target_files=sorted(set(staged_files)),
                            is_required=True,
                            rationale="Verify validated model-generated follow-up test.",
                        )
                    )
            if not checks_to_run:
                return False, None, "Follow-up comprehensive verification plan produced no checks."

            executed_ids: List[str] = []
            for chk in checks_to_run:
                sbx_res = self.sandbox.execute_check(
                    check=chk,
                    workspace_path=ws_dir,
                    policy=VerificationPolicy(),
                    run_id=f"followup_{session.lifecycle_id}_{chk.check_id}",
                )
                parsed = PytestResultParser.parse_result(check=chk, sandbox_res=sbx_res)
                executed_ids.append(parsed.check_id)
                if chk.is_required and parsed.outcome != CheckOutcome.PASSED:
                    return False, None, f"Follow-up required check '{chk.check_id}' failed ({parsed.outcome.value})."
            if executed_ids != [c.check_id for c in checks_to_run]:
                return False, None, "Follow-up verification check IDs mismatch."

            staged_unique = sorted(set(staged_files))
            _run_git(ws_dir, ["add", "--", *staged_unique])
            _run_git(
                ws_dir,
                [
                    "-c", f"user.name={contribution_session.plan.account_login}",
                    "-c", f"user.email={contribution_session.plan.account_login}@users.noreply.github.com",
                    "commit",
                    "-m", candidate.commit_message,
                ],
            )
            new_sha = _run_git(ws_dir, ["rev-parse", "HEAD"])

            if push_transport_override is not None:
                pushed_sha = push_transport_override(ws_dir, session, new_sha)
            else:
                token = getattr(gh, "_token", None)
                if not token:
                    return False, None, "Missing GitHub token for follow-up push."
                remote_url = f"https://github.com/{session.fork_owner}/{session.fork_repo}.git"
                askpass_dir = Path(tempfile.mkdtemp(prefix="forge_askpass_fu_"))
                askpass = askpass_dir / "askpass.sh"
                try:
                    askpass.write_text("#!/bin/sh\necho \"$FORGE_PUSH_TOKEN\"\n", encoding="utf-8")
                    os.chmod(askpass, stat.S_IRWXU)
                    env = _sanitized_git_env(
                        {"GIT_ASKPASS": str(askpass), "FORGE_PUSH_TOKEN": token, "GIT_USERNAME": "x-access-token"}
                    )
                    _run_git(
                        ws_dir,
                        ["push", remote_url, f"HEAD:refs/heads/{session.branch_name}"],
                        env=env,
                        token=token,
                    )
                finally:
                    shutil.rmtree(askpass_dir, ignore_errors=True)
                ref_resp = gh._request_get(
                    f"/repos/{session.fork_owner}/{session.fork_repo}/git/ref/heads/{session.branch_name}"
                )
                if ref_resp.status_code != 200:
                    return False, None, f"Failed to verify remote branch SHA after push (HTTP {ref_resp.status_code})."
                remote_sha = (ref_resp.json().get("object") or {}).get("sha")
                if remote_sha != new_sha:
                    return False, None, f"Remote branch SHA '{remote_sha}' does not match pushed commit '{new_sha}'."
                pushed_sha = remote_sha

            session.followup_commits.append(
                FollowupCommitRecord(
                    commit_sha=pushed_sha,
                    patch_digest=p_digest,
                    reason=reason,
                    provenance=candidate.provenance,
                    affected_files=staged_unique,
                )
            )
            return True, pushed_sha, None
        finally:
            shutil.rmtree(ws_dir, ignore_errors=True)

    @staticmethod
    def evaluate_final_readiness(
        *,
        session: ContributionLifecycleSession,
        snapshot: CIPollSnapshot,
        feedback_report: FeedbackReport,
        dossier: P15RepairDossier,
    ) -> P16FinalContributionDossier:
        outstanding: List[str] = []

        if snapshot.merged or snapshot.pr_state == "closed":
            return P16FinalContributionDossier(
                pr_url=session.pr_url,
                pr_number=session.pr_number,
                repo_full_name=session.repo_full_name,
                final_head_sha=snapshot.head_sha,
                original_finding_id=session.finding_id,
                reproduction_evidence_ids=list(dossier.reproduction_evidence_ids),
                root_cause_report_id=dossier.root_cause_report_id,
                verified_source_files=list(dossier.candidate_patch.affected_files) if dossier.candidate_patch else [],
                regression_test_file=dossier.regression_test_artifacts.test_file if dossier.regression_test_artifacts else None,
                ci_history=list(session.ci_history),
                followup_commits=list(session.followup_commits),
                feedback_resolutions=list(session.feedback_resolutions),
                outstanding_requirements=[],
                technically_verified=(snapshot.aggregate_state == CIHeadState.PASSED),
                maintainers_approved=False,
                merge_authorized=False,
                readiness_classification=ReadinessClassification.CLOSED_OR_MERGED,
            )

        if snapshot.has_merge_conflicts:
            outstanding.append("PR has merge conflicts.")
        if snapshot.is_stale_branch:
            outstanding.append("PR branch is behind base branch.")
        if not snapshot.branch_protection.requirements_known:
            outstanding.append("Branch protection and required check rules are unknown/unavailable.")
        if snapshot.aggregate_state != CIHeadState.PASSED or not snapshot.required_checks_passed:
            outstanding.append(f"CI on head {snapshot.head_sha[:12]} is {snapshot.aggregate_state.value}.")
        if snapshot.changes_requested_count > 0 or feedback_report.has_unresolved_blocking_review:
            outstanding.append("Unresolved blocking maintainer review(s) remain.")
        req_approvals = snapshot.branch_protection.required_approving_review_count
        maintainers_approved = snapshot.approvals_count >= req_approvals if snapshot.branch_protection.requirements_known else False
        if snapshot.branch_protection.requirements_known and req_approvals > 0 and not maintainers_approved:
            outstanding.append(f"Requires {req_approvals} approving review(s) (currently {snapshot.approvals_count}).")

        technically_verified = (
            snapshot.aggregate_state == CIHeadState.PASSED
            and snapshot.required_checks_passed
            and not snapshot.has_merge_conflicts
            and not feedback_report.has_unresolved_blocking_review
            and dossier.actual_verification_status == "VERIFIED_FIXED"
        )

        if not outstanding and technically_verified and (maintainers_approved or req_approvals == 0):
            classification = ReadinessClassification.READY_FOR_FINAL_REVIEW
        elif technically_verified:
            classification = ReadinessClassification.TECHNICALLY_VERIFIED_AWAITING_APPROVAL
        else:
            classification = ReadinessClassification.BLOCKED_OR_INCOMPLETE

        return P16FinalContributionDossier(
            pr_url=session.pr_url,
            pr_number=session.pr_number,
            repo_full_name=session.repo_full_name,
            final_head_sha=snapshot.head_sha,
            original_finding_id=session.finding_id,
            reproduction_evidence_ids=list(dossier.reproduction_evidence_ids),
            root_cause_report_id=dossier.root_cause_report_id,
            verified_source_files=list(dossier.candidate_patch.affected_files) if dossier.candidate_patch else [],
            regression_test_file=dossier.regression_test_artifacts.test_file if dossier.regression_test_artifacts else None,
            ci_history=list(session.ci_history),
            followup_commits=list(session.followup_commits),
            feedback_resolutions=list(session.feedback_resolutions),
            outstanding_requirements=outstanding,
            technically_verified=technically_verified,
            maintainers_approved=maintainers_approved,
            merge_authorized=False,
            readiness_classification=classification,
        )

    def persist_lifecycle(self, session: ContributionLifecycleSession) -> None:
        if self.store is None:
            return
        session.updated_at = datetime.now(timezone.utc).isoformat()
        payload = session.model_dump_json()
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        ev = create_evidence(
            run_id=session.run_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            description=f"P16-M3 lifecycle session {session.lifecycle_id} ({session.stage.value})",
            content=payload,
            finding_id=session.finding_id,
            details={
                "lifecycle_id": session.lifecycle_id,
                "stage": session.stage.value,
                "head_sha": session.current_head_sha,
                "session_digest": digest,
            },
            provenance=P16_LIFECYCLE_PROVENANCE,
        )
        self.store.attach_evidence(ev)

    def load_lifecycle(self, run_id: str) -> Optional[ContributionLifecycleSession]:
        if self.store is None:
            return None
        records = [
            ev for ev in self.store.list_evidence_for_run(run_id)
            if ev.evidence_type == EvidenceType.VERIFICATION_RESULT
            and ev.provenance == P16_LIFECYCLE_PROVENANCE
        ]
        if not records:
            return None
        record = records[-1]
        expected = record.details.get("session_digest")
        if not expected:
            raise ValueError("Persisted lifecycle session missing mandatory session_digest.")
        actual = hashlib.sha256(record.content.encode("utf-8")).hexdigest()
        if actual != expected:
            raise ValueError("Persisted lifecycle session digest integrity check failed.")
        session = ContributionLifecycleSession.model_validate_json(record.content)
        if session.run_id != run_id or session.finding_id != record.finding_id:
            raise ValueError("Persisted lifecycle session run/finding binding mismatch.")
        return session
