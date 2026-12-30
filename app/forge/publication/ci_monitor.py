"""Phase 16 M3: Read-Only GitHub CI Monitoring and Failure Diagnosis.

Monitors the exact FORGE-created pull request, binds every check and workflow
result strictly to the current PR head SHA, handles rate limits and bounded
polling, fetches size-bounded sanitized logs, and classifies CI failures without
ever executing untrusted commands from logs.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from pydantic import BaseModel, ConfigDict, Field

from forge.config import redact_secrets
from forge.llm.model_output_contract import _contains_prompt_injection
from forge.publication.github_preflight import GitHubAuthInspector, _sanitize_text

MAX_CI_LOG_BYTES = 262_144


class CIHeadState(str, Enum):
    """Aggregate CI state for a specific PR head commit."""

    PENDING = "PENDING"
    PASSED = "PASSED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"


class CIFailureCategory(str, Enum):
    """Structured CI failure classification."""

    FORGE_INTRODUCED_DEFECT = "FORGE_INTRODUCED_DEFECT"
    EXISTING_UPSTREAM_TEST_FAILURE = "EXISTING_UPSTREAM_TEST_FAILURE"
    DEPENDENCY_OR_ENVIRONMENT_FAILURE = "DEPENDENCY_OR_ENVIRONMENT_FAILURE"
    BUILD_OR_COMPILATION_FAILURE = "BUILD_OR_COMPILATION_FAILURE"
    LINT_OR_FORMATTING_ISSUE = "LINT_OR_FORMATTING_ISSUE"
    TYPE_CHECKING_FAILURE = "TYPE_CHECKING_FAILURE"
    SECURITY_FAILURE = "SECURITY_FAILURE"
    PERFORMANCE_REGRESSION = "PERFORMANCE_REGRESSION"
    FLAKY_OR_TRANSIENT_FAILURE = "FLAKY_OR_TRANSIENT_FAILURE"
    WORKFLOW_PERMISSION_PROBLEM = "WORKFLOW_PERMISSION_PROBLEM"
    UNKNOWN_OR_INSUFFICIENT_EVIDENCE = "UNKNOWN_OR_INSUFFICIENT_EVIDENCE"


class CIMonitorConfig(BaseModel):
    """Bounded polling configuration for CI monitoring."""

    model_config = ConfigDict(extra="forbid")

    poll_interval_seconds: float = Field(default=30.0, ge=0.0, le=300.0)
    max_monitoring_seconds: float = Field(default=3600.0, ge=1.0, le=7200.0)
    max_polls: int = Field(default=120, ge=1, le=500)
    backoff_multiplier: float = Field(default=1.5, ge=1.0, le=4.0)
    max_backoff_seconds: float = Field(default=120.0, ge=1.0, le=600.0)


class CheckRunRecord(BaseModel):
    """Individual GitHub check run or commit status bound to a head SHA."""

    check_id: str
    name: str
    head_sha: str
    status: str  # queued, in_progress, completed
    conclusion: Optional[str] = None  # success, failure, cancelled, timed_out, skipped, neutral, action_required
    html_url: Optional[str] = None
    app_slug: Optional[str] = None
    details_excerpt: Optional[str] = None


class WorkflowRunRecord(BaseModel):
    """GitHub Actions workflow run bound to a head SHA."""

    run_id: int
    name: str
    head_sha: str
    status: str
    conclusion: Optional[str] = None
    html_url: Optional[str] = None


class BranchProtectionSummary(BaseModel):
    """Observable branch protection and ruleset requirements."""

    requirements_known: bool = False
    required_status_checks: List[str] = Field(default_factory=list)
    required_approving_review_count: int = 0
    require_code_owner_reviews: bool = False
    error: Optional[str] = None


class CIPollSnapshot(BaseModel):
    """Point-in-time CI and PR state bound to a specific PR head SHA."""

    pr_number: int
    repo_full_name: str
    pr_state: str  # open, closed
    merged: bool = False
    draft: bool = False
    base_branch: str
    head_sha: str
    mergeable_state: Optional[str] = None  # clean, dirty, behind, blocked, unknown
    has_merge_conflicts: bool = False
    is_stale_branch: bool = False
    aggregate_state: CIHeadState
    check_runs: List[CheckRunRecord] = Field(default_factory=list)
    workflow_runs: List[WorkflowRunRecord] = Field(default_factory=list)
    branch_protection: BranchProtectionSummary = Field(default_factory=BranchProtectionSummary)
    required_checks_passed: bool = False
    approvals_count: int = 0
    changes_requested_count: int = 0
    unresolved_review_threads: int = 0
    rate_limited: bool = False
    errors: List[str] = Field(default_factory=list)
    polled_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CIFailureDiagnosis(BaseModel):
    """Structured diagnosis of a CI failure bound to a specific head SHA."""

    head_sha: str
    category: CIFailureCategory
    failing_check_names: List[str] = Field(default_factory=list)
    failing_run_ids: List[int] = Field(default_factory=list)
    failure_signature: str
    sanitized_excerpt: str = ""
    affected_files: List[str] = Field(default_factory=list)
    is_repairable: bool = False
    is_transient_rerunnable: bool = False
    prompt_injection_detected: bool = False
    reasons: List[str] = Field(default_factory=list)


class GitHubCIMonitor:
    """Read-only monitor for a FORGE-created PR and its exact head commit CI."""

    def __init__(
        self,
        inspector: GitHubAuthInspector,
        *,
        sleep_fn: Optional[Callable[[float], None]] = None,
        now_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.gh = inspector
        self._sleep = sleep_fn or time.sleep
        self._now = now_fn or time.monotonic

    def fetch_snapshot(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        expected_head_sha: Optional[str] = None,
    ) -> CIPollSnapshot:
        """Fetch PR state, head-bound check runs, workflow runs, and protection rules."""
        errors: List[str] = []
        rate_limited = False

        pr_resp = self.gh._request_get(f"/repos/{owner}/{repo}/pulls/{pr_number}")
        if pr_resp.status_code in {403, 429} and pr_resp.headers.get("X-RateLimit-Remaining") == "0":
            rate_limited = True
        if pr_resp.status_code != 200:
            raise RuntimeError(f"Failed to fetch PR #{pr_number} (HTTP {pr_resp.status_code}).")
        pr_data = pr_resp.json()

        pr_state = str(pr_data.get("state") or "open")
        merged = bool(pr_data.get("merged", False))
        draft = bool(pr_data.get("draft", False))
        base_branch = str((pr_data.get("base") or {}).get("ref") or "main")
        head_sha = str((pr_data.get("head") or {}).get("sha") or "")
        mergeable_state = pr_data.get("mergeable_state")
        has_conflicts = mergeable_state == "dirty"
        is_stale = mergeable_state == "behind"

        if expected_head_sha and head_sha and head_sha != expected_head_sha:
            errors.append(
                f"PR head SHA changed from expected '{expected_head_sha[:12]}' to '{head_sha[:12]}'."
            )

        check_runs: List[CheckRunRecord] = []
        cr_resp = self.gh._request_get(
            f"/repos/{owner}/{repo}/commits/{head_sha}/check-runs",
            params={"per_page": 100},
        )
        if cr_resp.status_code == 200:
            for item in cr_resp.json().get("check_runs") or []:
                if (item.get("head_sha") or head_sha) != head_sha:
                    # Reject stale-commit check runs
                    continue
                output = item.get("output") or {}
                excerpt = _sanitize_text(
                    "\n".join(filter(None, [output.get("title"), output.get("summary")])),
                    getattr(self.gh, "_token", None),
                )[:1000]
                check_runs.append(
                    CheckRunRecord(
                        check_id=str(item.get("id", "")),
                        name=str(item.get("name") or "unnamed-check"),
                        head_sha=head_sha,
                        status=str(item.get("status") or "queued"),
                        conclusion=item.get("conclusion"),
                        html_url=item.get("html_url"),
                        app_slug=(item.get("app") or {}).get("slug"),
                        details_excerpt=excerpt or None,
                    )
                )
        else:
            if cr_resp.status_code in {403, 429}:
                rate_limited = True
            errors.append(f"Check-runs lookup returned HTTP {cr_resp.status_code}.")

        # Combined commit statuses (legacy CI status API)
        st_resp = self.gh._request_get(f"/repos/{owner}/{repo}/commits/{head_sha}/status")
        if st_resp.status_code == 200:
            st_data = st_resp.json()
            if (st_data.get("sha") or head_sha) == head_sha:
                for st in st_data.get("statuses") or []:
                    state = str(st.get("state") or "pending")
                    mapped_status = "completed" if state in {"success", "failure", "error"} else "in_progress"
                    mapped_conc = "success" if state == "success" else ("failure" if state in {"failure", "error"} else None)
                    check_runs.append(
                        CheckRunRecord(
                            check_id=f"status_{st.get('id', st.get('context', ''))}",
                            name=str(st.get("context") or "commit-status"),
                            head_sha=head_sha,
                            status=mapped_status,
                            conclusion=mapped_conc,
                            html_url=st.get("target_url"),
                            details_excerpt=_sanitize_text(
                                str(st.get("description") or ""), getattr(self.gh, "_token", None)
                            )[:500]
                            or None,
                        )
                    )

        # Workflow runs bound strictly to head_sha
        workflow_runs: List[WorkflowRunRecord] = []
        wf_resp = self.gh._request_get(
            f"/repos/{owner}/{repo}/actions/runs",
            params={"head_sha": head_sha, "per_page": 50},
        )
        if wf_resp.status_code == 200:
            for run in wf_resp.json().get("workflow_runs") or []:
                if run.get("head_sha") != head_sha:
                    continue
                workflow_runs.append(
                    WorkflowRunRecord(
                        run_id=int(run["id"]),
                        name=str(run.get("name") or "workflow"),
                        head_sha=head_sha,
                        status=str(run.get("status") or "queued"),
                        conclusion=run.get("conclusion"),
                        html_url=run.get("html_url"),
                    )
                )

        # Branch protection / required checks (unavailable -> requirements_known=False)
        protection = self._fetch_branch_protection(owner, repo, base_branch)

        # Review approvals & change requests
        approvals_count = 0
        changes_requested_count = 0
        rev_resp = self.gh._request_get(f"/repos/{owner}/{repo}/pulls/{pr_number}/reviews")
        if rev_resp.status_code == 200:
            latest_by_user: Dict[str, str] = {}
            for rev in rev_resp.json() or []:
                user = (rev.get("user") or {}).get("login")
                state = str(rev.get("state") or "").upper()
                if user and state in {"APPROVED", "CHANGES_REQUESTED", "DISMISSED"}:
                    latest_by_user[user] = state
            approvals_count = sum(1 for s in latest_by_user.values() if s == "APPROVED")
            changes_requested_count = sum(1 for s in latest_by_user.values() if s == "CHANGES_REQUESTED")

        aggregate, req_passed = self._compute_aggregate_state(
            check_runs=check_runs,
            workflow_runs=workflow_runs,
            protection=protection,
            errors=errors,
        )

        return CIPollSnapshot(
            pr_number=pr_number,
            repo_full_name=f"{owner}/{repo}",
            pr_state=pr_state,
            merged=merged,
            draft=draft,
            base_branch=base_branch,
            head_sha=head_sha,
            mergeable_state=mergeable_state,
            has_merge_conflicts=has_conflicts,
            is_stale_branch=is_stale,
            aggregate_state=aggregate,
            check_runs=check_runs,
            workflow_runs=workflow_runs,
            branch_protection=protection,
            required_checks_passed=req_passed,
            approvals_count=approvals_count,
            changes_requested_count=changes_requested_count,
            rate_limited=rate_limited,
            errors=errors,
        )

    def _fetch_branch_protection(self, owner: str, repo: str, branch: str) -> BranchProtectionSummary:
        resp = self.gh._request_get(f"/repos/{owner}/{repo}/branches/{branch}/protection")
        if resp.status_code == 200:
            data = resp.json()
            rsc = data.get("required_status_checks") or {}
            contexts = list(rsc.get("contexts") or [])
            for chk in rsc.get("checks") or []:
                ctx = chk.get("context")
                if ctx and ctx not in contexts:
                    contexts.append(ctx)
            pr_rev = data.get("required_pull_request_reviews") or {}
            return BranchProtectionSummary(
                requirements_known=True,
                required_status_checks=contexts,
                required_approving_review_count=int(pr_rev.get("required_approving_review_count") or 0),
                require_code_owner_reviews=bool(pr_rev.get("require_code_owner_reviews", False)),
            )
        if resp.status_code == 404:
            # 404 can mean unprotected or inaccessible; check rulesets before concluding
            rs_resp = self.gh._request_get(f"/repos/{owner}/{repo}/rules/branches/{branch}")
            if rs_resp.status_code == 200:
                rules = rs_resp.json() or []
                req_checks: List[str] = []
                req_approvals = 0
                for rule in rules:
                    rtype = rule.get("type")
                    params = rule.get("parameters") or {}
                    if rtype == "required_status_checks":
                        for c in params.get("required_status_checks") or []:
                            if c.get("context"):
                                req_checks.append(c["context"])
                    elif rtype == "pull_request":
                        req_approvals = max(req_approvals, int(params.get("required_approving_review_count") or 0))
                return BranchProtectionSummary(
                    requirements_known=True,
                    required_status_checks=req_checks,
                    required_approving_review_count=req_approvals,
                )
        return BranchProtectionSummary(
            requirements_known=False,
            error=f"Branch protection requirements unavailable (HTTP {resp.status_code}).",
        )

    @staticmethod
    def _compute_aggregate_state(
        *,
        check_runs: List[CheckRunRecord],
        workflow_runs: List[WorkflowRunRecord],
        protection: BranchProtectionSummary,
        errors: List[str],
    ) -> Tuple[CIHeadState, bool]:
        if errors and not check_runs and not workflow_runs:
            return CIHeadState.UNKNOWN, False

        failing_conclusions = {"failure", "cancelled", "timed_out", "action_required", "startup_failure"}
        all_items = list(check_runs) + list(workflow_runs)

        # Any explicit failure on required or observed checks -> FAILED
        has_failure = any(
            item.status == "completed" and (item.conclusion or "").lower() in failing_conclusions
            for item in all_items
        )
        if has_failure:
            return CIHeadState.FAILED, False

        has_pending = any(item.status != "completed" for item in all_items)
        if has_pending:
            return CIHeadState.PENDING, False

        if protection.requirements_known and protection.required_status_checks:
            by_name = {c.name: c for c in check_runs}
            for req in protection.required_status_checks:
                c = by_name.get(req)
                if c is None:
                    return CIHeadState.PENDING, False
                if c.status != "completed":
                    return CIHeadState.PENDING, False
                if (c.conclusion or "").lower() != "success":
                    return CIHeadState.FAILED, False
            return CIHeadState.PASSED, True

        if not all_items:
            return CIHeadState.UNKNOWN, False

        # All observed checks completed without failure
        if not protection.requirements_known:
            return CIHeadState.UNKNOWN, False

        return CIHeadState.PASSED, True

    def poll_until_settled(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        config: Optional[CIMonitorConfig] = None,
        expected_head_sha: Optional[str] = None,
        cancel_requested: Optional[Callable[[], bool]] = None,
    ) -> CIPollSnapshot:
        """Poll CI with bounded deadline, rate-limit backoff, and cancellation support."""
        cfg = config or CIMonitorConfig()
        start = self._now()
        interval = cfg.poll_interval_seconds
        last_snap: Optional[CIPollSnapshot] = None

        for poll_idx in range(cfg.max_polls):
            if cancel_requested is not None and cancel_requested():
                if last_snap is not None:
                    last_snap.errors.append("CI monitoring cancelled by operator/session.")
                    return last_snap
                raise RuntimeError("CI monitoring cancelled before first poll.")

            snap = self.fetch_snapshot(owner, repo, pr_number, expected_head_sha=expected_head_sha)
            last_snap = snap
            if snap.merged or snap.pr_state == "closed":
                return snap
            if snap.aggregate_state in {CIHeadState.PASSED, CIHeadState.FAILED}:
                return snap
            if snap.aggregate_state == CIHeadState.UNKNOWN and not snap.rate_limited and poll_idx > 0:
                return snap

            elapsed = self._now() - start
            if elapsed >= cfg.max_monitoring_seconds or poll_idx + 1 >= cfg.max_polls:
                snap.errors.append("CI monitoring deadline or max_polls reached.")
                return snap

            sleep_for = min(interval, max(0.0, cfg.max_monitoring_seconds - elapsed))
            self._sleep(sleep_for)
            if snap.rate_limited:
                interval = min(cfg.max_backoff_seconds, max(interval, 1.0) * cfg.backoff_multiplier)
            else:
                interval = cfg.poll_interval_seconds

        assert last_snap is not None
        return last_snap


class CILogFetcher:
    """Bounded, secret-redacting log fetcher for GitHub Actions jobs."""

    def __init__(self, inspector: GitHubAuthInspector) -> None:
        self.gh = inspector

    def fetch_failed_job_logs(self, owner: str, repo: str, run_id: int) -> Tuple[str, bool]:
        """Return (sanitized_log_excerpt, prompt_injection_detected)."""
        jobs_resp = self.gh._request_get(f"/repos/{owner}/{repo}/actions/runs/{run_id}/jobs")
        if jobs_resp.status_code != 200:
            return f"Unable to fetch jobs for run {run_id} (HTTP {jobs_resp.status_code}).", False

        excerpts: List[str] = []
        injection_found = False
        token = getattr(self.gh, "_token", None)

        for job in jobs_resp.json().get("jobs") or []:
            if (job.get("conclusion") or "").lower() not in {"failure", "timed_out", "cancelled"}:
                continue
            job_id = job.get("id")
            if job_id is None:
                continue
            failed_steps = [
                s.get("name", "")
                for s in (job.get("steps") or [])
                if (s.get("conclusion") or "").lower() == "failure"
            ]
            ann_texts: List[str] = []
            try:
                ann_resp = self.gh._request_get(f"/repos/{owner}/{repo}/check-runs/{job_id}/annotations")
                if ann_resp.status_code == 200:
                    for ann in (ann_resp.json() or [])[:20]:
                        ann_texts.append(
                            _sanitize_text(
                                f"{ann.get('path', '')}:{ann.get('start_line', '')} {ann.get('message', '')}",
                                token,
                            )
                        )
            except Exception:
                pass
            try:
                log_resp = self.gh._request_get(f"/repos/{owner}/{repo}/actions/jobs/{job_id}/logs")
                if log_resp.status_code == 200:
                    raw = log_resp.content[:MAX_CI_LOG_BYTES].decode("utf-8", errors="replace")
                    clean = _sanitize_text(raw, token)
                    if _contains_prompt_injection(clean):
                        injection_found = True
                    excerpts.append(f"=== Job {job.get('name', job_id)} ===\n{clean[-4000:]}")
                    continue
            except Exception:
                pass
            excerpts.append(
                f"=== Job {job.get('name', job_id)} ===\n"
                f"Failed steps: {', '.join(failed_steps)}\n"
                + ("\n".join(ann_texts) if ann_texts else "")
            )

        combined = redact_secrets("\n\n".join(excerpts))[:12000]
        return combined, injection_found


class CIFailureClassifier:
    """Deterministic classifier for CI failures from check runs and sanitized logs."""

    @staticmethod
    def classify(
        snapshot: CIPollSnapshot,
        *,
        log_excerpt: str = "",
        changed_files: Optional[List[str]] = None,
        prompt_injection_detected: bool = False,
    ) -> CIFailureDiagnosis:
        failing_checks = [
            c.name
            for c in snapshot.check_runs
            if c.status == "completed"
            and (c.conclusion or "").lower() in {"failure", "timed_out", "cancelled", "action_required"}
        ]
        failing_runs = [
            r.run_id
            for r in snapshot.workflow_runs
            if r.status == "completed"
            and (r.conclusion or "").lower() in {"failure", "timed_out", "cancelled", "action_required"}
        ]
        text_parts = [log_excerpt]
        for c in snapshot.check_runs:
            if c.name in failing_checks and c.details_excerpt:
                text_parts.append(c.details_excerpt)
        combined = "\n".join(text_parts)
        lower = combined.lower()

        affected = list(changed_files or [])
        mentioned_files = [
            m for m in re.findall(r"([A-Za-z0-9_./-]+\.py)", combined)
            if m in affected or any(m.endswith("/" + a) for a in affected)
        ]

        category = CIFailureCategory.UNKNOWN_OR_INSUFFICIENT_EVIDENCE
        is_repairable = False
        is_transient = False
        reasons: List[str] = []

        if any(p in lower for p in ("resource not accessible by integration", "permission denied", "403 forbidden", "insufficient permissions")):
            category = CIFailureCategory.WORKFLOW_PERMISSION_PROBLEM
            reasons.append("Workflow lacks required GitHub token permissions.")
        elif any(p in lower for p in ("timed out", "connection reset", "econnreset", "temporary failure in name resolution", "502 bad gateway", "503 service unavailable")) or any(
            (c.conclusion or "").lower() in {"timed_out", "cancelled"} for c in snapshot.check_runs if c.name in failing_checks
        ):
            category = CIFailureCategory.FLAKY_OR_TRANSIENT_FAILURE
            is_transient = True
            reasons.append("Transient network, runner timeout, or cancelled workflow signal.")
        elif any(p in lower for p in ("bandit", "pip-audit", "semgrep", "vulnerability", "cve-", "security gate")):
            category = CIFailureCategory.SECURITY_FAILURE
            reasons.append("Security check or dependency audit failed.")
        elif any(p in lower for p in ("mypy", "pyright", "type error", "incompatible return value type", "has no attribute")):
            category = CIFailureCategory.TYPE_CHECKING_FAILURE
            is_repairable = True
            reasons.append("Static type-checking failure detected.")
        elif any(p in lower for p in ("ruff", "flake8", "black", "would reformat", "isort", "e501", "f401", "lint")):
            category = CIFailureCategory.LINT_OR_FORMATTING_ISSUE
            is_repairable = True
            reasons.append("Linting or formatting check failed.")
        elif any(p in lower for p in ("syntaxerror", "indentationerror", "compileall", "build failed")):
            category = CIFailureCategory.BUILD_OR_COMPILATION_FAILURE
            is_repairable = True
            reasons.append("Compilation or syntax error detected.")
        elif any(p in lower for p in ("modulenotfounderror", "no module named", "pip install", "could not find a version")):
            category = CIFailureCategory.DEPENDENCY_OR_ENVIRONMENT_FAILURE
            reasons.append("Missing dependency or CI environment setup failure.")
        elif any(p in lower for p in ("benchmark", "latency regression", "performance regression")):
            category = CIFailureCategory.PERFORMANCE_REGRESSION
            reasons.append("Performance regression detected.")
        elif any(p in lower for p in ("assertionerror", "failed ", "e       assert", "assert ", "pytest")):
            other_test_files = [
                m for m in re.findall(r"([A-Za-z0-9_./-]+test[A-Za-z0-9_./-]*\.py)", combined)
                if m not in affected and not any(m.endswith("/" + a) for a in affected)
            ]
            if mentioned_files or not affected or not other_test_files:
                category = CIFailureCategory.FORGE_INTRODUCED_DEFECT
                is_repairable = True
                reasons.append("Test failure references FORGE-modified files or contribution tests.")
            else:
                category = CIFailureCategory.EXISTING_UPSTREAM_TEST_FAILURE
                reasons.append("Test failure appears in unmodified upstream tests.")
        else:
            reasons.append("Insufficient diagnostic signal in CI check outputs/logs.")

        sig_payload = f"{category.value}:{','.join(sorted(failing_checks))}:{combined[:500]}"
        sig = hashlib.sha256(sig_payload.encode("utf-8")).hexdigest()[:16]

        return CIFailureDiagnosis(
            head_sha=snapshot.head_sha,
            category=category,
            failing_check_names=failing_checks,
            failing_run_ids=failing_runs,
            failure_signature=sig,
            sanitized_excerpt=redact_secrets(combined)[:2000],
            affected_files=sorted(set(mentioned_files or affected)),
            is_repairable=is_repairable,
            is_transient_rerunnable=is_transient,
            prompt_injection_detected=prompt_injection_detected,
            reasons=reasons,
        )
