"""Phase 16 M1: Verified Contribution Eligibility Gate.

Consumes the final Phase 15 repair dossier, GitHub auth/identity,
contribution policy report, and duplicate detection results to produce
a tamper-evident eligibility decision. Never publishes or bypasses approvals.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional
import uuid

from pydantic import BaseModel, Field

from forge.analysis.evidence import create_evidence
from forge.publication.duplicate_detector import (
    DefectQueryContext,
    DuplicateClassification,
    DuplicateDetectionReport,
    DuplicateDetector,
    GitHubIssueDiscoveryService,
    extract_exception_signatures,
)
from forge.publication.github_preflight import (
    ContributionPolicyReport,
    GitHubAuthInspector,
    GitHubAuthStatus,
    GitHubRepoIdentity,
    PolicyDecision,
    analyze_contribution_policy,
    resolve_github_repository_identity,
)
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.schemas import EvidenceType
from forge.workflow.p15_repair import P15RepairDossier

P16_ELIGIBILITY_PROVENANCE = "forge:p16:contribution_eligibility"

_SECURITY_DEFECT_CATEGORIES = {
    "security_vulnerability",
    "unsafe_path",
    "hardcoded_secret",
    "command_injection",
    "path_traversal",
    "sql_injection",
    "ssrf",
    "xss",
}


class EligibilityDecision(str, Enum):
    ELIGIBLE_FOR_PREPARATION = "ELIGIBLE_FOR_PREPARATION"
    BLOCKED_AUTHENTICATION = "BLOCKED_AUTHENTICATION"
    BLOCKED_PERMISSIONS = "BLOCKED_PERMISSIONS"
    BLOCKED_POLICY = "BLOCKED_POLICY"
    BLOCKED_DUPLICATE = "BLOCKED_DUPLICATE"
    BLOCKED_UNVERIFIED_REPAIR = "BLOCKED_UNVERIFIED_REPAIR"
    BLOCKED_STALE_EVIDENCE = "BLOCKED_STALE_EVIDENCE"
    BLOCKED_SECURITY_DISCLOSURE = "BLOCKED_SECURITY_DISCLOSURE"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    INCONCLUSIVE = "INCONCLUSIVE"


class ContributionEligibilityArtifact(BaseModel):
    """Typed, tamper-evident contribution eligibility artifact."""

    eligibility_id: str
    run_id: str
    finding_id: str
    decision: EligibilityDecision
    account_login: Optional[str] = None
    repository_full_name: Optional[str] = None
    target_revision: Optional[str] = None
    patch_digest: str = ""
    regression_test_digest: str = ""
    dossier_id: str = ""
    approval_required: bool = True
    auth_status: Optional[GitHubAuthStatus] = None
    repo_identity: Optional[GitHubRepoIdentity] = None
    policy_report: Optional[ContributionPolicyReport] = None
    duplicate_report: Optional[DuplicateDetectionReport] = None
    private_disclosure_channel: Optional[str] = None
    reasons: List[str] = Field(default_factory=list)
    required_actions: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ContributionEligibilityService:
    """Evaluates whether a verified Phase 15 repair is eligible for contribution prep."""

    def __init__(self, store: Optional[Any] = None) -> None:
        self.store = store

    def evaluate(
        self,
        *,
        dossier: P15RepairDossier,
        repo_root: Path,
        defect_category: str = "logic_error",
        finding_title: str = "",
        finding_description: str = "",
        inspector: Optional[GitHubAuthInspector] = None,
        local_only: bool = False,
    ) -> ContributionEligibilityArtifact:
        """Run read-only eligibility checks and return a bound decision artifact."""
        repo_root = Path(repo_root).resolve()
        elig_id = f"elig_{uuid.uuid4().hex[:12]}"
        reg_digest = (
            dossier.regression_test_artifacts.test_digest
            if dossier.regression_test_artifacts is not None
            else ""
        )

        # 1. Verify Phase 15 repair completeness & integrity
        if (
            dossier.actual_verification_status != "VERIFIED_FIXED"
            or dossier.candidate_patch is None
            or not dossier.patch_digest
            or not dossier.original_repository_integrity_ok
        ):
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_UNVERIFIED_REPAIR,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                reasons=[f"Repair dossier is not VERIFIED_FIXED (status={dossier.actual_verification_status})."],
                required_actions=["Complete full Phase 15 repair verification before contribution preflight."],
            )

        strat = dossier.repair_strategy
        strat_text = f"{strat.strategy_id} {strat.title} {strat.description} {strat.approach}".lower()
        if (
            strat.approach == "unknown_or_manual_investigation"
            or "manual investigation" in strat_text
            or "insufficient_evidence" in strat_text
            or "insufficient/unresolved" in strat_text
            or not dossier.root_cause_report_id
        ):
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_UNVERIFIED_REPAIR,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                reasons=[
                    "Repair dossier has insufficient or contradictory causal/strategy evidence "
                    f"(approach={strat.approach}, title='{strat.title}')."
                ],
                required_actions=["Establish verified causal root-cause evidence and actionable strategy before contribution."],
            )

        if compute_patch_digest(dossier.candidate_patch.unified_diff) != dossier.patch_digest:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_STALE_EVIDENCE,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                reasons=["Candidate patch digest mismatch against unified diff."],
            )

        if dossier.regression_test_artifacts is not None and reg_digest:
            actual_td = hashlib.sha256(dossier.regression_test_artifacts.test_code.encode("utf-8")).hexdigest()
            if actual_td != reg_digest:
                return ContributionEligibilityArtifact(
                    eligibility_id=elig_id,
                    run_id=dossier.run_id,
                    finding_id=dossier.finding_id,
                    decision=EligibilityDecision.BLOCKED_STALE_EVIDENCE,
                    patch_digest=dossier.patch_digest,
                    regression_test_digest=reg_digest,
                    dossier_id=dossier.dossier_id,
                    reasons=["Regression test digest mismatch."],
                )

        # 2. Policy analysis (local untrusted document inspection)
        policy_report = analyze_contribution_policy(repo_root)

        # 3. Security disclosure gate (never submit security vulnerabilities publicly)
        if defect_category.lower() in _SECURITY_DEFECT_CATEGORIES:
            channel = policy_report.security_disclosure_channel or "Private maintainer security contact (see SECURITY.md)"
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_SECURITY_DISCLOSURE,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                policy_report=policy_report,
                private_disclosure_channel=channel,
                reasons=["Security-sensitive finding must not be submitted via public issues or PRs."],
                required_actions=[f"Report privately via: {channel}"],
            )

        # 4. Repository identity resolution
        try:
            repo_identity = resolve_github_repository_identity(repo_root)
        except ValueError as exc:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.INCONCLUSIVE,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                policy_report=policy_report,
                reasons=[f"Unable to resolve GitHub repository identity: {exc}"],
            )

        if repo_identity.has_local_changes:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_STALE_EVIDENCE,
                repository_full_name=repo_identity.upstream_full_name or repo_identity.full_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=["Local repository has uncommitted changes; snapshot is not clean."],
            )

        # 5. Local-only mode stops before any GitHub network requests
        if local_only:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.INCONCLUSIVE,
                repository_full_name=repo_identity.upstream_full_name or repo_identity.full_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=["Local-only mode prevented contacting GitHub API for auth, remote state, and duplicates."],
            )

        # 6. Authentication & remote repository inspection
        gh = inspector or GitHubAuthInspector()
        auth_status = gh.inspect_auth()
        if not auth_status.authenticated or auth_status.sso_required:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_AUTHENTICATION,
                account_login=auth_status.account_login,
                repository_full_name=repo_identity.upstream_full_name or repo_identity.full_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=[auth_status.error or "GitHub authentication or SSO authorization is required."],
            )

        repo_identity = gh.inspect_repository(repo_identity)
        target_name = repo_identity.upstream_full_name or repo_identity.full_name
        if repo_identity.accessible is False or repo_identity.archived or repo_identity.disabled:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_PERMISSIONS,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=["Target GitHub repository is inaccessible, archived, or disabled."],
            )

        if not repo_identity.target_branch_head_sha:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.INCONCLUSIVE,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=["Target upstream branch revision could not be verified (unknown target revision)."],
            )

        if repo_identity.is_stale_against_target:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_STALE_EVIDENCE,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.target_branch_head_sha or repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=["Verified repair base commit is stale relative to target branch head."],
                required_actions=["Re-verify repair against the latest target branch revision."],
            )

        # 7. Contribution policy check
        if policy_report.decision == PolicyDecision.PROHIBITED:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_POLICY,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                reasons=policy_report.reasons,
                required_actions=policy_report.required_actions,
            )

        # 8. Read-only duplicate detection
        target_owner = repo_identity.upstream_owner or repo_identity.owner
        target_repo = repo_identity.upstream_repo or repo_identity.repo
        q_ctx = DefectQueryContext(
            title=finding_title or dossier.repair_strategy.title,
            description=finding_description or dossier.repair_strategy.description,
            affected_files=list(dossier.candidate_patch.affected_files),
            affected_symbols=list(dossier.repair_strategy.affected_symbols),
            exception_signatures=extract_exception_signatures(
                f"{finding_title} {finding_description} {dossier.repair_strategy.expected_behavior}"
            ),
        )
        discovery = GitHubIssueDiscoveryService(inspector=gh)
        cand_items, complete, req_used, disc_errors = discovery.discover(target_owner, target_repo, q_ctx)
        dup_report = DuplicateDetector().evaluate(
            q_ctx,
            cand_items,
            search_complete=complete,
            requests_used=req_used,
            errors=disc_errors,
        )

        if dup_report.overall_classification in {
            DuplicateClassification.EXACT_DUPLICATE,
            DuplicateClassification.LIKELY_DUPLICATE,
        } or dup_report.existing_fix_detected:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.BLOCKED_DUPLICATE,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                duplicate_report=dup_report,
                reasons=[f"Duplicate or existing fix detected ({dup_report.overall_classification.value})."],
                required_actions=["Inspect existing matching GitHub issue/PR before any contribution."],
            )

        if dup_report.overall_classification == DuplicateClassification.INSUFFICIENT_EVIDENCE:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.INCONCLUSIVE,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                duplicate_report=dup_report,
                reasons=["Duplicate search was incomplete or unavailable; cannot confirm no duplicate exists."],
            )

        if policy_report.decision in {PolicyDecision.NEEDS_REVIEW, PolicyDecision.UNKNOWN}:
            return ContributionEligibilityArtifact(
                eligibility_id=elig_id,
                run_id=dossier.run_id,
                finding_id=dossier.finding_id,
                decision=EligibilityDecision.NEEDS_REVIEW,
                account_login=auth_status.account_login,
                repository_full_name=target_name,
                target_revision=repo_identity.head_sha,
                patch_digest=dossier.patch_digest,
                regression_test_digest=reg_digest,
                dossier_id=dossier.dossier_id,
                auth_status=auth_status,
                repo_identity=repo_identity,
                policy_report=policy_report,
                duplicate_report=dup_report,
                reasons=policy_report.reasons,
                required_actions=policy_report.required_actions,
            )

        return ContributionEligibilityArtifact(
            eligibility_id=elig_id,
            run_id=dossier.run_id,
            finding_id=dossier.finding_id,
            decision=EligibilityDecision.ELIGIBLE_FOR_PREPARATION,
            account_login=auth_status.account_login,
            repository_full_name=target_name,
            target_revision=repo_identity.head_sha,
            patch_digest=dossier.patch_digest,
            regression_test_digest=reg_digest,
            dossier_id=dossier.dossier_id,
            approval_required=True,
            auth_status=auth_status,
            repo_identity=repo_identity,
            policy_report=policy_report,
            duplicate_report=dup_report,
            reasons=["Verified repair passed read-only auth, policy, and duplicate preflight checks."],
            required_actions=policy_report.required_actions + [
                "Eligibility is NOT permission to publish; explicit operator approval is required before any external write."
            ],
        )

    def persist_eligibility(self, artifact: ContributionEligibilityArtifact) -> None:
        if self.store is None:
            return
        payload = artifact.model_dump_json()
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        ev = create_evidence(
            run_id=artifact.run_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            description=f"P16-M1 contribution eligibility {artifact.eligibility_id} ({artifact.decision.value})",
            content=payload,
            finding_id=artifact.finding_id,
            details={
                "eligibility_id": artifact.eligibility_id,
                "decision": artifact.decision.value,
                "patch_digest": artifact.patch_digest,
                "artifact_digest": digest,
            },
            provenance=P16_ELIGIBILITY_PROVENANCE,
        )
        self.store.attach_evidence(ev)

    def load_eligibility(
        self,
        run_id: str,
        *,
        eligibility_id: Optional[str] = None,
    ) -> Optional[ContributionEligibilityArtifact]:
        if self.store is None:
            return None
        records = [
            ev for ev in self.store.list_evidence_for_run(run_id)
            if ev.evidence_type == EvidenceType.VERIFICATION_RESULT
            and ev.provenance == P16_ELIGIBILITY_PROVENANCE
        ]
        if not records:
            return None
        candidates = records if eligibility_id is None else [
            ev for ev in records if ev.details.get("eligibility_id") == eligibility_id
        ]
        if not candidates:
            return None
        record = candidates[-1]
        expected_digest = record.details.get("artifact_digest")
        if not expected_digest:
            raise ValueError("Persisted contribution eligibility is missing mandatory artifact_digest.")
        actual_digest = hashlib.sha256(record.content.encode("utf-8")).hexdigest()
        if actual_digest != expected_digest:
            raise ValueError("Persisted contribution eligibility digest integrity check failed.")
        artifact = ContributionEligibilityArtifact.model_validate_json(record.content)
        if artifact.run_id != run_id or artifact.finding_id != record.finding_id:
            raise ValueError("Persisted contribution eligibility run/finding binding mismatch.")
        if eligibility_id is not None and artifact.eligibility_id != eligibility_id:
            raise ValueError("Persisted contribution eligibility ID mismatch.")
        if record.details.get("patch_digest") != artifact.patch_digest or not artifact.dossier_id:
            raise ValueError("Persisted contribution eligibility repair artifact binding mismatch.")
        if not artifact.approval_required:
            raise ValueError("Persisted contribution eligibility violated mandatory approval_required invariant.")
        return artifact


def eligibility_evidence_matches(
    persisted: ContributionEligibilityArtifact,
    fresh: ContributionEligibilityArtifact,
) -> bool:
    """Return True when two eligibility artifacts reflect identical underlying evidence."""
    persisted_pol = persisted.policy_report
    fresh_pol = fresh.policy_report
    persisted_dup = persisted.duplicate_report
    fresh_dup = fresh.duplicate_report
    persisted_repo = persisted.repo_identity
    fresh_repo = fresh.repo_identity
    return (
        persisted.run_id == fresh.run_id
        and persisted.finding_id == fresh.finding_id
        and persisted.decision == fresh.decision
        and persisted.account_login == fresh.account_login
        and persisted.repository_full_name == fresh.repository_full_name
        and persisted.target_revision == fresh.target_revision
        and persisted.patch_digest == fresh.patch_digest
        and persisted.regression_test_digest == fresh.regression_test_digest
        and persisted.dossier_id == fresh.dossier_id
        and persisted.approval_required == fresh.approval_required
        and persisted.private_disclosure_channel == fresh.private_disclosure_channel
        and (
            (persisted_pol.decision if persisted_pol else None)
            == (fresh_pol.decision if fresh_pol else None)
        )
        and (
            (persisted_pol.dco_required if persisted_pol else None)
            == (fresh_pol.dco_required if fresh_pol else None)
        )
        and (
            (persisted_pol.cla_required if persisted_pol else None)
            == (fresh_pol.cla_required if fresh_pol else None)
        )
        and (
            (persisted_pol.issue_first_required if persisted_pol else None)
            == (fresh_pol.issue_first_required if fresh_pol else None)
        )
        and (
            (persisted_pol.rules if persisted_pol else [])
            == (fresh_pol.rules if fresh_pol else [])
        )
        and (
            (persisted_dup.overall_classification if persisted_dup else None)
            == (fresh_dup.overall_classification if fresh_dup else None)
        )
        and (
            (persisted_repo.upstream_full_name if persisted_repo else None)
            == (fresh_repo.upstream_full_name if fresh_repo else None)
        )
        and (
            (persisted_repo.default_branch if persisted_repo else None)
            == (fresh_repo.default_branch if fresh_repo else None)
        )
        and (
            (persisted_repo.visibility if persisted_repo else None)
            == (fresh_repo.visibility if fresh_repo else None)
        )
    )
