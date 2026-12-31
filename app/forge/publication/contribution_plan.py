"""Phase 16 M2: Authorized Contribution Execution Plan & Scoped Policy.

Defines the typed ContributionExecutionPlan, explicit ContributionAuthorization,
and ScopedContributionPolicy. Default behavior is non-publishing (dry-run).
Never treats issue selection, repair verification, or eligibility alone as
publication authorization.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Set
import uuid

from pydantic import BaseModel, ConfigDict, Field

from forge.publication.eligibility import (
    ContributionEligibilityArtifact,
    EligibilityDecision,
)
from forge.workflow.p15_repair import P15RepairDossier

_BRANCH_SAFE_RE = re.compile(r"^forge/[a-z0-9][a-z0-9_\-/]{2,80}$")
_PROTECTED_BRANCHES = {"main", "master", "develop", "production", "trunk"}


class ScopedContributionPolicy(BaseModel):
    """Explicitly authorized, scoped unattended contribution policy."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    allowed_accounts: Set[str] = Field(default_factory=set)
    allowed_repositories: Set[str] = Field(default_factory=set)
    allowed_visibilities: Set[str] = Field(default_factory=lambda: {"public"})
    allowed_operations: Set[str] = Field(
        default_factory=lambda: {"fork", "branch", "commit", "push", "pull_request"}
    )
    max_publications: int = Field(default=1, ge=1, le=20)
    used_publications: int = Field(default=0, ge=0)
    expires_at: str
    allow_fork_creation: bool = True
    allow_issue_creation: bool = False
    allow_pr_creation: bool = True
    operator_dco_certified: bool = False
    operator_cla_certified: bool = False

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        cur = now or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(self.expires_at)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return cur >= exp


class ContributionAuthorization(BaseModel):
    """Explicit digest-bound operator authorization for external publication."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    plan_id: str
    plan_digest: str
    account_login: str
    upstream_full_name: str
    allowed_operations: Set[str] = Field(
        default_factory=lambda: {"fork", "branch", "commit", "push", "pull_request"}
    )
    approver_identity: str
    expires_at: str
    operator_dco_certified: bool = False
    operator_cla_certified: bool = False
    revoked: bool = False

    def is_expired(self, now: Optional[datetime] = None) -> bool:
        cur = now or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(self.expires_at)
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return cur >= exp


class ContributionExecutionPlan(BaseModel):
    """Typed, digest-bound contribution plan produced before any external write."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_id: str
    run_id: str
    finding_id: str
    eligibility_id: str
    dossier_id: str
    account_login: str
    upstream_owner: str
    upstream_repo: str
    upstream_full_name: str
    target_branch: str
    verified_base_sha: str
    repository_visibility: str = "public"
    patch_digest: str
    regression_test_digest: str
    policy_conditions: List[str] = Field(default_factory=list)
    cla_required: bool = False
    dco_required: bool = False
    issue_first_required: bool = False
    fork_owner: str
    fork_repo: str
    branch_name: str
    commit_message: str
    proposed_issue_title: Optional[str] = None
    proposed_issue_body: Optional[str] = None
    create_issue_required: bool = False
    linked_issue_number: Optional[int] = None
    proposed_pr_title: str
    proposed_pr_body: str
    pr_draft: bool = False
    expected_operations: List[str] = Field(default_factory=list)
    plan_digest: str = ""
    expires_at: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def compute_contribution_plan_digest(plan: ContributionExecutionPlan) -> str:
    payload = {
        "plan_id": plan.plan_id,
        "run_id": plan.run_id,
        "finding_id": plan.finding_id,
        "eligibility_id": plan.eligibility_id,
        "dossier_id": plan.dossier_id,
        "account_login": plan.account_login,
        "upstream_owner": plan.upstream_owner,
        "upstream_repo": plan.upstream_repo,
        "upstream_full_name": plan.upstream_full_name,
        "target_branch": plan.target_branch,
        "verified_base_sha": plan.verified_base_sha,
        "repository_visibility": plan.repository_visibility,
        "patch_digest": plan.patch_digest,
        "regression_test_digest": plan.regression_test_digest,
        "policy_conditions": list(plan.policy_conditions),
        "cla_required": plan.cla_required,
        "dco_required": plan.dco_required,
        "issue_first_required": plan.issue_first_required,
        "fork_owner": plan.fork_owner,
        "fork_repo": plan.fork_repo,
        "branch_name": plan.branch_name,
        "commit_message": plan.commit_message,
        "proposed_issue_title": plan.proposed_issue_title,
        "proposed_issue_body": plan.proposed_issue_body,
        "create_issue_required": plan.create_issue_required,
        "linked_issue_number": plan.linked_issue_number,
        "proposed_pr_title": plan.proposed_pr_title,
        "proposed_pr_body": plan.proposed_pr_body,
        "pr_draft": plan.pr_draft,
        "expected_operations": sorted(plan.expected_operations),
        "expires_at": plan.expires_at,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def build_contribution_plan(
    *,
    eligibility: ContributionEligibilityArtifact,
    dossier: P15RepairDossier,
    create_issue: bool = False,
    linked_issue_number: Optional[int] = None,
    draft_pr: bool = False,
    ttl_hours: int = 4,
) -> ContributionExecutionPlan:
    """Build a dry-run ContributionExecutionPlan from verified Phase 15 & P16-M1 artifacts."""
    if eligibility.decision != EligibilityDecision.ELIGIBLE_FOR_PREPARATION:
        raise ValueError(
            f"Cannot build contribution plan: eligibility decision is {eligibility.decision.value}."
        )
    if dossier.actual_verification_status != "VERIFIED_FIXED" or dossier.candidate_patch is None:
        raise ValueError("Cannot build contribution plan: repair dossier is not VERIFIED_FIXED.")
    strat = dossier.repair_strategy
    strat_text = f"{strat.strategy_id} {strat.title} {strat.description} {strat.approach}".lower()
    if (
        strat.approach == "unknown_or_manual_investigation"
        or "manual investigation" in strat_text
        or "insufficient_evidence" in strat_text
        or "insufficient/unresolved" in strat_text
    ):
        raise ValueError(
            "Cannot build contribution plan: repair strategy indicates insufficient evidence or manual investigation."
        )
    if not eligibility.account_login or eligibility.repo_identity is None:
        raise ValueError("Eligibility artifact is missing authenticated account or repository identity.")

    ident = eligibility.repo_identity
    up_owner = ident.upstream_owner or ident.owner
    up_repo = ident.upstream_repo or ident.repo
    up_full = f"{up_owner}/{up_repo}"
    target_branch = ident.default_branch or "main"
    base_sha = ident.target_branch_head_sha or ident.head_sha
    if not base_sha:
        raise ValueError("Verified upstream base commit SHA is required.")

    slug = re.sub(r"[^a-z0-9]+", "-", dossier.repair_strategy.title.lower()).strip("-")[:32] or "repair"
    branch_name = f"forge/{slug}-{dossier.patch_digest[:8]}"
    if branch_name in _PROTECTED_BRANCHES or not _BRANCH_SAFE_RE.match(branch_name):
        raise ValueError(f"Generated branch name '{branch_name}' violates safety rules.")

    policy = eligibility.policy_report
    cla_req = bool(policy and policy.cla_required)
    dco_req = bool(policy and policy.dco_required)
    issue_first = bool(policy and policy.issue_first_required)
    ai_disclosure = (
        "\n\nAI-Assisted: Generated and verified with FORGE (human-supervised)."
        if (policy and policy.ai_policy_status in {"conditional", "allowed"})
        else ""
    )

    commit_title = f"fix: {dossier.repair_strategy.title[:60]}".rstrip(".")
    commit_body = (
        f"Addresses {dossier.finding_id} ({dossier.root_cause_report_id}).\n"
        f"Patch-Digest: {dossier.patch_digest[:12]}\n"
        f"Regression-Test-Digest: {eligibility.regression_test_digest[:12]}"
        f"{ai_disclosure}"
    )
    commit_message = f"{commit_title}\n\n{commit_body}"

    affected = ", ".join(f"`{f}`" for f in dossier.candidate_patch.affected_files)
    reg_file = (
        dossier.regression_test_artifacts.test_file
        if dossier.regression_test_artifacts is not None
        else "N/A"
    )
    pr_title = f"fix: {dossier.repair_strategy.title[:68]}"
    issue_ref = f"\n\nCloses #{linked_issue_number}" if linked_issue_number else ""
    expected_desc = (dossier.repair_strategy.expected_behavior or "").strip()
    is_syntax_fix = (
        "syntax" in dossier.repair_strategy.title.lower()
        or "syntax" in dossier.repair_strategy.description.lower()
    )
    if "fails at" in expected_desc.lower() or "failing" in expected_desc.lower() or not expected_desc:
        if is_syntax_fix:
            expected_desc = (
                f"The affected Python file(s) ({affected}) should parse and compile without SyntaxError "
                f"and pass the verified regression test (`{reg_file}`)."
            )
        else:
            expected_desc = (
                f"The affected code ({affected}) should behave according to its intended contract "
                f"and pass the verified regression test (`{reg_file}`): {dossier.repair_strategy.description}"
            )
    pr_body = (
        f"## Problem & Root Cause\n"
        f"{dossier.repair_strategy.description}\n\n"
        f"**Expected behaviour:** {expected_desc}\n\n"
        f"## Changes Made\n"
        f"- Modified source file(s): {affected}\n"
        f"- Added regression test: `{reg_file}`\n\n"
        f"## Verification Evidence\n"
        f"- Verification status: `{dossier.actual_verification_status}`\n"
        f"- Patch digest: `{dossier.patch_digest[:16]}`\n"
        f"- Regression test digest: `{eligibility.regression_test_digest[:16]}`\n"
        f"{ai_disclosure}{issue_ref}"
    )

    expected_ops = ["fork", "branch", "commit", "push", "pull_request"]
    if create_issue:
        expected_ops.insert(4, "issue")

    issue_title = f"Defect: {dossier.repair_strategy.title[:64]}" if create_issue else None
    issue_body = (
        f"## Observed Behaviour\n{dossier.repair_strategy.description}\n\n"
        f"## Expected Behaviour\n{dossier.repair_strategy.expected_behavior}\n\n"
        f"## Affected Files\n{affected}\n"
        if create_issue
        else None
    )

    now = datetime.now(timezone.utc)
    plan = ContributionExecutionPlan(
        plan_id=f"cplan_{uuid.uuid4().hex[:12]}",
        run_id=eligibility.run_id,
        finding_id=eligibility.finding_id,
        eligibility_id=eligibility.eligibility_id,
        dossier_id=dossier.dossier_id,
        account_login=eligibility.account_login,
        upstream_owner=up_owner,
        upstream_repo=up_repo,
        upstream_full_name=up_full,
        target_branch=target_branch,
        verified_base_sha=base_sha,
        repository_visibility=ident.visibility or "public",
        patch_digest=dossier.patch_digest,
        regression_test_digest=eligibility.regression_test_digest,
        policy_conditions=list(policy.required_actions) if policy else [],
        cla_required=cla_req,
        dco_required=dco_req,
        issue_first_required=issue_first,
        fork_owner=eligibility.account_login,
        fork_repo=up_repo,
        branch_name=branch_name,
        commit_message=commit_message,
        proposed_issue_title=issue_title,
        proposed_issue_body=issue_body,
        create_issue_required=create_issue,
        linked_issue_number=linked_issue_number,
        proposed_pr_title=pr_title,
        proposed_pr_body=pr_body,
        pr_draft=draft_pr,
        expected_operations=expected_ops,
        expires_at=(now + timedelta(hours=ttl_hours)).isoformat(),
    )
    return plan.model_copy(update={"plan_digest": compute_contribution_plan_digest(plan)})


def validate_contribution_authorization(
    plan: ContributionExecutionPlan,
    *,
    authorization: Optional[ContributionAuthorization] = None,
    scoped_policy: Optional[ScopedContributionPolicy] = None,
    now: Optional[datetime] = None,
) -> Tuple[bool, List[str]]:
    """Validate explicit authorization or scoped unattended policy against plan."""
    errors: List[str] = []
    cur = now or datetime.now(timezone.utc)

    if compute_contribution_plan_digest(plan) != plan.plan_digest:
        errors.append("Plan digest integrity check failed.")

    plan_exp = datetime.fromisoformat(plan.expires_at)
    if plan_exp.tzinfo is None:
        plan_exp = plan_exp.replace(tzinfo=timezone.utc)
    if cur >= plan_exp:
        errors.append("Contribution plan has expired.")

    if authorization is None and scoped_policy is None:
        errors.append("No publication authorization or scoped unattended policy provided.")
        return False, errors

    dco_ok = False
    cla_ok = False

    if authorization is not None:
        if authorization.revoked:
            errors.append("Contribution authorization has been revoked.")
        if authorization.is_expired(cur):
            errors.append("Contribution authorization has expired.")
        if authorization.plan_id != plan.plan_id or authorization.plan_digest != plan.plan_digest:
            errors.append("Authorization plan_id or plan_digest mismatch.")
        if authorization.account_login != plan.account_login:
            errors.append("Authorization account_login mismatch.")
        if authorization.upstream_full_name != plan.upstream_full_name:
            errors.append("Authorization upstream repository mismatch.")
        missing_ops = set(plan.expected_operations) - set(authorization.allowed_operations)
        if missing_ops:
            errors.append(f"Authorization does not permit operations: {sorted(missing_ops)}")
        dco_ok = authorization.operator_dco_certified
        cla_ok = authorization.operator_cla_certified

    if scoped_policy is not None:
        if scoped_policy.is_expired(cur):
            errors.append("Scoped contribution policy has expired.")
        if scoped_policy.used_publications >= scoped_policy.max_publications:
            errors.append("Scoped contribution policy publication budget exhausted.")
        if scoped_policy.allowed_accounts and plan.account_login not in scoped_policy.allowed_accounts:
            errors.append(f"Account '{plan.account_login}' is not in scoped policy allowed_accounts.")
        if scoped_policy.allowed_repositories and plan.upstream_full_name not in scoped_policy.allowed_repositories:
            errors.append(f"Repository '{plan.upstream_full_name}' is not in scoped policy allowed_repositories.")
        if plan.repository_visibility not in scoped_policy.allowed_visibilities:
            errors.append(f"Visibility '{plan.repository_visibility}' is not permitted by scoped policy.")
        missing_ops = set(plan.expected_operations) - set(scoped_policy.allowed_operations)
        if missing_ops:
            errors.append(f"Scoped policy does not permit operations: {sorted(missing_ops)}")
        if plan.create_issue_required and not scoped_policy.allow_issue_creation:
            errors.append("Scoped policy does not permit issue creation.")
        if not scoped_policy.allow_pr_creation:
            errors.append("Scoped policy does not permit PR creation.")
        dco_ok = dco_ok or scoped_policy.operator_dco_certified
        cla_ok = cla_ok or scoped_policy.operator_cla_certified

    if plan.dco_required and not dco_ok:
        errors.append("Repository requires DCO certification; operator has not certified DCO.")
    if plan.cla_required and not cla_ok:
        errors.append("Repository requires CLA acceptance; operator has not certified CLA.")
    if plan.issue_first_required and not plan.linked_issue_number and not plan.create_issue_required:
        errors.append("Repository requires an issue-first workflow before PR submission.")

    return len(errors) == 0, errors
