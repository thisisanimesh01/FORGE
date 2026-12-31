"""Phase 16 M2: Restart-Safe Autonomous Contribution Orchestrator.

Executes authorized external GitHub contribution workflows:
PREPARED -> AUTHORIZED -> WORKSPACE_READY -> FORK_READY -> BRANCH_READY ->
PATCH_VERIFIED -> COMMITTED -> PUSHED -> ISSUE_LINKED_OR_NOT_REQUIRED ->
PR_CREATED -> HANDOFF_READY.

Never modifies the original user repository, never force-pushes, never merges
external PRs, and never leaks credentials.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple
import uuid

from pydantic import BaseModel, Field

from forge.analysis.evidence import create_evidence
from forge.config import redact_secrets
from forge.publication.contribution_plan import (
    ContributionAuthorization,
    ContributionExecutionPlan,
    ScopedContributionPolicy,
    validate_contribution_authorization,
)
from forge.publication.duplicate_detector import (
    DefectQueryContext,
    DuplicateClassification,
    DuplicateDetector,
    GitHubIssueDiscoveryService,
)
from forge.publication.eligibility import (
    ContributionEligibilityArtifact,
    EligibilityDecision,
)
from forge.publication.github_preflight import (
    GitHubAuthInspector,
    _sanitize_text,
    analyze_contribution_policy,
)
from forge.repair_execution.patch_applier import ControlledPatchApplier
from forge.repair_execution.patch_validator import compute_patch_digest
from forge.repair_execution.workspace import _safe_copy_tree, compute_tree_digest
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
from forge.schemas import EvidenceType
from forge.workflow.p15_repair import P15RepairDossier

P16_CONTRIB_SESSION_PROVENANCE = "forge:p16:contribution_session"
_PROTECTED_BRANCHES = {"main", "master", "develop", "production", "trunk"}


class ContributionStage(str, Enum):
    PREPARED = "PREPARED"
    AUTHORIZED = "AUTHORIZED"
    WORKSPACE_READY = "WORKSPACE_READY"
    FORK_READY = "FORK_READY"
    BRANCH_READY = "BRANCH_READY"
    PATCH_VERIFIED = "PATCH_VERIFIED"
    COMMITTED = "COMMITTED"
    PUSHED = "PUSHED"
    ISSUE_LINKED_OR_NOT_REQUIRED = "ISSUE_LINKED_OR_NOT_REQUIRED"
    PR_CREATED = "PR_CREATED"
    HANDOFF_READY = "HANDOFF_READY"
    BLOCKED = "BLOCKED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    CANCELLED = "CANCELLED"
    UNKNOWN_REMOTE_STATE = "UNKNOWN_REMOTE_STATE"


class ContributionSession(BaseModel):
    """Restart-safe persisted contribution publication session."""

    session_id: str
    run_id: str
    finding_id: str
    plan: ContributionExecutionPlan
    authorization_id: Optional[str] = None
    stage: ContributionStage = ContributionStage.PREPARED
    fork_owner: Optional[str] = None
    fork_repo: Optional[str] = None
    fork_url: Optional[str] = None
    fork_repo_id: Optional[int] = None
    branch_name: Optional[str] = None
    commit_sha: Optional[str] = None
    tree_digest: Optional[str] = None
    pushed_remote_sha: Optional[str] = None
    issue_number: Optional[int] = None
    issue_url: Optional[str] = None
    pr_number: Optional[int] = None
    pr_url: Optional[str] = None
    pr_head_sha: Optional[str] = None
    receipts: Dict[str, Any] = Field(default_factory=dict)
    retry_budget: int = 2
    errors: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


def _sanitized_git_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    env: Dict[str, str] = {}
    for k in ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP"):
        if k in os.environ:
            env[k] = os.environ[k]
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    if extra:
        env.update(extra)
    return env


def _run_git(cwd: Path, args: List[str], *, env: Optional[Dict[str, str]] = None, token: Optional[str] = None) -> str:
    cmd = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.file.allow=never",
        *args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env or _sanitized_git_env(),
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0:
        err = _sanitize_text(proc.stderr.strip() or proc.stdout.strip() or f"git {args[0]} failed", token)
        raise RuntimeError(err)
    return proc.stdout.strip()


class ContributionOrchestrator:
    """Executes authorized GitHub fork, branch, commit, push, and PR workflows."""

    def __init__(
        self,
        store: Optional[Any] = None,
        inspector: Optional[GitHubAuthInspector] = None,
        sandbox: Optional[Sandbox] = None,
    ) -> None:
        self.store = store
        self.inspector = inspector
        self.sandbox = VerificationSandbox(sandbox=sandbox)

    def execute_plan(
        self,
        *,
        plan: ContributionExecutionPlan,
        dossier: P15RepairDossier,
        eligibility: ContributionEligibilityArtifact,
        repo_root: Path,
        authorization: Optional[ContributionAuthorization] = None,
        scoped_policy: Optional[ScopedContributionPolicy] = None,
        dry_run: bool = True,
        author_name: Optional[str] = None,
        author_email: Optional[str] = None,
        existing_session: Optional[ContributionSession] = None,
        push_transport_override: Optional[Any] = None,
    ) -> ContributionSession:
        """Execute or resume a contribution plan. Defaults to dry_run=True."""
        repo_root = Path(repo_root).resolve()
        if existing_session is not None:
            session = existing_session.model_copy(deep=True)
            if session.stage == ContributionStage.HANDOFF_READY:
                return session
            if session.plan.plan_digest != plan.plan_digest:
                if (
                    session.pushed_remote_sha is not None
                    or session.pr_number is not None
                    or session.issue_number is not None
                    or "pushed_sha" in session.receipts
                    or "pr_number" in session.receipts
                ):
                    session.stage = ContributionStage.BLOCKED
                    session.errors.append(
                        "Cannot switch contribution plan after external publication state was created."
                    )
                    self.persist_session(session)
                    return session
                # Pre-publication plan change: invalidate prior authorization and bind new plan.
                session.plan = plan
                session.branch_name = plan.branch_name
                session.authorization_id = None
                session.stage = ContributionStage.PREPARED
                session.errors = []
                session.receipts.pop("patch_verified", None)
                session.receipts.pop("staged_files", None)
                session.receipts.pop("commit_sha", None)
                session.commit_sha = None
                session.tree_digest = None
                self.persist_session(session)
        else:
            session = ContributionSession(
                session_id=f"csess_{uuid.uuid4().hex[:12]}",
                run_id=plan.run_id,
                finding_id=plan.finding_id,
                plan=plan,
                branch_name=plan.branch_name,
            )
            self.persist_session(session)

        if dry_run:
            return session

        # 1. Authorization & identity agreement gate
        ok, auth_errors = validate_contribution_authorization(
            plan,
            authorization=authorization,
            scoped_policy=scoped_policy,
        )
        if not ok:
            session.stage = ContributionStage.BLOCKED
            session.errors.extend(auth_errors)
            self.persist_session(session)
            return session

        if eligibility.decision != EligibilityDecision.ELIGIBLE_FOR_PREPARATION:
            session.stage = ContributionStage.BLOCKED
            session.errors.append(f"Eligibility is not ELIGIBLE_FOR_PREPARATION ({eligibility.decision.value}).")
            self.persist_session(session)
            return session

        if (
            plan.run_id != dossier.run_id
            or plan.run_id != eligibility.run_id
            or plan.finding_id != dossier.finding_id
            or plan.finding_id != eligibility.finding_id
            or plan.dossier_id != dossier.dossier_id
            or plan.eligibility_id != eligibility.eligibility_id
            or plan.patch_digest != dossier.patch_digest
            or session.run_id != plan.run_id
            or session.finding_id != plan.finding_id
            or session.plan.plan_digest != plan.plan_digest
        ):
            session.stage = ContributionStage.BLOCKED
            session.errors.append("Eligibility, dossier, plan, and session identity/digest mismatch.")
            self.persist_session(session)
            return session

        strat = dossier.repair_strategy
        strat_text = f"{strat.strategy_id} {strat.title} {strat.description} {strat.approach}".lower()
        if (
            strat.approach == "unknown_or_manual_investigation"
            or "manual investigation" in strat_text
            or "insufficient_evidence" in strat_text
            or "insufficient/unresolved" in strat_text
        ):
            session.stage = ContributionStage.BLOCKED
            session.errors.append("Repair strategy indicates insufficient evidence or manual investigation.")
            self.persist_session(session)
            return session

        if plan.regression_test_digest:
            if dossier.regression_test_artifacts is None:
                session.stage = ContributionStage.BLOCKED
                session.errors.append("Missing required regression-test artifact bound to plan.")
                self.persist_session(session)
                return session
            actual_reg_digest = hashlib.sha256(
                dossier.regression_test_artifacts.test_code.encode("utf-8")
            ).hexdigest()
            if actual_reg_digest != plan.regression_test_digest:
                session.stage = ContributionStage.BLOCKED
                session.errors.append("Regression-test content digest mismatch against plan.")
                self.persist_session(session)
                return session

        session.authorization_id = (
            authorization.approval_id if authorization else scoped_policy.policy_id  # type: ignore[union-attr]
        )
        if session.stage in {ContributionStage.PREPARED, ContributionStage.BLOCKED}:
            session.stage = ContributionStage.AUTHORIZED
            session.errors = []
            self.persist_session(session)

        gh = self.inspector or GitHubAuthInspector()
        auth_status = gh.inspect_auth()
        if not auth_status.authenticated or auth_status.account_login != plan.account_login:
            session.stage = ContributionStage.BLOCKED
            session.errors.append("GitHub authentication missing or account mismatch.")
            self.persist_session(session)
            return session

        ws_dir = Path(tempfile.mkdtemp(prefix=f"forge_contrib_ws_{session.session_id}_"))
        try:
            def _revalidate_before_mutation(op_name: str) -> None:
                auth_ok, errs = validate_contribution_authorization(
                    plan, authorization=authorization, scoped_policy=scoped_policy
                )
                if not auth_ok:
                    raise RuntimeError(f"Authorization revalidation failed before {op_name}: {'; '.join(errs)}")

            # Reconcile durable remote push state on restart before touching local workspace
            if "commit_sha" in session.receipts and "pushed_sha" not in session.receipts and session.fork_owner and session.fork_repo and session.branch_name:
                ref_resp = gh._request_get(
                    f"/repos/{session.fork_owner}/{session.fork_repo}/git/ref/heads/{session.branch_name}"
                )
                if ref_resp.status_code == 200:
                    remote_sha = (ref_resp.json().get("object") or {}).get("sha")
                    if remote_sha == session.commit_sha:
                        session.pushed_remote_sha = remote_sha
                        session.receipts["pushed_sha"] = remote_sha
                        session.stage = ContributionStage.PUSHED
                        self.persist_session(session)

            needs_local_git = "pushed_sha" not in session.receipts
            if needs_local_git:
                # 2. Isolated workspace setup (re-prepared cleanly if restarted before push)
                self._prepare_isolated_workspace(repo_root, ws_dir, plan)
                if session.stage == ContributionStage.AUTHORIZED:
                    session.stage = ContributionStage.WORKSPACE_READY
                    self.persist_session(session)

                # 3. Fork discovery / creation
                if "fork_ready" not in session.receipts:
                    _revalidate_before_mutation("fork")
                    fork_owner, fork_repo, fork_url, fork_id = self._ensure_fork(gh, plan)
                    session.fork_owner = fork_owner
                    session.fork_repo = fork_repo
                    session.fork_url = fork_url
                    session.fork_repo_id = fork_id
                    session.receipts["fork_ready"] = True
                    session.stage = ContributionStage.FORK_READY
                    self.persist_session(session)

                # 4. Branch creation (collision-safe)
                if "branch_ready" not in session.receipts:
                    _revalidate_before_mutation("branch")
                    branch_name = self._create_unique_branch(gh, ws_dir, session)
                    session.branch_name = branch_name
                    session.receipts["branch_ready"] = branch_name
                    session.stage = ContributionStage.BRANCH_READY
                    self.persist_session(session)
                else:
                    _run_git(ws_dir, ["checkout", "-b", session.branch_name or plan.branch_name])

                # 5. Exact verified patch application + sandbox verification
                if "patch_verified" not in session.receipts or "commit_sha" not in session.receipts:
                    staged_files = self._apply_and_verify_patch(ws_dir, repo_root, dossier, plan)
                    session.receipts["staged_files"] = staged_files
                    session.receipts["patch_verified"] = True
                    session.stage = ContributionStage.PATCH_VERIFIED
                    self.persist_session(session)

                # 6. Verified commit creation
                if "commit_sha" not in session.receipts:
                    commit_sha, tree_digest = self._create_verified_commit(
                        ws_dir=ws_dir,
                        plan=plan,
                        staged_files=session.receipts["staged_files"],
                        author_name=author_name or plan.account_login,
                        author_email=author_email or f"{plan.account_login}@users.noreply.github.com",
                    )
                    session.commit_sha = commit_sha
                    session.tree_digest = tree_digest
                    session.receipts["commit_sha"] = commit_sha
                    session.stage = ContributionStage.COMMITTED
                    self.persist_session(session)

                # 7. Controlled push
                if "pushed_sha" not in session.receipts:
                    _revalidate_before_mutation("push")
                    pushed_sha = self._push_branch(
                        gh=gh,
                        ws_dir=ws_dir,
                        session=session,
                        authorization=authorization,
                        scoped_policy=scoped_policy,
                        push_transport_override=push_transport_override,
                    )
                    session.pushed_remote_sha = pushed_sha
                    session.receipts["pushed_sha"] = pushed_sha
                    session.stage = ContributionStage.PUSHED
                    self.persist_session(session)

            # 8. Issue linking or creation
            if "issue_done" not in session.receipts:
                _revalidate_before_mutation("issue")
                issue_num, issue_url = self._handle_issue(gh, plan)
                if issue_num is not None:
                    session.issue_number = issue_num
                    session.issue_url = issue_url
                session.receipts["issue_done"] = True
                session.stage = ContributionStage.ISSUE_LINKED_OR_NOT_REQUIRED
                self.persist_session(session)

            # 9. Pre-submission revalidation & PR creation (never auto-merged)
            if "pr_number" not in session.receipts:
                _revalidate_before_mutation("pull_request")
                pr_num, pr_url, pr_head = self._create_pull_request(gh, repo_root, plan, session)
                session.pr_number = pr_num
                session.pr_url = pr_url
                session.pr_head_sha = pr_head
                session.receipts["pr_number"] = pr_num
                session.stage = ContributionStage.PR_CREATED
                self.persist_session(session)

            session.stage = ContributionStage.HANDOFF_READY
            self.persist_session(session)
            return session
        except Exception as exc:
            msg = _sanitize_text(str(exc), getattr(gh, "_token", None))
            session.errors.append(msg)
            if session.stage != ContributionStage.UNKNOWN_REMOTE_STATE:
                session.stage = ContributionStage.BLOCKED
            self.persist_session(session)
            return session
        finally:
            shutil.rmtree(ws_dir, ignore_errors=True)

    def _prepare_isolated_workspace(
        self,
        repo_root: Path,
        ws_dir: Path,
        plan: ContributionExecutionPlan,
    ) -> None:
        # Initialize clean local git repo anchored at verified_base_sha without submodule recursion
        _run_git(ws_dir, ["init"])
        _run_git(ws_dir, ["remote", "add", "local_source", str(repo_root)])
        _run_git(
            ws_dir,
            [
                "-c", "protocol.file.allow=always",
                "-c", "submodule.recurse=false",
                "fetch", "--no-recurse-submodules", "--depth=1",
                "local_source", plan.verified_base_sha,
            ],
        )
        _run_git(ws_dir, ["checkout", "--detach", plan.verified_base_sha])
        _run_git(ws_dir, ["remote", "remove", "local_source"])

    def _ensure_fork(
        self,
        gh: GitHubAuthInspector,
        plan: ContributionExecutionPlan,
    ) -> Tuple[str, str, str, Optional[int]]:
        up_resp = gh._request_get(f"/repos/{plan.upstream_owner}/{plan.upstream_repo}")
        if up_resp.status_code != 200:
            raise RuntimeError(f"Failed to verify upstream repository ({up_resp.status_code}).")
        up_data = up_resp.json()
        up_vis = up_data.get("visibility") or ("private" if up_data.get("private") else "public")
        if up_data.get("archived") or up_data.get("disabled"):
            raise RuntimeError("Upstream repository is archived or disabled.")

        # Direct push to own repository if operator owns upstream
        if plan.account_login == plan.upstream_owner:
            perms = up_data.get("permissions") or {}
            if perms and not perms.get("push", False):
                raise RuntimeError("Account lacks push permission on destination repository.")
            return plan.upstream_owner, plan.upstream_repo, up_data.get("html_url", ""), up_data.get("id")

        fork_owner = plan.fork_owner
        fork_repo = plan.fork_repo
        f_resp = gh._request_get(f"/repos/{fork_owner}/{fork_repo}")
        if f_resp.status_code == 200:
            f_data = f_resp.json()
            if not f_data.get("fork"):
                raise RuntimeError(f"Destination {fork_owner}/{fork_repo} exists but is not a fork.")
            parent_full = (f_data.get("parent") or {}).get("full_name")
            if parent_full != plan.upstream_full_name:
                raise RuntimeError(
                    f"Existing fork parent '{parent_full}' does not match upstream '{plan.upstream_full_name}'."
                )
            f_vis = f_data.get("visibility") or ("private" if f_data.get("private") else "public")
            if up_vis == "private" and f_vis == "public":
                raise RuntimeError("Security violation: refusing to use public fork for private repository.")
            perms = f_data.get("permissions") or {}
            if perms and not perms.get("push", False):
                raise RuntimeError("Authenticated account lacks push permission on fork.")
            return fork_owner, fork_repo, f_data.get("html_url", ""), f_data.get("id")

        if f_resp.status_code != 404:
            raise RuntimeError(f"Fork inspection returned HTTP {f_resp.status_code}.")

        # Create fork
        c_resp = gh._request_post(f"/repos/{plan.upstream_owner}/{plan.upstream_repo}/forks", json_body={})
        if c_resp.status_code not in {200, 201, 202}:
            raise RuntimeError(f"Fork creation failed with HTTP {c_resp.status_code}.")
        c_data = c_resp.json()
        actual_fork_name = c_data.get("name") or fork_repo
        for _ in range(5):
            poll = gh._request_get(f"/repos/{fork_owner}/{actual_fork_name}")
            if poll.status_code == 200:
                p_data = poll.json()
                p_vis = p_data.get("visibility") or ("private" if p_data.get("private") else "public")
                if up_vis == "private" and p_vis == "public":
                    raise RuntimeError("Security violation: created fork is public for private upstream.")
                return fork_owner, actual_fork_name, p_data.get("html_url", ""), p_data.get("id")
            time.sleep(1.0)
        raise RuntimeError("Timed out polling newly created fork.")

    def _create_unique_branch(
        self,
        gh: GitHubAuthInspector,
        ws_dir: Path,
        session: ContributionSession,
    ) -> str:
        base_name = session.branch_name or session.plan.branch_name
        if base_name in _PROTECTED_BRANCHES:
            raise RuntimeError(f"Refusing protected branch name '{base_name}'.")
        candidate = base_name
        for idx in range(4):
            ref_resp = gh._request_get(
                f"/repos/{session.fork_owner}/{session.fork_repo}/git/ref/heads/{candidate}"
            )
            if ref_resp.status_code == 404:
                _run_git(ws_dir, ["checkout", "-b", candidate])
                return candidate
            if ref_resp.status_code != 200:
                raise RuntimeError(f"Remote branch collision check returned HTTP {ref_resp.status_code}.")
            candidate = f"{base_name}-{idx + 2}"
        raise RuntimeError(f"Branch collision for '{base_name}' on remote fork.")

    def _apply_and_verify_patch(
        self,
        ws_dir: Path,
        repo_root: Path,
        dossier: P15RepairDossier,
        plan: ContributionExecutionPlan,
    ) -> List[str]:
        if dossier.candidate_patch is None:
            raise RuntimeError("Dossier has no candidate patch.")
        if compute_patch_digest(dossier.candidate_patch.unified_diff) != plan.patch_digest:
            raise RuntimeError("Candidate patch digest mismatch against plan.")

        allowed = list(dossier.candidate_patch.affected_files)
        for rel in allowed:
            if rel.startswith(".github/workflows") or is_protected_path(rel, base_dir=ws_dir) or is_protected_name(Path(rel).name):
                raise RuntimeError(f"Forbidden contribution file '{rel}'.")

        applier = ControlledPatchApplier()
        outcome = applier.apply_patch(
            workspace_path=ws_dir,
            unified_diff=dossier.candidate_patch.unified_diff,
            allowed_files=allowed,
        )
        if not outcome.success:
            raise RuntimeError(f"Patch application failed: {'; '.join(outcome.errors)}")

        staged_files = list(outcome.modified_files)
        if plan.regression_test_digest and dossier.regression_test_artifacts is None:
            raise RuntimeError("Missing required regression-test artifact for final contribution verification.")

        if dossier.regression_test_artifacts is not None:
            reg = dossier.regression_test_artifacts
            if plan.regression_test_digest:
                actual_td = hashlib.sha256(reg.test_code.encode("utf-8")).hexdigest()
                if actual_td != plan.regression_test_digest:
                    raise RuntimeError("Regression-test content digest mismatch against plan.")
            if (repo_root / reg.test_file).exists():
                raise RuntimeError(f"Regression test '{reg.test_file}' would overwrite existing test file.")
            reg_path = assert_contained_path(ws_dir / reg.test_file, ws_dir)
            reg_path.parent.mkdir(parents=True, exist_ok=True)
            reg_path.write_text(reg.test_code, encoding="utf-8")
            staged_files.append(reg.test_file)

            # Re-run comprehensive verification in sandbox against exact final contribution tree
            healthy, h_msg = self.sandbox.check_health()
            if not healthy:
                raise RuntimeError(f"Sandbox unavailable for final contribution verification: {h_msg}")
            from types import SimpleNamespace
            from forge.workflow.p15_orchestrator import build_comprehensive_verification_plan

            comp_plan = build_comprehensive_verification_plan(
                handoff=SimpleNamespace(finding_id=dossier.finding_id, affected_files=allowed),  # type: ignore[arg-type]
                regression_test=reg,
                repo_root=ws_dir,
                policy=VerificationPolicy(),
            )
            if not comp_plan.selected_checks:
                raise RuntimeError("Comprehensive verification plan produced no checks.")

            executed_ids: List[str] = []
            for chk in comp_plan.selected_checks:
                sbx_res = self.sandbox.execute_check(
                    check=chk,
                    workspace_path=ws_dir,
                    policy=VerificationPolicy(),
                    run_id=f"contrib_{plan.plan_id}_{chk.check_id}",
                )
                parsed = PytestResultParser.parse_result(check=chk, sandbox_res=sbx_res)
                executed_ids.append(parsed.check_id)
                if chk.is_required and parsed.outcome != CheckOutcome.PASSED:
                    raise RuntimeError(
                        f"Required final contribution check '{chk.check_id}' failed ({parsed.outcome.value})."
                    )
            if executed_ids != [c.check_id for c in comp_plan.selected_checks]:
                raise RuntimeError("Final contribution verification check IDs mismatch.")

        return sorted(set(staged_files))

    def _create_verified_commit(
        self,
        *,
        ws_dir: Path,
        plan: ContributionExecutionPlan,
        staged_files: List[str],
        author_name: str,
        author_email: str,
    ) -> Tuple[str, str]:
        if not staged_files:
            raise RuntimeError("No validated contribution files to commit.")
        _run_git(ws_dir, ["add", "--", *staged_files])
        diff_names = _run_git(ws_dir, ["diff", "--cached", "--name-only"]).splitlines()
        if sorted(diff_names) != sorted(staged_files):
            raise RuntimeError("Staged file set does not match validated contribution files.")

        _run_git(
            ws_dir,
            [
                "-c", f"user.name={author_name}",
                "-c", f"user.email={author_email}",
                "commit",
                "-m", plan.commit_message,
            ],
        )
        commit_sha = _run_git(ws_dir, ["rev-parse", "HEAD"])
        parent_sha = _run_git(ws_dir, ["rev-parse", "HEAD^"])
        if parent_sha != plan.verified_base_sha:
            raise RuntimeError("Commit parent SHA does not match verified_base_sha.")
        tree_digest = compute_tree_digest(ws_dir)
        return commit_sha, tree_digest

    def _push_branch(
        self,
        *,
        gh: GitHubAuthInspector,
        ws_dir: Path,
        session: ContributionSession,
        authorization: Optional[ContributionAuthorization],
        scoped_policy: Optional[ScopedContributionPolicy],
        push_transport_override: Optional[Any] = None,
    ) -> str:
        ok, errs = validate_contribution_authorization(
            session.plan, authorization=authorization, scoped_policy=scoped_policy
        )
        if not ok:
            raise RuntimeError(f"Authorization revalidation failed before push: {'; '.join(errs)}")
        if session.branch_name in _PROTECTED_BRANCHES:
            raise RuntimeError("Refusing to push to protected branch.")

        if push_transport_override is not None:
            return push_transport_override(ws_dir, session)

        token = getattr(gh, "_token", None)
        if not token:
            raise RuntimeError("Missing GitHub token for push.")
        remote_url = f"https://github.com/{session.fork_owner}/{session.fork_repo}.git"
        askpass_dir = Path(tempfile.mkdtemp(prefix="forge_askpass_"))
        askpass = askpass_dir / "askpass.sh"
        try:
            askpass.write_text("#!/bin/sh\necho \"$FORGE_PUSH_TOKEN\"\n", encoding="utf-8")
            os.chmod(askpass, stat.S_IRWXU)
            env = _sanitized_git_env(
                {
                    "GIT_ASKPASS": str(askpass),
                    "FORGE_PUSH_TOKEN": token,
                    "GIT_USERNAME": "x-access-token",
                }
            )
            try:
                _run_git(
                    ws_dir,
                    ["push", remote_url, f"HEAD:refs/heads/{session.branch_name}"],
                    env=env,
                    token=token,
                )
            except Exception as push_exc:
                # Reconcile remote state on uncertain network outcome
                ref_resp = gh._request_get(
                    f"/repos/{session.fork_owner}/{session.fork_repo}/git/ref/heads/{session.branch_name}"
                )
                if ref_resp.status_code == 200:
                    remote_sha = (ref_resp.json().get("object") or {}).get("sha")
                    if remote_sha == session.commit_sha:
                        return remote_sha
                session.stage = ContributionStage.UNKNOWN_REMOTE_STATE
                raise RuntimeError(f"Push failed or uncertain remote state: {push_exc}") from push_exc
        finally:
            shutil.rmtree(askpass_dir, ignore_errors=True)

        # Verify remote ref points to commit_sha
        ref_resp = gh._request_get(
            f"/repos/{session.fork_owner}/{session.fork_repo}/git/ref/heads/{session.branch_name}"
        )
        if ref_resp.status_code != 200:
            raise RuntimeError(f"Failed to verify pushed remote branch (HTTP {ref_resp.status_code}).")
        remote_sha = (ref_resp.json().get("object") or {}).get("sha")
        if remote_sha != session.commit_sha:
            raise RuntimeError("Remote branch SHA mismatch after push.")
        return remote_sha

    def _handle_issue(
        self,
        gh: GitHubAuthInspector,
        plan: ContributionExecutionPlan,
    ) -> Tuple[Optional[int], Optional[str]]:
        if plan.linked_issue_number is not None:
            return plan.linked_issue_number, None
        if not plan.create_issue_required:
            return None, None

        q_ctx = DefectQueryContext(
            title=plan.proposed_issue_title or plan.proposed_pr_title,
            description=plan.proposed_issue_body or "",
        )
        items, complete, used, errs = GitHubIssueDiscoveryService(gh).discover(
            plan.upstream_owner, plan.upstream_repo, q_ctx
        )
        dup = DuplicateDetector().evaluate(q_ctx, items, search_complete=complete, requests_used=used, errors=errs)
        if not complete or dup.overall_classification == DuplicateClassification.INSUFFICIENT_EVIDENCE:
            raise RuntimeError("Aborted issue creation: duplicate search incomplete or insufficient.")
        if dup.overall_classification in {DuplicateClassification.EXACT_DUPLICATE, DuplicateClassification.LIKELY_DUPLICATE}:
            raise RuntimeError("Aborted issue creation: duplicate issue detected.")

        resp = gh._request_post(
            f"/repos/{plan.upstream_owner}/{plan.upstream_repo}/issues",
            json_body={"title": plan.proposed_issue_title, "body": plan.proposed_issue_body},
        )
        if resp.status_code not in {200, 201}:
            raise RuntimeError(f"Issue creation failed with HTTP {resp.status_code}.")
        data = resp.json()
        return int(data["number"]), str(data["html_url"])

    def _create_pull_request(
        self,
        gh: GitHubAuthInspector,
        repo_root: Path,
        plan: ContributionExecutionPlan,
        session: ContributionSession,
    ) -> Tuple[int, str, str]:
        # Pre-submission upstream revision & policy revalidation
        br_resp = gh._request_get(
            f"/repos/{plan.upstream_owner}/{plan.upstream_repo}/commits/{plan.target_branch}"
        )
        if br_resp.status_code != 200 or br_resp.json().get("sha") != plan.verified_base_sha:
            raise RuntimeError("Upstream target branch moved since verification; PR aborted.")

        policy = analyze_contribution_policy(repo_root, source_revision=plan.verified_base_sha)
        if policy.decision.value in {"PROHIBITED", "NEEDS_REVIEW", "UNKNOWN"}:
            raise RuntimeError(f"Repository policy blocks or requires review ({policy.decision.value}).")
        if policy.cla_required and not plan.cla_required:
            raise RuntimeError("Newly detected CLA requirement is not satisfied by contribution plan.")
        if policy.dco_required and not plan.dco_required:
            raise RuntimeError("Newly detected DCO requirement is not satisfied by contribution plan.")
        if policy.issue_first_required and not plan.linked_issue_number and not session.issue_number:
            raise RuntimeError("Repository requires issue-first workflow before PR submission.")

        head_ref = (
            session.branch_name
            if session.fork_owner == plan.upstream_owner
            else f"{session.fork_owner}:{session.branch_name}"
        )
        # Reconcile if PR already exists for this head branch (idempotency after ambiguous network failure)
        existing_head = (
            f"{session.fork_owner}:{session.branch_name}"
            if session.fork_owner
            else head_ref
        )
        existing_pr_resp = gh._request_get(
            f"/repos/{plan.upstream_owner}/{plan.upstream_repo}/pulls",
            params={"head": existing_head, "base": plan.target_branch, "state": "open"},
        )
        if existing_pr_resp.status_code == 200:
            existing_prs = existing_pr_resp.json()
            if isinstance(existing_prs, list) and existing_prs:
                ex = existing_prs[0]
                return int(ex["number"]), str(ex["html_url"]), str((ex.get("head") or {}).get("sha") or "")

        # Recheck duplicate PRs immediately before submission
        q_ctx = DefectQueryContext(
            title=plan.proposed_pr_title,
            description=plan.proposed_pr_body,
        )
        items, complete, used, errs = GitHubIssueDiscoveryService(gh).discover(
            plan.upstream_owner, plan.upstream_repo, q_ctx
        )
        dup = DuplicateDetector().evaluate(q_ctx, items, search_complete=complete, requests_used=used, errors=errs)
        if not complete or dup.overall_classification == DuplicateClassification.INSUFFICIENT_EVIDENCE:
            raise RuntimeError("Aborted PR creation: duplicate search incomplete or insufficient.")
        if dup.overall_classification in {DuplicateClassification.EXACT_DUPLICATE, DuplicateClassification.LIKELY_DUPLICATE}:
            raise RuntimeError("Aborted PR creation: duplicate issue or PR detected.")
        body = plan.proposed_pr_body
        if session.issue_number and f"#{session.issue_number}" not in body:
            body = f"{body}\n\nCloses #{session.issue_number}"

        resp = gh._request_post(
            f"/repos/{plan.upstream_owner}/{plan.upstream_repo}/pulls",
            json_body={
                "title": plan.proposed_pr_title,
                "body": redact_secrets(body),
                "head": head_ref,
                "base": plan.target_branch,
                "draft": plan.pr_draft,
            },
        )
        if resp.status_code not in {200, 201}:
            raise RuntimeError(f"PR creation failed with HTTP {resp.status_code}.")
        data = resp.json()
        pr_num = int(data["number"])
        pr_url = str(data["html_url"])
        pr_head_sha = str((data.get("head") or {}).get("sha") or "")
        if pr_head_sha and session.commit_sha and pr_head_sha != session.commit_sha:
            raise RuntimeError("Created PR head SHA does not match verified commit SHA.")
        return pr_num, pr_url, pr_head_sha

    def persist_session(self, session: ContributionSession) -> None:
        if self.store is None:
            return
        session.updated_at = datetime.now(timezone.utc).isoformat()
        payload = session.model_dump_json()
        digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        ev = create_evidence(
            run_id=session.run_id,
            evidence_type=EvidenceType.VERIFICATION_RESULT,
            description=f"P16-M2 contribution session {session.session_id} ({session.stage.value})",
            content=payload,
            finding_id=session.finding_id,
            details={
                "session_id": session.session_id,
                "stage": session.stage.value,
                "plan_digest": session.plan.plan_digest,
                "session_digest": digest,
            },
            provenance=P16_CONTRIB_SESSION_PROVENANCE,
        )
        self.store.attach_evidence(ev)

    def load_session(self, run_id: str) -> Optional[ContributionSession]:
        if self.store is None:
            return None
        records = [
            ev for ev in self.store.list_evidence_for_run(run_id)
            if ev.evidence_type == EvidenceType.VERIFICATION_RESULT
            and ev.provenance == P16_CONTRIB_SESSION_PROVENANCE
        ]
        if not records:
            return None
        record = records[-1]
        expected = record.details.get("session_digest")
        if not expected:
            raise ValueError("Persisted contribution session missing mandatory session_digest.")
        actual = hashlib.sha256(record.content.encode("utf-8")).hexdigest()
        if actual != expected:
            raise ValueError("Persisted contribution session digest integrity check failed.")
        session = ContributionSession.model_validate_json(record.content)
        if session.run_id != run_id or session.finding_id != record.finding_id:
            raise ValueError("Persisted contribution session run/finding binding mismatch.")
        return session
