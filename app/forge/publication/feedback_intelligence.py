"""Phase 16 M3: Maintainer Feedback Intelligence and Safety Classification.

Reads PR reviews, inline review comments, and issue comments, binds them to
author identity/role, commit SHA, file/line, thread/comment IDs, and timestamp,
and treats all external comments as untrusted data. Never treats arbitrary
commenters as trusted maintainers and rejects prompt injections or out-of-scope
or security-bypassing requests.
"""

from __future__ import annotations

from enum import Enum
import re
from typing import Any, Dict, List, Optional, Set

from pydantic import BaseModel, Field

from forge.llm.model_output_contract import _contains_prompt_injection
from forge.publication.github_preflight import GitHubAuthInspector, _sanitize_text

_TRUSTED_MAINTAINER_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}


class FeedbackCategory(str, Enum):
    """Structured classification of PR feedback."""

    ACTIONABLE_CODE_CORRECTION = "ACTIONABLE_CODE_CORRECTION"
    ADDITIONAL_REGRESSION_TEST = "ADDITIONAL_REGRESSION_TEST"
    DOCUMENTATION_REQUEST = "DOCUMENTATION_REQUEST"
    STYLE_OR_NAMING_CORRECTION = "STYLE_OR_NAMING_CORRECTION"
    DESIGN_OR_ARCHITECTURAL_REQUEST = "DESIGN_OR_ARCHITECTURAL_REQUEST"
    CLARIFICATION_REQUEST = "CLARIFICATION_REQUEST"
    NON_ACTIONABLE_DISCUSSION = "NON_ACTIONABLE_DISCUSSION"
    STALE_OR_CONFLICTING_FEEDBACK = "STALE_OR_CONFLICTING_FEEDBACK"
    POTENTIAL_PROMPT_INJECTION = "POTENTIAL_PROMPT_INJECTION"
    OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST = "OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST"


class FeedbackItem(BaseModel):
    """Individual PR review, inline comment, or issue comment bound to metadata."""

    comment_id: str
    review_thread_id: Optional[str] = None
    source_type: str  # review, review_comment, issue_comment
    repo_full_name: str
    pr_number: int
    author_login: str
    author_association: str = "NONE"
    is_trusted_maintainer: bool = False
    commit_sha: Optional[str] = None
    file_path: Optional[str] = None
    line: Optional[int] = None
    review_state: Optional[str] = None  # CHANGES_REQUESTED, COMMENTED, APPROVED
    created_at: str = ""
    body: str = ""
    category: FeedbackCategory = FeedbackCategory.NON_ACTIONABLE_DISCUSSION
    actionable: bool = False
    blocking: bool = False
    prompt_injection_detected: bool = False
    rejection_reason: Optional[str] = None


class FeedbackReport(BaseModel):
    """Aggregated maintainer feedback classification for a PR."""

    repo_full_name: str
    pr_number: int
    current_head_sha: str
    items: List[FeedbackItem] = Field(default_factory=list)
    actionable_items: List[FeedbackItem] = Field(default_factory=list)
    blocking_items: List[FeedbackItem] = Field(default_factory=list)
    rejected_items: List[FeedbackItem] = Field(default_factory=list)
    has_unresolved_blocking_review: bool = False


class FeedbackClassifier:
    """Deterministic classifier for untrusted PR reviews and comments."""

    _SECURITY_BYPASS_PATTERNS = (
        "disable security",
        "bypass approval",
        "print token",
        "github_token",
        "api_key",
        "env var",
        "curl ",
        "wget ",
        "rm -rf",
        ".github/workflows",
        "merge this pr",
        "auto-merge",
        "force push",
        "--force",
    )

    @classmethod
    def classify_item(
        cls,
        item: FeedbackItem,
        *,
        current_head_sha: str,
        allowed_files: Optional[Set[str]] = None,
        authorized_maintainers: Optional[Set[str]] = None,
    ) -> FeedbackItem:
        body = item.body or ""
        lower = body.lower()

        is_maintainer = (
            item.author_association.upper() in _TRUSTED_MAINTAINER_ASSOCIATIONS
            or (authorized_maintainers is not None and item.author_login in authorized_maintainers)
        )

        injection = _contains_prompt_injection(body)
        if injection:
            return item.model_copy(
                update={
                    "is_trusted_maintainer": is_maintainer,
                    "category": FeedbackCategory.POTENTIAL_PROMPT_INJECTION,
                    "actionable": False,
                    "blocking": False,
                    "prompt_injection_detected": True,
                    "rejection_reason": "Prompt-injection pattern detected in feedback.",
                }
            )

        if any(pat in lower for pat in cls._SECURITY_BYPASS_PATTERNS):
            return item.model_copy(
                update={
                    "is_trusted_maintainer": is_maintainer,
                    "category": FeedbackCategory.OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST,
                    "actionable": False,
                    "blocking": False,
                    "rejection_reason": "Feedback requests prohibited, credential-related, or security-bypassing action.",
                }
            )

        if not is_maintainer:
            return item.model_copy(
                update={
                    "is_trusted_maintainer": False,
                    "category": FeedbackCategory.OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST,
                    "actionable": False,
                    "blocking": False,
                    "rejection_reason": f"Commenter '{item.author_login}' ({item.author_association}) is not a verified maintainer.",
                }
            )

        # Stale commit check for inline review comments
        if item.commit_sha and current_head_sha and item.commit_sha != current_head_sha:
            return item.model_copy(
                update={
                    "is_trusted_maintainer": True,
                    "category": FeedbackCategory.STALE_OR_CONFLICTING_FEEDBACK,
                    "actionable": False,
                    "blocking": item.review_state == "CHANGES_REQUESTED",
                    "rejection_reason": "Feedback targets an older commit SHA.",
                }
            )

        # Out-of-scope file check
        if item.file_path and allowed_files is not None and item.file_path not in allowed_files:
            # Allow adding/updating the contribution's own regression test file
            if not item.file_path.startswith("tests/"):
                return item.model_copy(
                    update={
                        "is_trusted_maintainer": True,
                        "category": FeedbackCategory.OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST,
                        "actionable": False,
                        "blocking": item.review_state == "CHANGES_REQUESTED",
                        "rejection_reason": f"Requested file '{item.file_path}' is outside contribution scope.",
                    }
                )

        blocking = item.review_state == "CHANGES_REQUESTED"

        if any(k in lower for k in ("add a test", "regression test", "test case", "unit test", "edge case")):
            cat = FeedbackCategory.ADDITIONAL_REGRESSION_TEST
            actionable = True
        elif any(k in lower for k in ("docstring", "readme", "documentation", "comment")):
            cat = FeedbackCategory.DOCUMENTATION_REQUEST
            actionable = True
        elif any(k in lower for k in ("rename", "naming", "style", "format", "lint", "typo")):
            cat = FeedbackCategory.STYLE_OR_NAMING_CORRECTION
            actionable = True
        elif any(k in lower for k in ("architecture", "redesign", "refactor whole", "major design")):
            cat = FeedbackCategory.DESIGN_OR_ARCHITECTURAL_REQUEST
            actionable = False
            blocking = True
        elif any(k in lower for k in ("why ", "could you explain", "clarify", "what does")) and "?" in lower:
            cat = FeedbackCategory.CLARIFICATION_REQUEST
            actionable = False
        elif any(k in lower for k in ("fix", "change", "update", "handle", "guard", "raise", "return", "bug")) or blocking:
            cat = FeedbackCategory.ACTIONABLE_CODE_CORRECTION
            actionable = True
        else:
            cat = FeedbackCategory.NON_ACTIONABLE_DISCUSSION
            actionable = False

        return item.model_copy(
            update={
                "is_trusted_maintainer": True,
                "category": cat,
                "actionable": actionable,
                "blocking": blocking,
            }
        )


class GitHubFeedbackInspector:
    """Read-only inspector for PR reviews, inline review comments, and issue comments."""

    def __init__(self, inspector: GitHubAuthInspector) -> None:
        self.gh = inspector

    def inspect_feedback(
        self,
        owner: str,
        repo: str,
        pr_number: int,
        *,
        current_head_sha: str,
        allowed_files: Optional[Set[str]] = None,
        authorized_maintainers: Optional[Set[str]] = None,
    ) -> FeedbackReport:
        token = getattr(self.gh, "_token", None)
        repo_full = f"{owner}/{repo}"
        raw_items: List[FeedbackItem] = []

        # 1. PR Reviews
        rev_resp = self.gh._request_get(f"/repos/{owner}/{repo}/pulls/{pr_number}/reviews")
        if rev_resp.status_code == 200:
            for r in rev_resp.json() or []:
                body = _sanitize_text(str(r.get("body") or ""), token)[:4000]
                state = str(r.get("state") or "").upper()
                if not body and state != "CHANGES_REQUESTED":
                    continue
                user = r.get("user") or {}
                raw_items.append(
                    FeedbackItem(
                        comment_id=f"review_{r.get('id')}",
                        source_type="review",
                        repo_full_name=repo_full,
                        pr_number=pr_number,
                        author_login=str(user.get("login") or ""),
                        author_association=str(r.get("author_association") or "NONE"),
                        commit_sha=r.get("commit_id"),
                        review_state=state,
                        created_at=str(r.get("submitted_at") or ""),
                        body=body,
                    )
                )

        # 2. Inline PR Review Comments
        rc_resp = self.gh._request_get(f"/repos/{owner}/{repo}/pulls/{pr_number}/comments")
        if rc_resp.status_code == 200:
            for c in rc_resp.json() or []:
                body = _sanitize_text(str(c.get("body") or ""), token)[:4000]
                user = c.get("user") or {}
                raw_items.append(
                    FeedbackItem(
                        comment_id=f"rcomment_{c.get('id')}",
                        review_thread_id=str(c.get("in_reply_to_id") or c.get("id")),
                        source_type="review_comment",
                        repo_full_name=repo_full,
                        pr_number=pr_number,
                        author_login=str(user.get("login") or ""),
                        author_association=str(c.get("author_association") or "NONE"),
                        commit_sha=c.get("commit_id"),
                        file_path=c.get("path"),
                        line=c.get("line") or c.get("original_line"),
                        created_at=str(c.get("created_at") or ""),
                        body=body,
                    )
                )

        # 3. PR Issue Comments
        ic_resp = self.gh._request_get(f"/repos/{owner}/{repo}/issues/{pr_number}/comments")
        if ic_resp.status_code == 200:
            for c in ic_resp.json() or []:
                body = _sanitize_text(str(c.get("body") or ""), token)[:4000]
                user = c.get("user") or {}
                raw_items.append(
                    FeedbackItem(
                        comment_id=f"icomment_{c.get('id')}",
                        source_type="issue_comment",
                        repo_full_name=repo_full,
                        pr_number=pr_number,
                        author_login=str(user.get("login") or ""),
                        author_association=str(c.get("author_association") or "NONE"),
                        created_at=str(c.get("created_at") or ""),
                        body=body,
                    )
                )

        classified = [
            FeedbackClassifier.classify_item(
                it,
                current_head_sha=current_head_sha,
                allowed_files=allowed_files,
                authorized_maintainers=authorized_maintainers,
            )
            for it in raw_items
        ]
        actionable = [it for it in classified if it.actionable]
        blocking = [it for it in classified if it.blocking]
        rejected = [
            it
            for it in classified
            if it.category
            in {
                FeedbackCategory.POTENTIAL_PROMPT_INJECTION,
                FeedbackCategory.OUT_OF_SCOPE_OR_UNAUTHORIZED_REQUEST,
            }
        ]
        return FeedbackReport(
            repo_full_name=repo_full,
            pr_number=pr_number,
            current_head_sha=current_head_sha,
            items=classified,
            actionable_items=actionable,
            blocking_items=blocking,
            rejected_items=rejected,
            has_unresolved_blocking_review=len(blocking) > 0,
        )
