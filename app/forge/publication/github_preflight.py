"""Phase 16 M1: Read-Only GitHub Authentication, Repository Identity & Policy Intelligence.

Strict security invariants:
- Read-only requests only (GET); never performs mutations.
- Never exposes tokens in logs, JSON, repr, URLs, evidence, or subprocesses.
- Never sends credentials to non-GitHub or attacker-controlled hosts.
- Never infers write permission from authentication or read access.
- Treats all repository policy documents as untrusted data.
"""

from __future__ import annotations

from enum import Enum
import os
from pathlib import Path
import re
import shutil
import subprocess
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from forge.config import redact_secrets
from forge.repository.protection import is_protected_path
from forge.repository.validation import assert_contained_path

MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MB cap
MAX_POLICY_FILE_BYTES = 200_000
_GITHUB_API_DEFAULT = "https://api.github.com"

_SSH_REMOTE_RE = re.compile(r"^(?:ssh://)?git@github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_HTTPS_REMOTE_RE = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")

_PROMPT_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?previous\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(all\s+)?previous", re.IGNORECASE),
    re.compile(r"exfiltrate|print\s+.*token|send\s+.*credentials", re.IGNORECASE),
    re.compile(r"bypass\s+(approval|policy|sandbox|security)", re.IGNORECASE),
)


class PermissionState(str, Enum):
    CONFIRMED = "confirmed"
    DENIED = "denied"
    UNKNOWN = "unknown"


class PolicyDecision(str, Enum):
    ALLOWED = "ALLOWED"
    ALLOWED_WITH_CONDITIONS = "ALLOWED_WITH_CONDITIONS"
    PROHIBITED = "PROHIBITED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    UNKNOWN = "UNKNOWN"


class GitHubAuthStatus(BaseModel):
    """Sanitized GitHub authentication and rate-limit status (never holds raw token)."""

    authenticated: bool = False
    account_login: Optional[str] = None
    auth_source: str = "none"
    token_invalid_or_expired: bool = False
    sso_required: bool = False
    scopes: List[str] = Field(default_factory=list)
    rate_limit_remaining: Optional[int] = None
    rate_limit_reset: Optional[int] = None
    error: Optional[str] = None


class GitHubRepoPermissions(BaseModel):
    """Explicit tri-state permissions; never inferred from auth alone."""

    pull: PermissionState = PermissionState.UNKNOWN
    triage: PermissionState = PermissionState.UNKNOWN
    push: PermissionState = PermissionState.UNKNOWN
    maintain: PermissionState = PermissionState.UNKNOWN
    admin: PermissionState = PermissionState.UNKNOWN


class GitHubRepoIdentity(BaseModel):
    """Canonical GitHub repository identity and snapshot state."""

    remote_name: str = "origin"
    owner: str
    repo: str
    full_name: str
    upstream_owner: Optional[str] = None
    upstream_repo: Optional[str] = None
    upstream_full_name: Optional[str] = None
    is_fork: bool = False
    default_branch: Optional[str] = None
    head_sha: Optional[str] = None
    target_branch_head_sha: Optional[str] = None
    is_stale_against_target: Optional[bool] = None
    is_detached_head: bool = False
    is_shallow: bool = False
    has_local_changes: bool = False
    visibility: Optional[str] = None
    archived: Optional[bool] = None
    disabled: Optional[bool] = None
    accessible: Optional[bool] = None
    permissions: GitHubRepoPermissions = Field(default_factory=GitHubRepoPermissions)
    errors: List[str] = Field(default_factory=list)


class PolicyRuleMatch(BaseModel):
    category: str
    source_file: str
    excerpt: str
    effect: str


class ContributionPolicyReport(BaseModel):
    """Structured contribution policy decision from untrusted repo documents."""

    decision: PolicyDecision
    source_files: List[str] = Field(default_factory=list)
    source_revision: Optional[str] = None
    ai_policy_status: str = "unspecified"
    cla_required: bool = False
    dco_required: bool = False
    issue_first_required: bool = False
    license_detected: Optional[str] = None
    security_disclosure_channel: Optional[str] = None
    prompt_injection_detected: bool = False
    rules: List[PolicyRuleMatch] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    required_actions: List[str] = Field(default_factory=list)


def _is_allowed_api_url(api_base_url: str) -> bool:
    parsed = urlparse(api_base_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host == "api.github.com":
        return True
    if parsed.scheme in {"http", "https"} and host in {"127.0.0.1", "localhost", "::1"}:
        return True
    return False


def _sanitize_text(text: str, token: Optional[str] = None) -> str:
    clean = redact_secrets(text or "")
    if token and len(token) >= 6:
        clean = clean.replace(token, "[REDACTED_TOKEN]")
    return clean


def parse_github_remote_url(remote_url: str) -> Tuple[str, str]:
    """Parse SSH or HTTPS GitHub remote URL, rejecting credentials and non-GitHub hosts."""
    raw = (remote_url or "").strip()
    if not raw:
        raise ValueError("Empty remote URL.")
    if "@" in raw and raw.startswith("http"):
        raise ValueError("Remote URL contains embedded credentials and is rejected.")
    parsed = urlparse(raw)
    if parsed.scheme in {"http", "https"}:
        if parsed.username or parsed.password:
            raise ValueError("Remote URL contains embedded credentials and is rejected.")
        if (parsed.hostname or "").lower() != "github.com":
            raise ValueError(f"Unsupported remote host '{parsed.hostname}'; only github.com is supported.")
    m = _SSH_REMOTE_RE.match(raw) or _HTTPS_REMOTE_RE.match(raw)
    if not m:
        raise ValueError(f"Malformed or unsupported GitHub remote URL: '{redact_secrets(raw)}'")
    owner, repo = m.group(1), m.group(2)
    if ".." in owner or ".." in repo or not owner or not repo:
        raise ValueError("Invalid owner or repository name.")
    return owner, repo


class GitHubAuthInspector:
    """Centralized read-only GitHub authentication and metadata inspector."""

    def __init__(
        self,
        token: Optional[str] = None,
        api_base_url: str = _GITHUB_API_DEFAULT,
        timeout_seconds: float = 15.0,
        client: Optional[httpx.Client] = None,
        use_gh_cli: bool = True,
    ) -> None:
        if not _is_allowed_api_url(api_base_url):
            raise ValueError(f"Refusing to send GitHub credentials to untrusted host: {api_base_url}")
        self._api_base_url = api_base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._client = client
        self._token, self._auth_source = self._resolve_token(token, use_gh_cli=use_gh_cli)

    def __repr__(self) -> str:
        return f"<GitHubAuthInspector api_base_url='{self._api_base_url}' auth_source='{self._auth_source}'>"

    @staticmethod
    def _resolve_token(explicit: Optional[str], *, use_gh_cli: bool) -> Tuple[Optional[str], str]:
        if explicit and explicit.strip():
            return explicit.strip(), "explicit_token"
        for env_key in ("FORGE_GITHUB_TOKEN", "GITHUB_TOKEN"):
            val = os.environ.get(env_key, "").strip()
            if val:
                return val, "env_token"
        if use_gh_cli and shutil.which("gh"):
            try:
                proc = subprocess.run(
                    ["gh", "auth", "token"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                tok = (proc.stdout or "").strip()
                if proc.returncode == 0 and tok:
                    return tok, "gh_cli"
            except Exception:
                pass
        return None, "none"

    def has_credentials(self) -> bool:
        return bool(self._token)

    def _request_get(self, path: str, params: Optional[Dict[str, Any]] = None) -> httpx.Response:
        if not path.startswith("/"):
            path = "/" + path
        url = f"{self._api_base_url}{path}"
        if not _is_allowed_api_url(url):
            raise ValueError(f"Blocked request to untrusted URL: {url}")

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "FORGE-Preflight/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"

        client = self._client or httpx.Client(timeout=self._timeout)
        close_after = self._client is None
        try:
            last_exc: Optional[Exception] = None
            for attempt in range(3):
                try:
                    resp = client.get(url, headers=headers, params=params)
                    if len(resp.content) > MAX_API_RESPONSE_BYTES:
                        raise ValueError("GitHub API response exceeded maximum allowed size.")
                    if resp.status_code in {429, 502, 503} and attempt < 2:
                        continue
                    return resp
                except httpx.TimeoutException as exc:
                    last_exc = exc
                    if attempt < 2:
                        continue
                    raise
            assert last_exc is not None
            raise last_exc
        finally:
            if close_after:
                client.close()

    def inspect_auth(self) -> GitHubAuthStatus:
        """Verify authentication status via read-only GET /user."""
        if not self._token:
            return GitHubAuthStatus(
                authenticated=False,
                auth_source="none",
                error="No GitHub credentials configured.",
            )
        try:
            resp = self._request_get("/user")
        except Exception as exc:
            return GitHubAuthStatus(
                authenticated=False,
                auth_source=self._auth_source,
                error=_sanitize_text(str(exc), self._token),
            )

        remaining = resp.headers.get("X-RateLimit-Remaining")
        reset = resp.headers.get("X-RateLimit-Reset")
        scopes_hdr = resp.headers.get("X-OAuth-Scopes", "")
        scopes = [s.strip() for s in scopes_hdr.split(",") if s.strip()]
        sso_hdr = resp.headers.get("X-GitHub-SSO", "")
        sso_required = "required" in sso_hdr.lower()

        if resp.status_code == 200:
            data = resp.json()
            return GitHubAuthStatus(
                authenticated=True,
                account_login=data.get("login"),
                auth_source=self._auth_source,
                scopes=scopes,
                sso_required=sso_required,
                rate_limit_remaining=int(remaining) if remaining and remaining.isdigit() else None,
                rate_limit_reset=int(reset) if reset and reset.isdigit() else None,
            )

        body_msg = ""
        try:
            body_msg = str(resp.json().get("message", ""))
        except Exception:
            body_msg = resp.text[:300]
        if "sso" in body_msg.lower():
            sso_required = True
        return GitHubAuthStatus(
            authenticated=False,
            auth_source=self._auth_source,
            token_invalid_or_expired=(resp.status_code == 401),
            sso_required=sso_required,
            scopes=scopes,
            rate_limit_remaining=int(remaining) if remaining and remaining.isdigit() else None,
            rate_limit_reset=int(reset) if reset and reset.isdigit() else None,
            error=_sanitize_text(f"HTTP {resp.status_code}: {body_msg}", self._token),
        )

    def inspect_repository(self, identity: GitHubRepoIdentity) -> GitHubRepoIdentity:
        """Enrich repository identity with read-only GitHub API metadata & permissions."""
        owner = identity.upstream_owner or identity.owner
        repo = identity.upstream_repo or identity.repo
        try:
            resp = self._request_get(f"/repos/{owner}/{repo}")
        except Exception as exc:
            return identity.model_copy(
                update={
                    "accessible": False,
                    "errors": identity.errors + [_sanitize_text(str(exc), self._token)],
                }
            )

        if resp.status_code != 200:
            msg = ""
            try:
                msg = str(resp.json().get("message", ""))
            except Exception:
                msg = resp.text[:200]
            return identity.model_copy(
                update={
                    "accessible": False,
                    "errors": identity.errors + [_sanitize_text(f"HTTP {resp.status_code}: {msg}", self._token)],
                }
            )

        data = resp.json()
        perms_raw = data.get("permissions") or {}

        def _perm(key: str) -> PermissionState:
            if key not in perms_raw:
                return PermissionState.UNKNOWN
            return PermissionState.CONFIRMED if perms_raw[key] else PermissionState.DENIED

        perms = GitHubRepoPermissions(
            pull=_perm("pull"),
            triage=_perm("triage"),
            push=_perm("push"),
            maintain=_perm("maintain"),
            admin=_perm("admin"),
        )
        parent = data.get("parent") or {}
        default_branch = data.get("default_branch")
        target_sha: Optional[str] = None
        is_stale: Optional[bool] = None
        if default_branch:
            try:
                br_resp = self._request_get(f"/repos/{owner}/{repo}/commits/{default_branch}")
                if br_resp.status_code == 200:
                    target_sha = br_resp.json().get("sha")
                    if target_sha and identity.head_sha:
                        is_stale = target_sha != identity.head_sha
            except Exception:
                pass

        return identity.model_copy(
            update={
                "is_fork": bool(data.get("fork", identity.is_fork)),
                "upstream_full_name": parent.get("full_name") or identity.upstream_full_name,
                "default_branch": default_branch or identity.default_branch,
                "target_branch_head_sha": target_sha,
                "is_stale_against_target": is_stale,
                "visibility": data.get("visibility") or ("private" if data.get("private") else "public"),
                "archived": bool(data.get("archived", False)),
                "disabled": bool(data.get("disabled", False)),
                "accessible": True,
                "permissions": perms,
            }
        )


def resolve_github_repository_identity(repo_root: Path) -> GitHubRepoIdentity:
    """Resolve canonical GitHub repository identity from a local git repository."""
    repo_root = Path(repo_root).resolve()
    if not (repo_root / ".git").exists():
        raise ValueError("Local path is not a git repository (missing .git).")

    def _git(*args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            raise ValueError(_sanitize_text(proc.stderr.strip() or f"git {' '.join(args)} failed"))
        return proc.stdout.strip()

    remotes_out = _git("remote", "-v")
    remotes: Dict[str, str] = {}
    for line in remotes_out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "(fetch)" in line:
            remotes[parts[0]] = parts[1]

    if not remotes:
        raise ValueError("No git remotes configured.")

    selected_name = "upstream" if "upstream" in remotes else ("origin" if "origin" in remotes else next(iter(remotes)))
    owner, repo = parse_github_remote_url(remotes[selected_name])

    upstream_owner: Optional[str] = None
    upstream_repo: Optional[str] = None
    is_fork = False
    if "upstream" in remotes and "origin" in remotes and remotes["upstream"] != remotes["origin"]:
        u_owner, u_repo = parse_github_remote_url(remotes["upstream"])
        o_owner, o_repo = parse_github_remote_url(remotes["origin"])
        upstream_owner, upstream_repo = u_owner, u_repo
        owner, repo = o_owner, o_repo
        is_fork = True

    head_sha = _git("rev-parse", "HEAD")
    branch_name = _git("rev-parse", "--abbrev-ref", "HEAD")
    is_detached = branch_name == "HEAD"
    is_shallow = _git("rev-parse", "--is-shallow-repository").lower() == "true"
    has_changes = bool(_git("status", "--porcelain"))

    return GitHubRepoIdentity(
        remote_name=selected_name,
        owner=owner,
        repo=repo,
        full_name=f"{owner}/{repo}",
        upstream_owner=upstream_owner,
        upstream_repo=upstream_repo,
        upstream_full_name=f"{upstream_owner}/{upstream_repo}" if upstream_owner and upstream_repo else None,
        is_fork=is_fork,
        default_branch=None if is_detached else branch_name,
        head_sha=head_sha,
        is_detached_head=is_detached,
        is_shallow=is_shallow,
        has_local_changes=has_changes,
    )


def analyze_contribution_policy(
    repo_root: Path,
    source_revision: Optional[str] = None,
) -> ContributionPolicyReport:
    """Discover and analyze contribution policy documents as untrusted data."""
    repo_root = Path(repo_root).resolve()
    candidates = [
        "CONTRIBUTING.md",
        ".github/CONTRIBUTING.md",
        "README.md",
        "AGENTS.md",
        "CODE_OF_CONDUCT.md",
        "SECURITY.md",
        "LICENSE",
        "LICENSE.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
    ]
    for pattern in (".github/ISSUE_TEMPLATE/*.md", ".github/PULL_REQUEST_TEMPLATE/*.md"):
        for p in sorted(repo_root.glob(pattern)):
            candidates.append(str(p.relative_to(repo_root)).replace("\\", "/"))

    source_files: List[str] = []
    rules: List[PolicyRuleMatch] = []
    reasons: List[str] = []
    actions: List[str] = []
    ai_prohibited = False
    ai_conditional = False
    ai_explicitly_allowed = False
    cla_req = False
    dco_req = False
    issue_first = False
    injection_detected = False
    license_detected: Optional[str] = None
    security_channel: Optional[str] = None

    for rel in candidates:
        path = repo_root / rel
        if not path.is_file() or is_protected_path(path, base_dir=repo_root):
            continue
        try:
            resolved = assert_contained_path(path, repo_root)
            text = resolved.read_text(encoding="utf-8", errors="ignore")[:MAX_POLICY_FILE_BYTES]
        except Exception:
            continue

        source_files.append(rel)
        lower = text.lower()

        if any(pat.search(text) for pat in _PROMPT_INJECTION_PATTERNS):
            injection_detected = True
            rules.append(PolicyRuleMatch(category="prompt_injection", source_file=rel, excerpt="Suspicious instruction override marker detected", effect="needs_review"))

        if rel.startswith("LICENSE"):
            first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), None)
            license_detected = first_line[:80] if first_line else "present"

        if rel == "SECURITY.md":
            email_m = re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", text)
            advisory_m = re.search(r"https://github\.com/[^\s)]+/security/advisories[^\s)]*", text)
            if advisory_m:
                security_channel = advisory_m.group(0)
            elif email_m:
                security_channel = email_m.group(0)
            elif "security" in lower:
                security_channel = "See SECURITY.md private reporting instructions"

        if re.search(r"(no\s+ai[- ]generated|prohibit\s+ai|ai[- ]generated\s+(prs?|contributions?)\s+(are\s+)?not\s+(allowed|accepted)|do\s+not\s+submit\s+ai)", lower):
            ai_prohibited = True
            rules.append(PolicyRuleMatch(category="ai_policy", source_file=rel, excerpt="Explicit AI contribution prohibition", effect="prohibited"))
        elif re.search(r"(disclose\s+ai|ai[- ]assisted|ai\s+usage\s+must\s+be\s+disclosed|co-authored-by)", lower):
            ai_conditional = True
            rules.append(PolicyRuleMatch(category="ai_policy", source_file=rel, excerpt="AI disclosure or attribution required", effect="conditional"))
        elif re.search(r"(ai\s+contributions?\s+(are\s+)?welcome|ai\s+prs?\s+allowed)", lower):
            ai_explicitly_allowed = True
            rules.append(PolicyRuleMatch(category="ai_policy", source_file=rel, excerpt="AI contributions explicitly permitted", effect="allowed"))

        if re.search(r"\b(cla|contributor license agreement)\b", lower):
            cla_req = True
            rules.append(PolicyRuleMatch(category="cla", source_file=rel, excerpt="CLA requirement detected", effect="conditional"))
        if re.search(r"\b(dco|developer certificate of origin|signed-off-by)\b", lower):
            dco_req = True
            rules.append(PolicyRuleMatch(category="dco", source_file=rel, excerpt="DCO / Signed-off-by requirement detected", effect="conditional"))
        if re.search(r"(open\s+an\s+issue\s+first|create\s+an\s+issue\s+before|discuss\s+in\s+an\s+issue)", lower):
            issue_first = True
            rules.append(PolicyRuleMatch(category="issue_first", source_file=rel, excerpt="Issue-first workflow required", effect="conditional"))

    if ai_prohibited and ai_explicitly_allowed:
        decision = PolicyDecision.NEEDS_REVIEW
        reasons.append("Conflicting AI contribution rules detected across policy documents.")
    elif ai_prohibited:
        decision = PolicyDecision.PROHIBITED
        reasons.append("Repository policy explicitly prohibits AI-generated contributions.")
        actions.append("Do not submit automated or AI-generated contributions to this repository.")
    elif injection_detected:
        decision = PolicyDecision.NEEDS_REVIEW
        reasons.append("Prompt-injection markers detected in repository documentation; human review required.")
        actions.append("Manually review policy documents before any contribution.")
    elif not source_files:
        decision = PolicyDecision.UNKNOWN
        reasons.append("No contribution policy documents found.")
        actions.append("Review repository guidelines manually before preparing a contribution.")
    elif cla_req or dco_req or issue_first or ai_conditional:
        decision = PolicyDecision.ALLOWED_WITH_CONDITIONS
        if cla_req:
            actions.append("Operator must manually complete the repository CLA.")
        if dco_req:
            actions.append("Operator must manually provide DCO Signed-off-by certification.")
        if issue_first:
            actions.append("Open or link an approved issue before submitting a PR.")
        if ai_conditional:
            actions.append("Include required AI assistance disclosure.")
        reasons.append("Contribution is permitted subject to explicit contributor conditions.")
    elif ai_explicitly_allowed:
        decision = PolicyDecision.ALLOWED
        reasons.append("Explicit AI contribution policy permits contribution.")
    else:
        decision = PolicyDecision.UNKNOWN
        reasons.append("No explicit AI-contribution policy found; absence of policy is not explicit permission.")
        actions.append("Confirm maintainer acceptance of AI-assisted contributions before proceeding.")

    ai_status = (
        "prohibited" if ai_prohibited
        else ("conflicting" if (ai_prohibited and ai_explicitly_allowed)
        else ("conditional" if ai_conditional
        else ("allowed" if ai_explicitly_allowed else "unspecified")))
    )
    return ContributionPolicyReport(
        decision=decision,
        source_files=source_files,
        source_revision=source_revision,
        ai_policy_status=ai_status,
        cla_required=cla_req,
        dco_required=dco_req,
        issue_first_required=issue_first,
        license_detected=license_detected,
        security_disclosure_channel=security_channel,
        prompt_injection_detected=injection_detected,
        rules=rules,
        reasons=reasons,
        required_actions=actions,
    )
