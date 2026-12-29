"""Phase 16 M1: Read-Only GitHub Issue/PR Discovery and Evidence-Grounded Duplicate Detection.

Never transmits secrets or raw private source code in search queries.
Never interprets incomplete searches or API errors as proof of no duplicates.
Never declares duplicates solely from title similarity.
"""

from __future__ import annotations

from enum import Enum
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from forge.config import redact_secrets
from forge.publication.github_preflight import GitHubAuthInspector, _sanitize_text

_STOPWORDS = {
    "the", "and", "for", "with", "when", "that", "this", "from", "into",
    "in", "on", "of", "to", "a", "an", "is", "are", "be", "not", "by",
    "at", "or", "as", "it", "bug", "fix", "issue", "error", "defect",
}

_EXCEPTION_RE = re.compile(
    r"\b([A-Z][a-zA-Z]+(?:Error|Exception|Warning)|Timeout|Crash|Overflow)\b"
)


class DuplicateClassification(str, Enum):
    EXACT_DUPLICATE = "EXACT_DUPLICATE"
    LIKELY_DUPLICATE = "LIKELY_DUPLICATE"
    RELATED_BUT_DISTINCT = "RELATED_BUT_DISTINCT"
    NO_MATCH_FOUND = "NO_MATCH_FOUND"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class DefectQueryContext(BaseModel):
    """Sanitized representation of a verified defect for duplicate matching."""

    title: str
    description: str = ""
    affected_files: List[str] = Field(default_factory=list)
    affected_symbols: List[str] = Field(default_factory=list)
    exception_signatures: List[str] = Field(default_factory=list)


class GitHubCandidateItem(BaseModel):
    """A read-only GitHub issue or pull request candidate."""

    number: int
    title: str
    body: str = ""
    html_url: str
    state: str = "open"
    is_pull_request: bool = False
    is_merged: bool = False
    author: Optional[str] = None
    changed_files: List[str] = Field(default_factory=list)
    labels: List[str] = Field(default_factory=list)


class DuplicateMatchEvidence(BaseModel):
    """Scored match evidence for a single GitHub issue or PR."""

    number: int
    title: str
    url: str
    state: str
    is_pull_request: bool
    is_merged: bool = False
    classification: DuplicateClassification
    score: float
    reasons: List[str] = Field(default_factory=list)


class DuplicateDetectionReport(BaseModel):
    """Complete read-only duplicate detection outcome."""

    overall_classification: DuplicateClassification
    search_complete: bool = True
    items_inspected: int = 0
    requests_used: int = 0
    matches: List[DuplicateMatchEvidence] = Field(default_factory=list)
    existing_fix_detected: bool = False
    errors: List[str] = Field(default_factory=list)


def _tokenize(text: str) -> Set[str]:
    cleaned = redact_secrets(text or "").lower()
    tokens = set(re.findall(r"[a-z0-9_]{2,}", cleaned))
    return {t for t in tokens if t not in _STOPWORDS}


def extract_exception_signatures(text: str) -> List[str]:
    return sorted(set(_EXCEPTION_RE.findall(text or "")))


def build_sanitized_search_queries(ctx: DefectQueryContext) -> List[str]:
    """Build bounded, secret-free GitHub search queries without raw source code."""
    terms: List[str] = []
    for f in ctx.affected_files[:2]:
        stem = Path(f).stem
        if stem and stem not in {"__init__", "main", "utils"}:
            terms.append(stem)
    for sym in ctx.affected_symbols[:2]:
        short_sym = sym.split(".")[-1]
        if short_sym and len(short_sym) >= 3:
            terms.append(short_sym)
    for exc in ctx.exception_signatures[:2]:
        terms.append(exc)

    title_tokens = sorted(_tokenize(ctx.title))[:4]
    queries: List[str] = []
    if terms:
        queries.append(" ".join(terms[:4]))
    if title_tokens:
        queries.append(" ".join(title_tokens))
    # Deduplicate and sanitize
    unique: List[str] = []
    for q in queries:
        safe_q = re.sub(r"[^a-zA-Z0-9_.\- ]+", " ", redact_secrets(q)).strip()
        if safe_q and safe_q not in unique:
            unique.append(safe_q[:120])
    return unique[:2]


class GitHubIssueDiscoveryService:
    """Bounded read-only discovery of GitHub issues and PRs."""

    def __init__(
        self,
        inspector: GitHubAuthInspector,
        max_requests: int = 6,
    ) -> None:
        self.inspector = inspector
        self.max_requests = max_requests
        self._cache: Dict[Tuple[str, str, str], List[GitHubCandidateItem]] = {}

    def discover(
        self,
        owner: str,
        repo: str,
        ctx: DefectQueryContext,
    ) -> Tuple[List[GitHubCandidateItem], bool, int, List[str]]:
        """Discover candidate issues/PRs via bounded read-only GET requests.

        Returns (items, search_complete, requests_used, errors).
        """
        items_by_num: Dict[int, GitHubCandidateItem] = {}
        requests_used = 0
        errors: List[str] = []
        search_complete = True

        # 1. List recent open & closed issues/PRs
        cache_key = (owner, repo, "__recent__")
        if cache_key in self._cache:
            for it in self._cache[cache_key]:
                items_by_num[it.number] = it
        elif requests_used < self.max_requests:
            requests_used += 1
            try:
                resp = self.inspector._request_get(
                    f"/repos/{owner}/{repo}/issues",
                    params={"state": "all", "per_page": 25, "page": 1},
                )
                if resp.status_code == 200:
                    parsed = [self._parse_item(raw) for raw in resp.json() if isinstance(raw, dict)]
                    self._cache[cache_key] = parsed
                    for it in parsed:
                        items_by_num[it.number] = it
                else:
                    search_complete = False
                    errors.append(f"Issue listing returned HTTP {resp.status_code}.")
            except Exception as exc:
                search_complete = False
                errors.append(_sanitize_text(str(exc)))

        # 2. Targeted search queries
        for q in build_sanitized_search_queries(ctx):
            if requests_used >= self.max_requests:
                search_complete = False
                break
            s_key = (owner, repo, q)
            if s_key in self._cache:
                for it in self._cache[s_key]:
                    items_by_num.setdefault(it.number, it)
                continue
            requests_used += 1
            try:
                resp = self.inspector._request_get(
                    "/search/issues",
                    params={"q": f"repo:{owner}/{repo} {q}", "per_page": 20},
                )
                if resp.status_code == 200:
                    raw_items = resp.json().get("items") or []
                    parsed = [self._parse_item(raw) for raw in raw_items if isinstance(raw, dict)]
                    self._cache[s_key] = parsed
                    for it in parsed:
                        items_by_num.setdefault(it.number, it)
                else:
                    search_complete = False
                    errors.append(f"Issue search returned HTTP {resp.status_code}.")
            except Exception as exc:
                search_complete = False
                errors.append(_sanitize_text(str(exc)))

        return list(items_by_num.values()), search_complete, requests_used, errors

    @staticmethod
    def _parse_item(raw: Dict[str, Any]) -> GitHubCandidateItem:
        pr_info = raw.get("pull_request")
        is_pr = isinstance(pr_info, dict)
        is_merged = bool(pr_info.get("merged_at")) if is_pr else False
        labels = [str(lb.get("name")) for lb in (raw.get("labels") or []) if isinstance(lb, dict) and lb.get("name")]
        user = raw.get("user") or {}
        return GitHubCandidateItem(
            number=int(raw.get("number", 0)),
            title=str(raw.get("title") or ""),
            body=str(raw.get("body") or "")[:4000],
            html_url=str(raw.get("html_url") or ""),
            state=str(raw.get("state") or "open"),
            is_pull_request=is_pr,
            is_merged=is_merged,
            author=user.get("login") if isinstance(user, dict) else None,
            labels=labels,
        )


class DuplicateDetector:
    """Deterministic multi-signal duplicate detector."""

    def evaluate(
        self,
        ctx: DefectQueryContext,
        candidates: List[GitHubCandidateItem],
        *,
        search_complete: bool = True,
        requests_used: int = 0,
        errors: Optional[List[str]] = None,
    ) -> DuplicateDetectionReport:
        err_list = list(errors or [])
        if not search_complete and not candidates:
            return DuplicateDetectionReport(
                overall_classification=DuplicateClassification.INSUFFICIENT_EVIDENCE,
                search_complete=False,
                items_inspected=0,
                requests_used=requests_used,
                errors=err_list or ["GitHub search incomplete or unavailable."],
            )

        matches: List[DuplicateMatchEvidence] = []
        for item in candidates:
            ev = self._score_candidate(ctx, item)
            if ev.classification != DuplicateClassification.NO_MATCH_FOUND:
                matches.append(ev)

        matches.sort(key=lambda m: m.score, reverse=True)
        existing_fix = any(
            m.is_pull_request
            and m.classification in {DuplicateClassification.EXACT_DUPLICATE, DuplicateClassification.LIKELY_DUPLICATE}
            and (m.state == "open" or m.is_merged)
            for m in matches
        )

        if matches:
            top = matches[0].classification
            if top in {DuplicateClassification.EXACT_DUPLICATE, DuplicateClassification.LIKELY_DUPLICATE}:
                overall = top
            elif not search_complete:
                overall = DuplicateClassification.INSUFFICIENT_EVIDENCE
            else:
                overall = top
        else:
            overall = (
                DuplicateClassification.NO_MATCH_FOUND
                if search_complete
                else DuplicateClassification.INSUFFICIENT_EVIDENCE
            )

        return DuplicateDetectionReport(
            overall_classification=overall,
            search_complete=search_complete,
            items_inspected=len(candidates),
            requests_used=requests_used,
            matches=matches[:10],
            existing_fix_detected=existing_fix,
            errors=err_list,
        )

    def _score_candidate(self, ctx: DefectQueryContext, item: GitHubCandidateItem) -> DuplicateMatchEvidence:
        cand_text = f"{item.title}\n{item.body}\n{' '.join(item.changed_files)}"
        cand_lower = cand_text.lower()
        reasons: List[str] = []
        score = 0.0
        structural_hits = 0

        # 1. File path / stem overlap
        file_hit = False
        for af in ctx.affected_files:
            norm = af.strip().replace("\\", "/").lower()
            stem = Path(norm).stem
            if norm and (norm in cand_lower or any(norm == cf.lower() for cf in item.changed_files)):
                file_hit = True
                break
            if stem and len(stem) >= 3 and re.search(rf"\b{re.escape(stem)}(?:\.py)?\b", cand_lower):
                file_hit = True
                break
        if file_hit:
            score += 0.30
            structural_hits += 1
            reasons.append("Affected file/module match")

        # 2. Symbol overlap
        symbol_hit = False
        for sym in ctx.affected_symbols:
            short = sym.split(".")[-1].lower()
            if short and len(short) >= 3 and re.search(rf"\b{re.escape(short)}\b", cand_lower):
                symbol_hit = True
                break
        if symbol_hit:
            score += 0.25
            structural_hits += 1
            reasons.append("Affected symbol match")

        # 3. Exception signature overlap
        ctx_excs = {e.lower() for e in (ctx.exception_signatures or extract_exception_signatures(f"{ctx.title} {ctx.description}"))}
        cand_excs = {e.lower() for e in extract_exception_signatures(cand_text)}
        if ctx_excs and (ctx_excs & cand_excs):
            score += 0.20
            structural_hits += 1
            reasons.append(f"Exception signature match: {', '.join(sorted(ctx_excs & cand_excs))}")

        # 4. Token Jaccard similarity across title + description
        q_tokens = _tokenize(f"{ctx.title} {ctx.description}")
        c_tokens = _tokenize(f"{item.title} {item.body}")
        if q_tokens and c_tokens:
            jaccard = len(q_tokens & c_tokens) / len(q_tokens | c_tokens)
            if jaccard > 0:
                score += min(0.35, jaccard * 0.65)
                reasons.append(f"Token similarity ({jaccard:.2f})")

        # Never declare duplicate solely from title similarity without any structural signal
        if structural_hits == 0:
            score = min(score, 0.45)

        score = round(min(1.0, score), 4)
        if score >= 0.72 and structural_hits >= 2:
            cls = DuplicateClassification.EXACT_DUPLICATE
        elif score >= 0.50 and structural_hits >= 1:
            cls = DuplicateClassification.LIKELY_DUPLICATE
        elif score >= 0.28:
            cls = DuplicateClassification.RELATED_BUT_DISTINCT
        else:
            cls = DuplicateClassification.NO_MATCH_FOUND

        return DuplicateMatchEvidence(
            number=item.number,
            title=item.title,
            url=item.html_url,
            state=item.state,
            is_pull_request=item.is_pull_request,
            is_merged=item.is_merged,
            classification=cls,
            score=score,
            reasons=reasons,
        )
