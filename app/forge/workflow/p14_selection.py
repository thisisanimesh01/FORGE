"""Phase 14 selection workflow: coverage accounting, candidate findings,
deterministic prioritization, interactive selection and persistence.

This module reuses existing schemas and store mechanisms. It never
modifies the target repository.
"""

import hashlib
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Tuple

from pydantic import BaseModel, Field

from forge.schemas import FindingConfidence, FindingSeverity

FileCategory = str


class FileCoverageEntry(BaseModel):
    path: str
    category: FileCategory


class CoverageReport(BaseModel):
    entries: List[FileCoverageEntry] = Field(default_factory=list)
    counts: Dict[str, int] = Field(default_factory=dict)
    total: int = 0
    reconciliation_ok: bool = True

    def add(self, path: str, category: str) -> None:
        self.entries.append(FileCoverageEntry(path=path, category=category))
        self.counts[category] = self.counts.get(category, 0) + 1

    def finalize(self) -> "CoverageReport":
        total = sum(self.counts.values())
        self.total = total
        self.reconciliation_ok = total > 0 and sum(self.counts.values()) == total
        return self


def survey_repository_coverage(
    repo_root: Path,
    max_file_size_bytes: int = 500_000,
) -> CoverageReport:
    """Classify every file into exactly one coverage category.

    Categories: analyzed, excluded, unsupported, skipped, failed.
    """
    from forge.repository.detector import EXCLUDED_DIRS
    from forge.repository.protection import is_protected_name, is_protected_path
    from forge.repository.validation import assert_contained_path

    root = repo_root.resolve()
    report = CoverageReport(counts={})

    for dirpath, _dirnames, filenames in os.walk(root):
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            try:
                resolved = assert_contained_path(file_path, root)
            except Exception:
                report.add(str(file_path.relative_to(root)), "skipped")
                continue
            if is_protected_path(resolved, base_dir=root) or is_protected_name(filename):
                report.add(str(file_path.relative_to(root)), "skipped")
                continue
            parent = resolved.parent
            under_excluded = False
            for part in parent.relative_to(root).parts:
                if part in EXCLUDED_DIRS:
                    under_excluded = True
                    break
            if under_excluded or is_protected_path(parent, base_dir=root):
                report.add(str(file_path.relative_to(root)), "excluded")
                continue
            if filename.endswith(".py"):
                try:
                    if resolved.stat().st_size > max_file_size_bytes:
                        report.add(str(file_path.relative_to(root)), "skipped")
                        continue
                except OSError:
                    report.add(str(file_path.relative_to(root)), "skipped")
                    continue
                report.add(str(file_path.relative_to(root)), "analyzed")
            else:
                report.add(str(file_path.relative_to(root)), "unsupported")
    return report.finalize()


class CandidateFinding(BaseModel):
    """A candidate defect with an evidence classification."""

    finding_id: str
    title: str
    description: str
    severity: FindingSeverity
    confidence: FindingConfidence
    affected_file: str
    start_line: int
    end_line: int
    defect_category: str
    classification: str = Field(description="confirmed, suspected, unresolved or rejected")
    source: str = Field(description="static or model")
    limitations: Optional[str] = None


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
CLASSIFICATION_ORDER = {"confirmed": 0, "suspected": 1, "unresolved": 2, "rejected": 3}
EVIDENCE_ORDER = {"confirmed": 3, "suspected": 2, "unresolved": 1, "rejected": 0}
CONFIDENCE_ORDER = {"confirmed": 0, "high": 1, "medium": 2, "low": 3}
SECURITY_CATEGORIES = {"security_vulnerability", "unsafe_path", "hardcoded_secret", "command_injection", "path_traversal"}


def candidate_sort_key(candidate: CandidateFinding) -> tuple:
    """Deterministic prioritization key."""
    severity_rank = SEVERITY_ORDER[candidate.severity.value]
    class_rank = CLASSIFICATION_ORDER[candidate.classification]
    evidence_rank = EVIDENCE_ORDER[candidate.classification]
    confidence_rank = CONFIDENCE_ORDER[candidate.confidence.value]
    scope = len({candidate.affected_file}) + max(0, candidate.end_line - candidate.start_line + 1)
    security = 1 if candidate.defect_category in SECURITY_CATEGORIES else 0
    reliability = 1 if candidate.classification == "confirmed" else 0
    repair_eligible = 1 if candidate.classification == "confirmed" else 0
    duplicate = 0 if candidate.classification != "rejected" else 1
    return (
        severity_rank,
        class_rank,
        -evidence_rank,
        confidence_rank,
        scope,
        -security,
        -reliability,
        -repair_eligible,
        duplicate,
        candidate.finding_id,
    )


def prioritize_findings(candidates: List[CandidateFinding]) -> List[CandidateFinding]:
    """Deterministic prioritization with stable tie-breaking."""
    return sorted(candidates, key=candidate_sort_key)


def dedupe_candidates(candidates: List[CandidateFinding]) -> List[CandidateFinding]:
    """Remove duplicate candidates (same file, overlapping range, same category)."""
    kept: List[CandidateFinding] = []
    for cand in sorted(candidates, key=candidate_sort_key):
        duplicate = False
        for other in kept:
            if (
                other.affected_file == cand.affected_file
                and not (cand.end_line < other.start_line or cand.start_line > other.end_line)
                and other.defect_category == cand.defect_category
            ):
                duplicate = True
                break
        if not duplicate:
            kept.append(cand)
    return kept


def select_finding_interactively(
    entries: List[Dict[str, Any]],
    input_stream: Any = sys.stdin,
    ui: Optional[Any] = None,
) -> Optional[int]:
    """Prompt for a numbered selection.

    Displays prioritized findings with severity and confidence.
    Supports selection (1..N), cancellation (empty input, 'q'/'quit'/'cancel',
    EOF/Ctrl+C), and restart ('r'/'restart' to re-display the list).
    Returns the 0-based index, or None on cancellation.
    """
    if not entries:
        return None

    from forge.ui import sanitize_terminal_text

    def _display_entries() -> None:
        if ui is not None:
            ui.render_findings_list(entries)
            return
        print(f"Prioritized findings ({len(entries)}):")
        for idx, entry in enumerate(entries, start=1):
            severity = sanitize_terminal_text(entry.get("severity") or "unknown", single_line=True)
            confidence = sanitize_terminal_text(entry.get("confidence") or "unknown", single_line=True)
            title = sanitize_terminal_text(entry.get("title") or "Untitled finding", single_line=True)
            classification = sanitize_terminal_text(entry.get("evidence_classification") or "unknown", single_line=True)
            location = sanitize_terminal_text(entry.get("source_location") or "", single_line=True)
            loc_part = f" ({location})" if location else ""
            print(
                f"  {idx}. [{severity} | confidence: {confidence}] "
                f"{title}{loc_part} — {classification}"
            )

    def _readline() -> Optional[str]:
        try:
            line = input_stream.readline()
        except (EOFError, KeyboardInterrupt):
            return None
        if line is None:
            return None
        return line.strip()

    _display_entries()
    while True:
        print(
            f"Select finding [1-{len(entries)}] (Enter/q to cancel, r to restart): ",
            end="",
            flush=True,
        )
        raw = _readline()
        if raw is None or raw == "" or raw.lower() in {"q", "quit", "cancel", "exit"}:
            print("Selection cancelled.")
            return None
        if raw.lower() in {"r", "restart"}:
            print("Restarting finding selection...")
            _display_entries()
            continue
        try:
            n = int(raw)
        except ValueError:
            print(
                f"Invalid selection: please enter a number (1-{len(entries)}), "
                "'r' to restart, or Enter/'q' to cancel."
            )
            continue
        if 1 <= n <= len(entries):
            return n - 1
        print(f"Invalid selection: {n} (1-{len(entries)})")


# ---------------------------------------------------------------------------
# Phase 14 selection handoff persistence (typed, restart-safe)
# ---------------------------------------------------------------------------

class SelectionHandoffError(Exception):
    """Raised when a selection handoff cannot be created or validated."""


class SelectionSourceLocation(BaseModel):
    """A verified source location supporting a selected finding."""

    file_path: str
    start_line: int
    end_line: int


class RepositoryIdentity(BaseModel):
    """Stable identity of the analyzed repository snapshot."""

    target_path: str
    resolved_commit_sha: Optional[str] = None
    content_manifest_digest: Optional[str] = None


class SelectionHandoff(BaseModel):
    """Typed, persisted selection handoff.

    Survives process restart because it is stored with the run summary in
    the SQLite store.
    """

    schema_version: str = "1.0.0"
    repository_identity: RepositoryIdentity
    original_repository_path: str
    repository_revision: Optional[str] = None
    finding_id: str
    finding_title: str
    finding_classification: str
    affected_files: List[str]
    source_locations: List[SelectionSourceLocation]
    evidence_ids: List[str]
    provider_provenance: str
    selection_timestamp: datetime
    run_id: str
    selection_index: Optional[int] = None


HANDOFF_SCHEMA_VERSION = "1.0.0"
HANDOFF_CLASSIFICATIONS = {"confirmed", "suspected", "unresolved"}


def _normalize_repo_relative(file_path: str) -> str:
    from forge.analysis.evidence import normalize_relative_path

    try:
        return normalize_relative_path(file_path)
    except Exception as exc:
        raise SelectionHandoffError(f"unsafe repository-relative path: {file_path}") from exc


def verify_source_excerpt(
    base_root: Path,
    file_path: str,
    start_line: int,
    end_line: int,
) -> Tuple[str, List[str]]:
    """Independently verify a source excerpt against current disk content.

    Returns (excerpt_content, excerpt_lines). Raises SelectionHandoffError
    when the file is missing, unreadable, or the line range is invalid.
    """
    if not isinstance(start_line, int) or not isinstance(end_line, int):
        raise SelectionHandoffError("line bounds must be integers")
    if start_line < 1 or end_line < start_line:
        raise SelectionHandoffError(
            f"invalid line range {start_line}-{end_line} for {file_path}"
        )
    norm = _normalize_repo_relative(file_path)
    file_path_obj = base_root.joinpath(*PurePosixPath(norm).parts)
    if not file_path_obj.is_file():
        raise SelectionHandoffError(f"affected file does not exist: {norm}")
    try:
        text = file_path_obj.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise SelectionHandoffError(f"cannot read affected file {norm}: {exc}") from exc
    lines = text.splitlines()
    if end_line > len(lines):
        raise SelectionHandoffError(
            f"line range out of bounds for {norm}: {end_line} > {len(lines)}"
        )
    excerpt_lines = lines[start_line - 1 : end_line]
    content = "\n".join(excerpt_lines)
    return content, excerpt_lines


def _iter_repo_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for filename in sorted(filenames):
            file_path = Path(dirpath) / filename
            yield file_path


def compute_content_manifest_digest(repo_root: Path) -> str:
    """Compute an immutable content manifest digest for a repository snapshot.

    The digest covers the sorted relative paths and per-file SHA-256
    content digests. Git metadata is excluded.
    """
    root = Path(repo_root)
    entries: List[Tuple[str, str]] = []
    for file_path in _iter_repo_files(root):
        try:
            rel = file_path.relative_to(root).as_posix()
            data = file_path.read_bytes()
        except OSError:
            continue
        entries.append((rel, hashlib.sha256(data).hexdigest()))
    entries.sort()
    digest = hashlib.sha256()
    for rel, file_digest in entries:
        digest.update(rel.encode("utf-8"))
        digest.update(b"\x00")
        digest.update(file_digest.encode("ascii"))
        digest.update(b"\x00")
    return digest.hexdigest()


def resolve_repository_revision(repo_root: Path) -> Tuple[Optional[str], Optional[str]]:
    """Resolve (commit_sha, content_manifest_digest) for a repository.

    Commit SHA is used when Git metadata is available. Repositories
    without Git require an immutable content manifest digest.
    """
    repo_root = Path(repo_root)
    sha: Optional[str] = None
    try:
        from forge.repository.acquisition import run_git_command

        result = run_git_command(["rev-parse", "HEAD"], cwd=repo_root, timeout_seconds=10)
        if result.returncode == 0:
            candidate = result.stdout.strip()
            if re.fullmatch(r"[0-9a-fA-F]{40}", candidate):
                sha = candidate.lower()
    except Exception:
        sha = None
    if sha is not None:
        return sha, compute_content_manifest_digest(repo_root)
    if not repo_root.is_dir():
        raise SelectionHandoffError(f"repository path does not exist: {repo_root}")
    return None, compute_content_manifest_digest(repo_root)


def persist_selected_finding(
    store: Any,
    candidate: CandidateFinding,
    repo_path: Optional[str] = None,
    repo_revision: Optional[str] = None,
    workspace_path: Optional[Path] = None,
    provider_provenance: str = "forge:system",
    selection_index: Optional[int] = None,
) -> Dict[str, Any]:
    """Persist the selected finding with verified evidence via the store.

    The run target is the repository identity (not the affected file).
    The repository revision is persisted as part of the typed selection
    handoff. SOURCE_EXCERPT evidence content is independently verified
    against the current file content.
    """
    from forge.analysis.evidence import create_evidence
    from forge.schemas import EvidenceType

    if repo_path is None:
        raise SelectionHandoffError(
            "repo_path is required to persist a selection handoff"
        )
    if candidate.classification not in HANDOFF_CLASSIFICATIONS:
        raise SelectionHandoffError(
            f"finding {candidate.finding_id} cannot be handed off: "
            f"classification {candidate.classification!r} is not selectable"
        )
    base_root = Path(workspace_path) if workspace_path is not None else Path(repo_path)
    # Independently verify the source excerpt against disk content.
    excerpt_content, excerpt_lines = verify_source_excerpt(
        base_root,
        candidate.affected_file,
        candidate.start_line,
        candidate.end_line,
    )
    repo_sha, manifest_digest = resolve_repository_revision(base_root)
    if repo_revision is None:
        repo_revision = repo_sha if repo_sha is not None else manifest_digest
    elif repo_sha is not None and repo_revision != repo_sha:
        raise SelectionHandoffError(
            f"repository revision mismatch: handoff revision {repo_revision} != current {repo_sha}"
        )
    original_path = str(repo_path)
    run_id = store.create_run(target=original_path)
    finding = store.create_finding(
        run_id=run_id,
        title=candidate.title,
        description=candidate.description,
        severity=candidate.severity,
        confidence=candidate.confidence,
        affected_files=[candidate.affected_file],
        limitations=candidate.limitations,
    )
    evidence = create_evidence(
        run_id=run_id,
        evidence_type=EvidenceType.SOURCE_EXCERPT,
        description=f"Verified source excerpt for selected finding {candidate.finding_id}",
        content=excerpt_content,
        finding_id=finding.finding_id,
        file_path=candidate.affected_file,
        start_line=candidate.start_line,
        end_line=candidate.end_line,
        details={
            "excerpt_lines": excerpt_lines,
            "excerpt_byte_length": len(excerpt_content.encode("utf-8")),
            "excerpt_sha256": hashlib.sha256(excerpt_content.encode("utf-8")).hexdigest(),
        },
        provenance=provider_provenance,
    )
    store.attach_evidence(evidence)
    handoff = SelectionHandoff(
        schema_version=HANDOFF_SCHEMA_VERSION,
        repository_identity=RepositoryIdentity(
            target_path=str(Path(repo_path).resolve()),
            resolved_commit_sha=repo_sha,
            content_manifest_digest=manifest_digest,
        ),
        original_repository_path=original_path,
        repository_revision=repo_revision,
        finding_id=finding.finding_id,
        finding_title=candidate.title,
        finding_classification=candidate.classification,
        affected_files=[candidate.affected_file],
        source_locations=[
            SelectionSourceLocation(
                file_path=candidate.affected_file,
                start_line=candidate.start_line,
                end_line=candidate.end_line,
            )
        ],
        evidence_ids=[evidence.evidence_id],
        provider_provenance=provider_provenance,
        selection_timestamp=datetime.now(timezone.utc),
        run_id=run_id,
        selection_index=selection_index,
    )
    store.finish_run(
        run_id,
        status="completed",
        summary={"selection_handoff": handoff.model_dump(mode="json")},
    )
    return {
        "run_id": run_id,
        "finding_id": finding.finding_id,
        "evidence_ids": [evidence.evidence_id],
        "repository_revision": repo_revision,
        "selection_handoff": handoff.model_dump(mode="json"),
    }


def load_selection_handoff(store: Any, run_id: str) -> SelectionHandoff:
    """Load a persisted typed selection handoff by run ID."""
    summary = store.get_run_summary_dict(run_id)
    payload = (summary or {}).get("selection_handoff")
    if not payload:
        raise SelectionHandoffError(f"no selection handoff persisted for run {run_id}")
    return SelectionHandoff.model_validate(payload)


def verify_selection_handoff(
    store: Any,
    handoff: SelectionHandoff,
    repo_root: Optional[Path] = None,
) -> None:
    """Reject stale, altered, missing or inconsistent handoff evidence.

    Validates that the run, finding, evidence records and source excerpt
    still exist in the store and match the current repository snapshot.
    """
    run = store.get_run(handoff.run_id)
    if run is None:
        raise SelectionHandoffError(f"run {handoff.run_id} not found")
    if run.target != handoff.original_repository_path:
        raise SelectionHandoffError(
            f"run target mismatch: {run.target} != {handoff.original_repository_path}"
        )
    finding = store.get_finding(handoff.finding_id)
    if finding is None:
        raise SelectionHandoffError(f"finding {handoff.finding_id} not found")
    if finding.run_id != handoff.run_id:
        raise SelectionHandoffError("finding run_id mismatch")
    for evidence_id in handoff.evidence_ids:
        evidence = store.get_evidence(evidence_id)
        if evidence is None:
            raise SelectionHandoffError(f"evidence {evidence_id} not found")
        if evidence.run_id != handoff.run_id:
            raise SelectionHandoffError(f"evidence {evidence_id} run mismatch")
        if evidence.finding_id not in (None, handoff.finding_id):
            raise SelectionHandoffError(f"evidence {evidence_id} linked to another finding")
        if evidence.provenance != handoff.provider_provenance:
            raise SelectionHandoffError(f"evidence {evidence_id} provenance mismatch")
    for location in handoff.source_locations:
        content, _lines = verify_source_excerpt(
            repo_root if repo_root is not None else Path(handoff.original_repository_path),
            location.file_path,
            location.start_line,
            location.end_line,
        )
        excerpt_evidence = [
            store.get_evidence(eid)
            for eid in handoff.evidence_ids
        ]
        matched = False
        for evidence in excerpt_evidence:
            if (
                evidence is not None
                and evidence.evidence_type.value == "source_excerpt"
                and evidence.file_path == location.file_path
                and evidence.start_line == location.start_line
                and evidence.end_line == location.end_line
                and evidence.content == content
            ):
                matched = True
                break
        if not matched:
            raise SelectionHandoffError(
                f"source excerpt evidence missing or altered for {location.file_path}"
            )
    if repo_root is not None:
        current_sha, current_digest = resolve_repository_revision(Path(repo_root))
        current_revision = current_sha if current_sha is not None else current_digest
        if handoff.repository_revision is None or current_revision != handoff.repository_revision:
            raise SelectionHandoffError(
                "repository revision mismatch: handoff "
                f"{handoff.repository_revision} != current {current_revision}"
            )
        if (
            handoff.repository_identity.content_manifest_digest is None
            or handoff.repository_identity.content_manifest_digest != current_digest
        ):
            raise SelectionHandoffError("repository content snapshot mismatch")
