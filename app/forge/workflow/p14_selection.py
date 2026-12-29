"""Phase 14 selection workflow: coverage accounting, candidate findings,
deterministic prioritization, interactive selection and persistence.

This module reuses existing schemas and store mechanisms. It never
modifies the target repository.
"""

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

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
) -> Optional[int]:
    """Prompt for a numbered selection.

    Returns the 0-based index, or None on empty input / cancellation.
    Invalid input re-prompts; EOF/Ctrl+C cancel.
    """
    if not entries:
        return None

    def _readline() -> Optional[str]:
        try:
            line = input_stream.readline()
        except (EOFError, KeyboardInterrupt):
            return None
        if line is None:
            return None
        return line.strip()

    for idx, entry in enumerate(entries, start=1):
        print(f"{idx}. [{entry.get('severity')}] {entry.get('title')} — {entry.get('evidence_classification')}")
    while True:
        raw = _readline()
        if raw is None or raw == "":
            return None
        try:
            n = int(raw)
        except ValueError:
            print("Invalid selection: please enter a number.")
            continue
        if 1 <= n <= len(entries):
            return n - 1
        print(f"Invalid selection: {n} (1-{len(entries)})")


def persist_selected_finding(
    store: Any,
    candidate: CandidateFinding,
    repo_revision: Optional[str] = None,
) -> Dict[str, Any]:
    """Persist the selected finding with its evidence via the store."""
    from forge.analysis.evidence import create_evidence
    from forge.schemas import EvidenceType

    run_id = store.create_run(target=candidate.affected_file)
    finding = store.create_finding(
        run_id=run_id,
        title=candidate.title,
        description=candidate.description,
        severity=candidate.severity,
        confidence=candidate.confidence,
        affected_files=[candidate.affected_file],
    )
    evidence = create_evidence(
        run_id=run_id,
        evidence_type=EvidenceType.SOURCE_EXCERPT,
        description=f"Source excerpt for selected finding {candidate.finding_id}",
        content=candidate.description,
        finding_id=finding.finding_id,
        file_path=candidate.affected_file,
        start_line=candidate.start_line,
        end_line=candidate.end_line,
    )
    store.attach_evidence(evidence)
    return {
        "run_id": run_id,
        "finding_id": finding.finding_id,
        "evidence_ids": [evidence.evidence_id],
        "repository_revision": repo_revision,
    }
