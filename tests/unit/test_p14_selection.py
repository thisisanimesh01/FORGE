"""Unit tests for Phase 14 selection workflow helpers (P14-M3)."""

from pathlib import Path

from forge.schemas import FindingConfidence, FindingSeverity
from forge.workflow.p14_selection import (
    CandidateFinding,
    dedupe_candidates,
    prioritize_findings,
    select_finding_interactively,
    survey_repository_coverage,
)


class FakeInput:
    def __init__(self, lines):
        self.lines = list(lines)
        self.index = 0

    def readline(self):
        if self.index < len(self.lines):
            line = self.lines[self.index]
            self.index += 1
            return line
        return ""


def test_coverage_reconciles_total(capsys):
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "ok.py").write_text("x = 1\n", encoding="utf-8")
        (root / "readme.md").write_text("hi\n", encoding="utf-8")
        (root / "venv").mkdir()
        (root / "venv" / "bad.py").write_text("x\n", encoding="utf-8")
        (root / "big.py").write_text("x = 1\n" * 200000, encoding="utf-8")
        report = survey_repository_coverage(root)
        assert report.total > 0
        assert sum(report.counts.values()) == report.total
        assert report.total == len(report.entries)
        categories = {e.category for e in report.entries}
        assert categories <= {"analyzed", "excluded", "unsupported", "skipped", "failed"}
        for entry in report.entries:
            assert entry.category in report.counts


def test_dedupe_removes_same_file_overlapping_same_category():
    def cand(fid, start, end, category="logic_error"):
        return CandidateFinding(
            finding_id=fid,
            title=f"t{fid}",
            description="d",
            severity=FindingSeverity.MEDIUM,
            confidence=FindingConfidence.MEDIUM,
            affected_file="a.py",
            start_line=start,
            end_line=end,
            defect_category=category,
            classification="suspected",
            source="static",
        )

    a = cand("a", 1, 5)
    b = cand("b", 2, 3)
    c = cand("c", 10, 12, category="syntax_error")
    out = dedupe_candidates([a, b, c])
    assert [x.finding_id for x in out] == ["b", "c"]


def test_prioritize_is_deterministic():
    def cand(fid, sev, cls):
        return CandidateFinding(
            finding_id=fid,
            title=f"t{fid}",
            description="d",
            severity=sev,
            confidence=FindingConfidence.MEDIUM,
            affected_file="a.py",
            start_line=1,
            end_line=1,
            defect_category="x",
            classification=cls,
            source="static",
        )

    items = [
        cand("low", FindingSeverity.LOW, "suspected"),
        cand("crit", FindingSeverity.CRITICAL, "confirmed"),
        cand("rej", FindingSeverity.CRITICAL, "rejected"),
    ]
    ordered = prioritize_findings(items)
    assert [x.finding_id for x in ordered] == ["crit", "low", "rej"]


def test_select_invalid_then_valid():
    entries = [{"number": 1, "title": "t"}]
    fake = FakeInput(["abc", "0", "5", "1"])
    result = select_finding_interactively(entries, input_stream=fake)
    assert result == 0


def test_select_empty_input_cancels():
    entries = [{"number": 1, "title": "t"}]
    fake = FakeInput([""])
    assert select_finding_interactively(entries, input_stream=fake) is None


def test_select_no_entries_returns_none():
    assert select_finding_interactively([], input_stream=FakeInput([])) is None


def test_select_out_of_range_message(capsys):
    entries = [{"number": 1, "title": "t"}]
    fake = FakeInput(["99"])
    assert select_finding_interactively(entries, input_stream=fake) is None
    out = capsys.readouterr().out
    assert "Invalid selection" in out
