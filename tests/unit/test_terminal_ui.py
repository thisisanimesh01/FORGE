"""Tests for centralized FORGE terminal UI, sanitization, and edge-case UX."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.ui import (
    ForgeTerminalUI,
    safe_rich_text,
    sanitize_terminal_text,
    strip_terminal_controls,
)

runner = CliRunner()
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_sanitize_strips_ansi_osc8_and_redacts_secrets():
    evil = (
        "\x1b[31mRED\x1b[0m "
        "\x1b]8;;https://evil.example\x07ClickHere\x1b]8;;\x07 "
        "token=ghp_abcdefghijklmnopqrstuvwxyz123456 "
        "[bold red]markup[/bold red]"
    )
    cleaned = sanitize_terminal_text(evil)
    assert "\x1b" not in cleaned
    assert "https://evil.example" not in cleaned
    assert "ClickHere" in cleaned
    assert "ghp_abcdefghijklmnopqrstuvwxyz123456" not in cleaned
    assert "RED" in cleaned

    escaped = safe_rich_text("[bold red]markup[/bold red]")
    assert "\\[bold red]" in escaped


def test_no_color_and_dumb_term_emit_no_ansi(monkeypatch):
    monkeypatch.setenv("NO_COLOR", "1")
    buf = io.StringIO()
    ui = ForgeTerminalUI(stream=buf, force_plain=False)
    ui.render_header(
        version="0.1.0b1",
        target="/tmp/repo",
        branch="main",
        commit="abcdef123456",
        mode="static-only",
        provider_label=None,
        docker_status="available",
    )
    ui.emit_stage(1, 5, "Acquiring and indexing repository...")
    ui.render_findings_list(
        [
            {
                "number": 1,
                "severity": "high",
                "confidence": "high",
                "evidence_classification": "confirmed",
                "source_location": "app.py:1-2",
                "title": "SyntaxError in app.py",
            }
        ]
    )
    ui.render_patch_preview("--- a/app.py\n+++ b/app.py\n-bad(\n+bad()\n", ["app.py"])
    out = buf.getvalue()
    assert not _ANSI_RE.search(out)
    assert "FORGE v0.1.0b1" in out
    assert "Prioritized findings (1):" in out


def test_narrow_terminal_renders_cleanly(monkeypatch):
    import os
    from rich.console import Console

    monkeypatch.setattr("shutil.get_terminal_size", lambda fallback=(80, 24): os.terminal_size((48, 24)))
    buf = io.StringIO()
    ui = ForgeTerminalUI(stream=buf, force_plain=True)
    ui.console = Console(file=buf, width=48, no_color=True, soft_wrap=True)
    ui.is_narrow = (ui.console.width or 80) < 80
    assert ui.is_narrow is True
    ui.render_header(
        version="0.1.0b1",
        target="/tmp/very_long_repository_path_for_narrow_terminal",
        branch="main",
        commit="1234567890ab",
        mode="model-backed",
        provider_label="ollama:qwen2.5:3b",
        docker_status="available",
    )
    ui.render_summary(
        "FORGE Summary (run_1) — overall=ANALYSIS_COMPLETED",
        overall_status="ANALYSIS_COMPLETED",
        stage_durations={"acquire": 0.12, "discover": 1.25},
    )
    out = buf.getvalue()
    assert "FORGE v0.1.0b1" in out
    assert "Stage durations: acquire=0.12s, discover=1.25s" in out


def test_untrusted_repo_markup_and_ansi_are_escaped_in_cli(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge.db"))
    repo = tmp_path / "evil_[red]repo[/red]"
    _write(repo / "mod.py", "def ok():\n    return 1\n")

    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm"])
    assert res.exit_code == 0, res.output
    assert "\x1b" not in res.output
    assert "FORGE v" in res.output


def test_json_output_stays_pure_with_ui_enabled(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge.db"))
    repo = tmp_path / "json_repo"
    _write(repo / "broken.py", "def broken(:\n    pass\n")

    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--json"], input="1\n")
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.stdout)
    assert parsed["completed"] is True
    assert "FORGE v" not in res.stdout


def test_malformed_model_output_rejected_without_fabricating_findings(tmp_path, monkeypatch):
    from forge.llm.fake import FakeLLMProvider
    from forge.llm.models import LLMResponse

    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "forge.db"))
    repo = tmp_path / "malformed_repo"
    _write(repo / "ok.py", "def ok():\n    return 1\n")

    bad_provider = FakeLLMProvider(
        response_generator=lambda _req: LLMResponse(
            content="not valid json {{{",
            finish_reason="stop",
            prompt_tokens=5,
            completion_tokens=5,
            total_tokens=10,
            model="forge-fake",
        )
    )
    monkeypatch.setattr("forge.llm.factory.get_provider", lambda provider_name=None, model=None: bad_provider)

    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code != 0
    data = json.loads(res.stdout)
    assert data["completed"] is False
    assert data["findings"] == []
    assert data["model_invocation"]["contract_valid"] is False


def test_strip_terminal_controls_removes_c1_and_esc():
    assert strip_terminal_controls("hello\x9b31mworld\x1b[0m!") == "hello31mworld!"


def test_contradictory_missing_file_claim_and_doc_syntax_rejected(tmp_path):
    from forge.llm.model_output_contract import ground_model_findings, parse_model_analysis_output

    _write(tmp_path / "README.rst", "pytest\n======\n:target: https://example.com\n")
    _write(tmp_path / "app.py", "def ok():\n    return 1\n")
    payload = {
        "execution": "genuine",
        "findings": [
            {
                "title": "Missing README file",
                "description": "The repository does not contain a README file.",
                "affected_file": "README.rst",
                "start_line": 1,
                "end_line": 1,
                "severity": "critical",
                "confidence": "confirmed",
                "defect_category": "documentation",
            },
            {
                "title": "Syntax error in README",
                "description": "Bad syntax",
                "affected_file": "README.rst",
                "start_line": 1,
                "end_line": 1,
                "severity": "high",
                "confidence": "confirmed",
                "defect_category": "syntax_error",
            },
            {
                "title": "Possible logic issue",
                "description": "Check return value",
                "affected_file": "app.py",
                "start_line": 1,
                "end_line": 2,
                "severity": "medium",
                "confidence": "confirmed",
                "defect_category": "logic_error",
            },
        ],
    }
    contract, err = parse_model_analysis_output(json.dumps(payload))
    assert contract is not None and err is None
    grounded, rejected = ground_model_findings(contract, tmp_path)
    assert len(rejected) == 2
    assert len(grounded) == 1
    assert grounded[0].affected_file == "app.py"
    assert grounded[0].confidence == "high"  # capped from unsupported 'confirmed'


def test_confirmed_defect_ranks_ahead_of_speculative_critical_finding():
    from forge.schemas import FindingConfidence, FindingSeverity
    from forge.workflow.p14_selection import CandidateFinding, prioritize_findings

    speculative = CandidateFinding(
        finding_id="find_model_app.py:1",
        title="Speculative critical",
        description="Maybe bad",
        severity=FindingSeverity.CRITICAL,
        confidence=FindingConfidence.HIGH,
        affected_file="app.py",
        start_line=1,
        end_line=2,
        defect_category="logic_error",
        classification="suspected",
        source="model",
    )
    confirmed = CandidateFinding(
        finding_id="find_syntax_broken.py:1",
        title="SyntaxError in broken.py",
        description="Confirmed syntax error",
        severity=FindingSeverity.MEDIUM,
        confidence=FindingConfidence.MEDIUM,
        affected_file="broken.py",
        start_line=1,
        end_line=1,
        defect_category="syntax_error",
        classification="confirmed",
        source="static",
    )
    ordered = prioritize_findings([speculative, confirmed])
    assert [c.finding_id for c in ordered] == ["find_syntax_broken.py:1", "find_model_app.py:1"]


def test_non_python_file_never_runs_py_compile_reproduction(tmp_path):
    from datetime import datetime, timezone
    from forge.workflow.p14_selection import (
        RepositoryIdentity,
        SelectionHandoff,
        SelectionSourceLocation,
    )
    from forge.workflow.p15_reproduction import P15PlanBuilder

    _write(tmp_path / "README.rst", "Header\n:target: https://example.com\n")
    handoff = SelectionHandoff(
        repository_identity=RepositoryIdentity(target_path=str(tmp_path)),
        original_repository_path=str(tmp_path),
        repository_revision="deadbeef",
        finding_id="find_readme",
        finding_title="Missing README file",
        finding_classification="suspected",
        affected_files=["README.rst"],
        source_locations=[SelectionSourceLocation(file_path="README.rst", start_line=1, end_line=1)],
        evidence_ids=["evi_1"],
        provider_provenance="forge:system",
        selection_timestamp=datetime.now(timezone.utc),
        run_id="run_test_nonpy",
    )
    plans = P15PlanBuilder(workspace_root=tmp_path).build(handoff)
    assert plans == []


def test_summary_panel_and_findings_table_wrap_without_clipping(monkeypatch):
    import os
    from rich.console import Console

    monkeypatch.setattr("shutil.get_terminal_size", lambda fallback=(80, 24): os.terminal_size((100, 24)))
    buf = io.StringIO()
    ui = ForgeTerminalUI(stream=buf, force_plain=False)
    ui.console = Console(file=buf, force_terminal=True, width=100, no_color=True, soft_wrap=True)
    ui.is_tty = True
    ui.is_narrow = False

    long_path = "src/very/long/nested/package/module_name_that_should_wrap_cleanly.py:120-145"
    ui.render_findings_list(
        [
            {
                "number": 1,
                "severity": "medium",
                "confidence": "medium",
                "evidence_classification": "confirmed",
                "source_location": long_path,
                "title": "SyntaxError in deeply nested module with a long descriptive title",
            }
        ]
    )
    long_cmd = "Resume command: forge p15-resume run_1234567890ab --workspace /Users/example/very/long/repository/path"
    ui.render_summary(long_cmd, overall_status="INCOMPLETE")
    out = buf.getvalue()
    assert "..." not in out
    clean_out = re.sub(r"\x1b\[[0-9;]*m", "", out)
    loc_col = "".join(
        ln.split("│")[5].strip()
        for ln in clean_out.splitlines()
        if ln.count("│") >= 6
    )
    assert long_path in loc_col
    assert "run_1234567890ab" in clean_out
    assert "/Users/example/very/long/repository/path" in clean_out
