"""Centralized Rich/Typer terminal presentation for FORGE.

All presentation logic lives here, strictly separated from verification,
repair, and authorization semantics. Untrusted repository text and model
outputs are sanitized (secrets redacted, ANSI/OSC control sequences and
terminal hyperlinks stripped, Rich markup escaped) before rendering.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
from contextlib import contextmanager
from typing import Any, Dict, Iterator, List, Optional, Sequence, TextIO

from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from forge.config import redact_secrets

# Matches OSC sequences (including OSC 8 hyperlinks) terminated by BEL or ST.
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
# Matches ANSI CSI sequences.
_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
# Matches remaining 2-byte ESC sequences.
_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")
# Matches C0/C1 control characters except newline (\n) and tab (\t).
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def strip_terminal_controls(text: str) -> str:
    """Remove ANSI escape sequences, OSC hyperlinks, and control characters."""
    cleaned = _OSC_RE.sub("", text)
    cleaned = _CSI_RE.sub("", cleaned)
    cleaned = _ESC_RE.sub("", cleaned)
    cleaned = _CTRL_RE.sub("", cleaned)
    return cleaned


def sanitize_terminal_text(value: Any, *, single_line: bool = False) -> str:
    """Redact secrets and strip terminal control/hyperlink sequences."""
    raw = "" if value is None else str(value)
    redacted = redact_secrets(raw)
    cleaned = strip_terminal_controls(redacted)
    if single_line:
        cleaned = cleaned.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned


def safe_rich_text(value: Any, *, single_line: bool = False) -> str:
    """Sanitize untrusted text and escape Rich markup tags."""
    return rich_escape(sanitize_terminal_text(value, single_line=single_line))


def _is_no_color() -> bool:
    val = os.environ.get("NO_COLOR", "")
    return bool(val)


def _is_dumb_term() -> bool:
    return os.environ.get("TERM", "").strip().lower() == "dumb"


def create_console(
    *,
    stream: Optional[TextIO] = None,
    force_plain: bool = False,
) -> Console:
    """Create an environment-aware Rich Console.

    Respects NO_COLOR, TERM=dumb, redirected/non-TTY output, and narrow
    terminals without emitting flicker or ANSI escapes in plain mode.
    """
    target_stream = stream if stream is not None else sys.stdout
    no_color = force_plain or _is_no_color() or _is_dumb_term()
    width: Optional[int] = None
    if not force_plain and getattr(target_stream, "isatty", lambda: False)():
        try:
            cols = shutil.get_terminal_size(fallback=(80, 24)).columns
            if cols > 0:
                width = cols
        except Exception:
            width = 80
    return Console(
        file=target_stream,
        no_color=no_color,
        highlight=False,
        soft_wrap=True,
        width=width,
        force_terminal=False if force_plain else None,
    )


def _severity_style(severity: str) -> str:
    sev = severity.lower()
    if sev == "critical":
        return "bold red"
    if sev == "high":
        return "red"
    if sev == "medium":
        return "yellow"
    if sev == "low":
        return "cyan"
    return "dim"


def _evidence_style(evidence: str) -> str:
    ev = evidence.lower()
    if ev == "confirmed":
        return "bold green"
    if ev == "suspected":
        return "yellow"
    if ev == "blocked":
        return "bold red"
    if ev == "rejected":
        return "dim red"
    return "dim"


def _status_style(status: str) -> str:
    st = status.upper()
    if st in {"VERIFIED", "VERIFIED_FIXED", "COMPLETED", "HANDOFF_READY", "ELIGIBLE_FOR_PREPARATION"}:
        return "bold green"
    if st in {"VERIFIED_DEGRADED", "DEGRADED", "SUSPECTED", "INCOMPLETE"}:
        return "yellow"
    if st in {"FAILED", "REJECTED", "BLOCKED", "ERROR", "TIMEOUT"}:
        return "bold red"
    return "cyan"


class ForgeTerminalUI:
    """Centralized, minimal terminal renderer for FORGE."""

    def __init__(
        self,
        *,
        stream: Optional[TextIO] = None,
        json_output: bool = False,
        force_plain: bool = False,
    ) -> None:
        self.json_output = json_output
        self.console = create_console(stream=stream, force_plain=force_plain)
        self.is_tty = bool(self.console.is_terminal) and not _is_dumb_term() and not force_plain
        self.use_color = self.is_tty and not _is_no_color()
        self.is_narrow = (self.console.width or 80) < 80

    def print_plain(self, text: str) -> None:
        """Print sanitized plain text (no-op in --json mode)."""
        if self.json_output:
            return
        self.console.print(safe_rich_text(text))

    def render_header(
        self,
        *,
        version: str,
        target: str,
        branch: Optional[str] = None,
        commit: Optional[str] = None,
        mode: str = "static-only",
        provider_label: Optional[str] = None,
        docker_status: Optional[str] = None,
    ) -> None:
        """Render a compact FORGE header and repository/environment summary."""
        if self.json_output:
            return
        ver_s = sanitize_terminal_text(version, single_line=True)
        target_s = sanitize_terminal_text(target, single_line=True)
        branch_s = sanitize_terminal_text(branch or "unknown", single_line=True)
        commit_s = sanitize_terminal_text((commit or "")[:12] or "unknown", single_line=True)
        mode_s = sanitize_terminal_text(mode, single_line=True)
        prov_s = sanitize_terminal_text(provider_label, single_line=True) if provider_label else "none"
        docker_s = sanitize_terminal_text(docker_status, single_line=True) if docker_status else "not checked"

        if self.is_tty and not self.is_narrow:
            header = Text()
            header.append(f"FORGE v{ver_s}", style="bold cyan")
            header.append(" — Supervised Engineering CLI", style="dim")
            self.console.print(header)
            self.console.print(
                f"[dim]Target:[/dim] {rich_escape(target_s)}  "
                f"[dim]Branch:[/dim] {rich_escape(branch_s)} ({rich_escape(commit_s)})"
            )
            self.console.print(
                f"[dim]Mode:[/dim] {rich_escape(mode_s)}  "
                f"[dim]Provider:[/dim] {rich_escape(prov_s)}  "
                f"[dim]Sandbox:[/dim] {rich_escape(docker_s)}"
            )
        else:
            self.console.print(f"FORGE v{ver_s} | target={rich_escape(target_s)}")
            self.console.print(
                f"env: branch={rich_escape(branch_s)} ({rich_escape(commit_s)}) | "
                f"mode={rich_escape(mode_s)} | provider={rich_escape(prov_s)} | sandbox={rich_escape(docker_s)}"
            )

    def emit_stage(self, step: int, total: int, message: str) -> None:
        """Emit a single-line stage progress update (no-op in --json mode)."""
        if self.json_output:
            return
        msg_s = sanitize_terminal_text(message, single_line=True)
        if self.use_color:
            self.console.print(f"[cyan]\\[{step}/{total}][/cyan] {rich_escape(msg_s)}")
        else:
            self.console.print(f"[{step}/{total}] {rich_escape(msg_s)}")

    @contextmanager
    def stage_spinner(self, message: str) -> Iterator[None]:
        """Show a subtle spinner only on an interactive color TTY; no-op otherwise."""
        if self.json_output or not self.is_tty or not self.use_color:
            yield
            return
        msg_s = safe_rich_text(message, single_line=True)
        with self.console.status(msg_s, spinner="dots"):
            yield

    def render_findings_list(self, entries: Sequence[Dict[str, Any]]) -> None:
        """Render prioritized findings as a Rich table on TTY or accessible plain text."""
        if self.json_output or not entries:
            return

        if not self.is_tty or self.is_narrow:
            self.console.print(f"Prioritized findings ({len(entries)}):")
            for idx, entry in enumerate(entries, start=1):
                sev = sanitize_terminal_text(entry.get("severity") or "unknown", single_line=True)
                conf = sanitize_terminal_text(entry.get("confidence") or "unknown", single_line=True)
                title = sanitize_terminal_text(entry.get("title") or "Untitled finding", single_line=True)
                ev = sanitize_terminal_text(entry.get("evidence_classification") or "unknown", single_line=True)
                loc = sanitize_terminal_text(entry.get("source_location") or "", single_line=True)
                loc_part = f" ({loc})" if loc else ""
                if self.use_color:
                    line = Text()
                    line.append(f"  {idx}. [")
                    line.append(sev, style=_severity_style(sev))
                    line.append(f" | confidence: {conf}] {title}{loc_part} — ")
                    line.append(ev, style=_evidence_style(ev))
                    self.console.print(line)
                else:
                    self.console.print(
                        rich_escape(f"  {idx}. [{sev} | confidence: {conf}] {title}{loc_part} — {ev}")
                    )
            return

        table = Table(
            title=f"Prioritized findings ({len(entries)})",
            show_header=True,
            header_style="bold",
            expand=True,
        )
        table.add_column("#", style="bold cyan", width=3, justify="right", no_wrap=True)
        table.add_column("Severity", min_width=8, no_wrap=True)
        table.add_column("Conf.", min_width=8, no_wrap=True)
        table.add_column("Evidence", min_width=9, no_wrap=True)
        table.add_column("Location", style="dim", overflow="fold", ratio=2)
        table.add_column("Title", overflow="fold", ratio=3)

        for idx, entry in enumerate(entries, start=1):
            sev = sanitize_terminal_text(entry.get("severity") or "unknown", single_line=True)
            conf = sanitize_terminal_text(entry.get("confidence") or "unknown", single_line=True)
            ev = sanitize_terminal_text(entry.get("evidence_classification") or "unknown", single_line=True)
            loc = sanitize_terminal_text(entry.get("source_location") or "-", single_line=True)
            title = sanitize_terminal_text(entry.get("title") or "Untitled finding", single_line=True)
            table.add_row(
                str(idx),
                Text(sev, style=_severity_style(sev)),
                conf,
                Text(ev, style=_evidence_style(ev)),
                loc,
                title,
            )
        self.console.print(table)

    def render_patch_preview(
        self,
        diff_text: str,
        affected_files: Sequence[str],
        *,
        max_lines: int = 35,
    ) -> None:
        """Render a readable, sanitized (and syntax-highlighted on TTY) patch preview."""
        if self.json_output:
            return
        files_s = ", ".join(sanitize_terminal_text(f, single_line=True) for f in affected_files) or "unknown"
        self.console.print(f"Source changes ({rich_escape(files_s)}):")
        clean_diff = sanitize_terminal_text(diff_text).strip()
        if not clean_diff:
            self.console.print("  (empty diff)")
            return
        lines = clean_diff.splitlines()
        truncated = lines[:max_lines]
        preview = "\n".join(truncated)
        if self.use_color:
            self.console.print(Syntax(preview, "diff", theme="ansi_dark", word_wrap=True))
        else:
            for ln in truncated:
                self.console.print(rich_escape(f"  {ln}"))
        if len(lines) > max_lines:
            self.console.print(f"  ... ({len(lines) - max_lines} more lines)")

    def render_before_after_results(self, ba: Any, *, patch_digest: str = "") -> None:
        """Render actual before-and-after regression test results."""
        if self.json_output or ba is None:
            return
        base = getattr(ba, "baseline_failure_evidence", None) if not isinstance(ba, dict) else ba.get("baseline_failure_evidence")
        patched = getattr(ba, "patched_passing_evidence", None) if not isinstance(ba, dict) else ba.get("patched_passing_evidence")
        reg_class = getattr(ba, "regression_classification", None) if not isinstance(ba, dict) else ba.get("regression_classification")

        self.console.print("Regression test results:")
        for label, pad, rec in (("Baseline", " ", base), ("Patched", "  ", patched)):
            if rec is None:
                continue
            if isinstance(rec, dict):
                outcome = rec.get("outcome", "unknown")
                passed = rec.get("tests_passed", 0)
                failed = rec.get("tests_failed", 0)
                errored = rec.get("tests_errored", 0)
            else:
                outcome = getattr(rec, "outcome", "unknown")
                passed = getattr(rec, "tests_passed", 0)
                failed = getattr(rec, "tests_failed", 0)
                errored = getattr(rec, "tests_errored", 0)
            out_s = sanitize_terminal_text(outcome, single_line=True)
            self.console.print(
                f"  {label}:{pad}{rich_escape(out_s)} (passed={passed}, failed={failed}, errored={errored})"
            )
        if reg_class:
            self.console.print(
                f"  Regression check: {safe_rich_text(reg_class, single_line=True)}"
            )
        if patch_digest:
            self.console.print(f"  Patch digest: {safe_rich_text(patch_digest[:12], single_line=True)}")

    def render_contribution_review(
        self,
        *,
        dossier: Any,
        c_plan: Any,
        dry_run: bool = False,
    ) -> None:
        """Render the concise in-session contribution policy & authorization review."""
        if self.json_output:
            return
        self.console.print("")
        if self.is_tty:
            self.console.rule("Contribution Review", style="cyan")
        else:
            self.console.print("=== Contribution Review ===")

        patch = getattr(dossier, "candidate_patch", None)
        affected = getattr(patch, "affected_files", []) if patch is not None else []
        diff_text = (getattr(patch, "unified_diff", "") or "") if patch is not None else ""
        self.render_patch_preview(diff_text, affected)

        ba = getattr(dossier, "before_and_after_results", None)
        self.render_before_after_results(ba, patch_digest=getattr(dossier, "patch_digest", "") or "")

        upstream_full = sanitize_terminal_text(getattr(c_plan, "upstream_full_name", "unknown"), single_line=True)
        target_branch = sanitize_terminal_text(getattr(c_plan, "target_branch", "main"), single_line=True)
        pr_title = sanitize_terminal_text(getattr(c_plan, "proposed_pr_title", "N/A"), single_line=True)
        plan_digest = sanitize_terminal_text(getattr(c_plan, "plan_digest", "") or "", single_line=True)
        expected_ops = [
            sanitize_terminal_text(op, single_line=True)
            for op in (getattr(c_plan, "expected_operations", None) or [])
        ]
        dco_req = bool(getattr(c_plan, "dco_required", False))
        cla_req = bool(getattr(c_plan, "cla_required", False))
        issue_first_req = bool(getattr(c_plan, "issue_first_required", False))
        policy_conds = [
            sanitize_terminal_text(c, single_line=True)
            for c in (getattr(c_plan, "policy_conditions", None) or [])
        ]

        self.console.print(f"Target repository & branch: {rich_escape(upstream_full)} ({rich_escape(target_branch)})")
        self.console.print(f"Proposed PR title: {rich_escape(pr_title)}")
        if plan_digest:
            self.console.print(f"Plan digest: {rich_escape(plan_digest)}")
        if expected_ops:
            self.console.print(f"Required permissions/operations: {rich_escape(', '.join(expected_ops))}")
        conds: List[str] = []
        if dco_req:
            conds.append("DCO sign-off required")
        if cla_req:
            conds.append("CLA required")
        if issue_first_req:
            conds.append("Linked issue required")
        conds.extend(policy_conds)
        if conds:
            self.console.print(f"Contribution conditions: {rich_escape(', '.join(conds))}")
        if dry_run:
            self.console.print("Dry-run mode: external publication skipped (session remains PREPARED).")

    def render_publication_result(self, updated_sess: Any) -> None:
        """Render final PR link and publication status."""
        if self.json_output:
            return
        stage_val = sanitize_terminal_text(getattr(updated_sess.stage, "value", updated_sess.stage), single_line=True)
        self.console.print(f"Publication status: {rich_escape(stage_val)}")
        pr_url = getattr(updated_sess, "pr_url", None)
        if pr_url:
            pr_url_s = sanitize_terminal_text(pr_url, single_line=True)
            self.console.print(f"PR URL: {rich_escape(pr_url_s)} (never auto-merged)")
        for err in getattr(updated_sess, "errors", []) or []:
            self.console.print(f"Publication note: {safe_rich_text(err, single_line=True)}")

    def render_summary(
        self,
        summary_text: str,
        *,
        overall_status: str,
        stage_durations: Optional[Dict[str, float]] = None,
    ) -> None:
        """Render the final concise summary with optional stage durations."""
        if self.json_output:
            return
        self.console.print("")
        if stage_durations:
            dur_parts = [
                f"{sanitize_terminal_text(k, single_line=True)}={v:.2f}s"
                for k, v in stage_durations.items()
            ]
            self.console.print(f"Stage durations: {rich_escape(', '.join(dur_parts))}")
        clean_lines = [sanitize_terminal_text(ln) for ln in summary_text.splitlines()]
        if self.is_tty and not self.is_narrow:
            style = _status_style(overall_status)
            body = Text("\n".join(clean_lines), overflow="fold", no_wrap=False)
            self.console.print(Panel(body, title="FORGE Summary", border_style=style, expand=True))
        else:
            for ln in clean_lines:
                self.console.print(rich_escape(ln))
