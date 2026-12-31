# Changelog

All notable changes to FORGE are documented in this file.

## [0.2.0b1] — `v0.2.0-beta.1` (Supervised Beta)

### Highlights
- **Single-Command Terminal Experience (`forge <repository-folder>`):** Centralized Rich/Typer terminal presentation (`forge.ui`) with compact header, environment/sandbox summary, stage durations, findings table, syntax-highlighted patch previews, before-and-after test results, and in-session digest-bound contribution approval.
- **Terminal Safety & Accessibility:** Strips ANSI/CSI/OSC-8 hyperlink control sequences, escapes Rich markup, redacts secrets, and supports `NO_COLOR`, `TERM=dumb`, narrow terminals, redirected non-TTY output, and pure `--json` stdout.
- **Discovery & Reproduction Reliability:** Rejects contradictory missing-file claims and non-code documentation syntax claims, caps unverified model confidence, ranks confirmed defects ahead of speculative findings, prevents `py_compile` execution on non-Python files, and enforces JSON-structured patch output (`response_format={"type": "json_object"}`) for live model repairs.
- **End-to-End Supervised Lifecycle:** Validated Docker-isolated reproduction/verification (`forge-runner:py311`), duplicate contribution blocking (`BLOCKED_DUPLICATE`), and live single-command PR creation on a developer-owned acceptance repository (never auto-merged).

## [0.1.0b1] — `v0.1.0b1` (Initial Supervised Beta)
- Initial public supervised beta release with repository intelligence, causal root-cause analysis, digest-bound repair planning, Docker sandbox verification, and hash-chained SQLite audit ledger.
