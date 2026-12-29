# Phase 14 — Hybrid AI Intelligence, Defect Discovery and Interactive Selection

## Objective

`forge <path>` must run an evidence-driven, read-only defect discovery and
interactive selection workflow, persist the selected finding for the Phase 15
repair pipeline, and stop before any repair execution. Cloud AI providers are
opt-in and bounded; `--no-llm` never contacts a provider.

## Implemented behavior

### CLI contract

- `forge <path>` dispatches to `forge inspect-path <path>`.
- `forge inspect-path <path>` supports `--no-llm`, `--static-only`, `--provider`,
  `--model`, `--local-only`, `--cloud`, `--fallback-order`, and `--json`.
- `--json` never prompts for a selection.
- Interactive mode prints a numbered list and prompts for a selection; invalid
  numbers re-prompt, empty input or cancellation yields no selection.

### Pipeline stages

1. Repository acquisition (sanitized, isolated).
2. Repository intelligence (index, symbols, instructions).
3. Bounded defect discovery (deterministic syntax scan over analyzed Python
   files; model-derived findings only after model output contract validation
   and repository grounding).
4. Evidence validation (source existence, exact line ranges, safe paths).
5. Deduplication and deterministic prioritization (severity, evidence
   classification, confidence, scope, security impact, repair eligibility,
   stable tie-breaking).
6. Numbered finding display with severity, title, evidence classification,
   source location and confidence/evidence-strength classification.
7. Operator selection (interactive only).
8. Persistence of the selected finding with repository revision and evidence
   identifiers through the existing storage store.

### Model output contract

Model responses must parse as JSON matching a typed contract. Malformed,
truncated, unsupported or fabricated findings are rejected. Prompt-injection
style instructions in model output are rejected. A model finding is grounded
against the actual repository (file exists, line range valid) before it can
become a candidate. Grounded model findings are classified `suspected`
pending deterministic validation; model confidence alone is never sufficient
for `confirmed`.

### Provider routing

- Default policy never knowingly incurs paid usage: without explicit
  configuration the local mock provider is selected.
- Cloud providers (groq, gemini, deepseek) require explicit `--cloud`
  authorization or `allow_cloud_usage`.
- `--local-only`, `--static-only`, explicit `--provider`/`--model`, and
  operator-configured `--fallback-order` are supported.
- Bounded retries with exponential backoff and request budgets are
  configurable via settings (`llm_max_retries`, `llm_retry_backoff_seconds`,
  `llm_max_requests`).

### Credential import

Only explicitly authorized provider credential variables (GROQ_API,
GROQ_API_KEY, GEMINI_API, GEMINI_API_KEY, DEEPSEEK_API,
DEEPSEEK_API_KEY) may be imported from a source `.env` file using
`forge provider import-credentials [--source PATH]`. The FRIDAY `.env` is
never modified, never sourced, and never executed. Credential values are
never logged or printed.

### Coverage accounting

Every discovered file is classified into exactly one of:
`analyzed`, `excluded`, `unsupported`, `skipped`, `failed`. The categories
reconcile with the total (total == sum of category counts).

## Security invariants

- Repository content is untrusted; prompt-injection instructions are
  rejected in model output.
- Model output never executes arbitrary commands.
- Filesystem and credential boundaries are preserved; no secrets are logged.
- Target repositories are never modified.
- No repair, publication, or merge authorization is granted by a selection.

## Benchmark

`app/forge/benchmarks/benchmark_phase14_defect_discovery.py` runs a
labelled set: a defective fixture (Python file with a syntax error) and a
clean negative control. Static-only precision/recall/FPR are reported.
Model-derived detection is not evaluated by this static benchmark.

## Limitations

- Cloud provider usage remains opt-in; free/billing quotas could not be
  established, so cloud inference acceptance is recorded as blocked.
- Ollama is available locally; model availability was verified through the
  local Ollama model list.
- Only Python repositories are analyzed for defects.
