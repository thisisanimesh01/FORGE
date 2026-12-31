# FORGE: Autonomous Software Engineering Agent

[![CI](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml/badge.svg)](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.2.0b1-orange.svg)](pyproject.toml)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-fail--closed-red.svg)](docs/SECURITY_THREAT_MODEL.md)

FORGE (**F**ind bugs, **O**bserve and understand code, **R**epair defects, **G**enerate and verify tests, **E**ngineer pull requests) is a local-first, human-supervised software engineering intelligence platform. FORGE coordinates end-to-end defect investigation, causal root-cause analysis, digest-bound repair planning, and container-isolated regression verification under strict human governance.

> **Current Release Status:** `0.2.0b1` (`v0.2.0-beta.1`, Supervised Beta) · **Offline Suite:** `2,386 passed, 15 skipped, 0 failed` (Python 3.13.6) · **Docker Acceptance:** `6/6` `FORGE_DOCKER_TESTS=1` passing (`forge-runner:py311`) · **Single-Command Live Acceptance:** Verified on owned acceptance repositories (never third-party PRs, never auto-merged)

### Verified Benchmark Highlights (Apple M1, 8 GB RAM)
- **Repository Intelligence (`perf_ollama_qwen2.5_3b.json`, all 10 profiles):** On 250-module Python repos (`large`), cold incremental index `2,321.79 ms`, warm `1,026.29 ms`, 1-file delta `964.57 ms`, cached context retrieval `31.01 ms` (`3.85 ms` on `small`).
- **Concurrent SQLite Persistence:** `100` workflow/event/checkpoint writes in `38.84 ms`; `8`-thread `40`-workflow execution in `12.45 ms`.
- **Local Ollama HTTP Reuse (`qwen2.5:3b`):** `106.83 ms` median with shared client vs `142.83 ms` fresh client (~25% lower overhead).
- **Repair Benchmark (Simulated Verification vs. Docker Runtime):**
  - *Simulated mock verification (`verification_mode=simulated_mock`):* `11/11` (`100.0%`) in deterministic offline mode; `6/11` (`54.5%`) exact outcome match with live `qwen2.5:3b` synthesis (5 empty-diff 3B proposals rejected by budget validator). Because `simulated_mock` uses `MagicMockSandbox`, these runs do **not** establish real runtime repair correctness.
  - *Docker-backed verification (`FORGE_DOCKER_IMAGE=forge-runner:py311`, `verification_mode=docker_sandbox`):* **11/11 (`100.0%`, `60.01s`)** in [repair_docker_offline.json](docs/benchmarks/repair_docker_offline.json) executing real pre-patch reproduction and post-patch regression checks inside `--network none` non-root containers. (Note: `python:3.11-slim` lacks `pytest`; use `forge-runner:py311`. Running Docker Desktop + `qwen2.5:3b` concurrently on 8 GB M1 memory triggers fail-closed `SANDBOX_UNAVAILABLE` timeouts on `docker info`.)

---

## Architecture & Lifecycle

FORGE enforces an explicit, deterministic state machine with non-negotiable approval barriers:

```mermaid
flowchart TD
    A["1. Ingestion & Boundary Guard"] --> B["2. Symbol & Architecture Mapping"]
    B --> C["3. Evidence-Grounded Diagnosis"]
    C --> D["4. Causal Root-Cause Analysis"]
    D --> E["5. Risk-Ranked Repair Planning"]
    E --> F{"HUMAN REVIEW GATE<br/>Plan Digest & Scope Binding"}
    F -- Approved --> G["6. Isolated Workspace Execution"]
    F -- Rejected / Expired --> H["BLOCKED / CANCELLED"]
    G --> I["7. Sandbox Verification & Test Suite"]
    I --> J["8. Quality Radar & AST Gates"]
    J -- Passed --> K["9. Tamper-Evident Dossier"]
    J -- Failed --> H
    K --> L{"PUBLICATION APPROVAL GATE<br/>Explicit Human Authorization"}
    L -- Authorized --> M["10. Isolated Git Staging & PR"]
    L -- Declined / Local Only --> N["LOCAL AUDIT ARCHIVED"]
```

---

## Core Capabilities

- **Repository Intelligence**: Cross-file symbol resolution, call-graph construction, module dependency cycle detection, and Git change-impact analysis (`forge.repository`).
- **Evidence-Grounded Diagnosis**: Suspicion scoring backed by AST validation, static checks, and reproduction traces. Raw repository contents are treated as untrusted inputs (`forge.diagnosis`).
- **Causal Root-Cause Analysis**: Multi-hop fault trees and hypothesis validation preventing superficial symptom masking (`forge.causality`).
- **Controlled Repair Planning**: Minimal AST/diff-anchored candidate synthesis with explicit risk scoring, blast-radius estimation, and rollback strategies (`forge.repair_planning`).
- **Container-Isolated Execution**: Repairs execute strictly in isolated scratch environments. Dynamic verification runs within non-root Docker sandboxes (`forge.sandbox`, `forge.repair_execution`).
- **Verification & Quality Gates**: Differential test execution, regression detection, syntax verification, and multi-metric quality scoring (`forge.repair_verification`, `forge.repair_quality`).
- **Tamper-Evident Governance**: Non-negotiable human approvals bound to SHA-256 plan digests and strict file scopes, recorded in append-only SQLite hash-chained ledgers (`forge.orchestration`).

---

## Security by Design

- **Mandatory Human Approval**: Autonomous execution halts after repair planning. Operators must explicitly inspect and authorize the plan digest, repair strategy, and exact file paths before patches are applied.
- **Fail-Secure Sandboxing**: Dynamic checks require Docker. If the daemon is unreachable, runtime checks cleanly fail closed with `SKIPPED_SANDBOX_UNAVAILABLE`; FORGE strictly refuses to execute repository-controlled code on the host.
- **Protected File Boundaries**: Centralized acquisition guards prevent reading or modifying sensitive infrastructure (`.git`, CI workflows, Docker sockets, credentials, environment variables).
- **Local-Only LLM Inference**: Built exclusively for local Ollama endpoints (`http://localhost:11434`, e.g., `deepseek-r1:8b`, `qwen2.5-coder:7b`). Public cloud LLM fallback is disabled by default to eliminate external data leakage.
- **Cryptographic Audit Trail**: All state transitions and tool invocations generate append-only SHA-256 hash-chained event logs with automated secret redaction.

---

## Technology Stack

| Component | Technology | Role |
| :--- | :--- | :--- |
| **Runtime** | Python 3.11 / 3.12 / 3.13 | Core agent execution platform |
| **Data Validation** | Pydantic v2 & Pydantic-Settings | Strict typing and external schema validation |
| **CLI Framework** | Typer & Rich | Operator command-line interface |
| **Persistence** | SQLite (WAL mode) | Durable approval ledger, run states, and hash-chained events |
| **Inference Engine**| Local Ollama (`localhost:11434`)| Local LLM model execution (`deepseek-r1`, `qwen2.5-coder`) |
| **Sandbox Isolation**| Docker (drop-caps, non-root) | Hermetic defect reproduction and test execution |

---

## Quick Start

### 1. Prerequisites
- Python `>=3.11`
- Docker Engine (for sandboxed test verification)
- Local [Ollama](https://ollama.ai) daemon

### 2. Setup (Works From Any Directory)
```bash
git clone https://github.com/thisisanimesh01/FORGE.git
cd forge

# Option A: Global CLI installation via pipx or user site-packages
pipx install .
# or: python3 -m pip install --user .

# Option B: Editable developer install in a virtual environment
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```
FORGE stores state in `~/.forge/forge.sqlite3` and loads `~/.forge/.env` by default, so `forge <repository-folder>` runs from any directory without overwriting existing databases or user configuration.

For sandboxed test verification and GitHub contribution workflows:
```bash
# Docker runner image with pytest pre-installed (python:3.11-slim lacks pytest)
export FORGE_DOCKER_IMAGE=forge-runner:py311

# GitHub CLI authentication (explicit per-plan digest approval is still required)
gh auth login
```

### 3. Start Local Inference (Apple M1 8 GB Tiered Recommendations)
```bash
ollama serve
# Lightweight (8 GB unified memory, 1.4–1.9 GB):
ollama pull qwen2.5:3b   # or qwen3:1.7b
# Standard (8 GB M1 with headroom, 2.5 GB):
ollama pull qwen3:1.7b
# Higher-Resource (16 GB+ RAM):
ollama pull qwen2.5-coder:7b
```

### 4. Verify System Health & Run Reproducible Demos
```bash
forge --version
forge doctor

# 1. Orchestration state-machine SIMULATION (Fake*Adapters; no real LLM/Docker):
python3 scripts/demo_e2e.py

# 2. Genuine production-adapter demo (requires running Docker daemon + local Ollama):
python3 scripts/demo_real_repair.py --model qwen2.5:3b
```

`scripts/demo_e2e.py` is an orchestration simulation exercising `Fake*Adapter` components, halting at `AWAITING_HUMAN_APPROVAL`, recording a scripted digest-bound approval, and verifying SHA-256 event-chain integrity and target repository immutability. `scripts/demo_real_repair.py` uses production `DockerSandbox`, local Ollama `RepairPlanner`, `RepairVerifier`, and interactive human approval, and fails closed (`exit 2`) if Docker or Ollama is unavailable.

---

## Command-Line Usage

### Diagnostic Inspection
Audit local dependencies, Docker socket availability, SQLite schema status, and local Ollama connectivity:
```bash
forge doctor
```

Inspect an untrusted repository's architecture, dependencies, and symbols in read-only mode:
```bash
forge inspect https://github.com/example/repo.git --branch main
```

Use `forge inspect ./project --check-local-environment` to compare declared
Python requirements, dependencies, and detected test tools with the
interpreter running FORGE. The check reads metadata without running setup
or test commands.

### Single-Command Workflow (`forge <repository-folder>`)
Running `forge <repository-folder>` executes the full supervised single-command lifecycle:
1. Repository acquisition, indexing, and environment summary (respects `NO_COLOR`, narrow terminals, and `--json`).
2. Bounded defect discovery (deterministic static checks + optional model-backed analysis with contract validation).
3. Prioritized findings display (confirmed defects ranked ahead of speculative findings) and numbered selection (`q`/Enter to cancel, `r` to restart).
4. Isolated Docker reproduction (`forge-runner:py311`), causal root-cause analysis, targeted repair, and before/after regression verification.
5. In-session contribution policy review, syntax-highlighted patch preview, explicit SHA-256 digest-bound operator approval, and PR creation (PRs are **never** auto-merged; duplicate fixes are blocked with `BLOCKED_DUPLICATE`).

```bash
forge ~/Desktop/repository
forge ~/Desktop/repository --dry-run          # Verify without external PR writes
forge ~/Desktop/repository --resume <run_id>  # Recover persisted selection/session
```

Available flags on `forge inspect-path <path>` (and `forge <path>`):
- `--no-llm` / `--static-only`: static-only analysis; no LLM provider is contacted.
- `--provider`, `--model`: explicit provider/model selection.
- `--local-only`: restrict model execution to local providers (ollama/fake).
- `--cloud`: explicitly authorize cloud provider usage for a selected provider.
- `--fallback-order a,b`: operator-configured fallback ordering.
- `--detailed` / `--verbose` / `-v`: display the full architecture, symbol, and diagnostic Markdown report instead of the concise interactive summary.
- `--resume <run_id>`: resume a persisted selection handoff and workflow from the local store without re-running discovery.
- `--dry-run`: keep contribution preparation in dry-run mode without prompting for external publication.
- `--json`: emit the analysis result as JSON without interactive prompts.

### CWD-Independent Configuration & State Directory
By default, FORGE stores its SQLite state database at `~/.forge/forge.sqlite3` and loads user-level configuration from `~/.forge/.env` (overrideable with `FORGE_STATE_DIR` / `FORGE_HOME`, `FORGE_ENV_FILE`, `FORGE_DB_PATH`, and project-local `.env` or explicit environment variables). This ensures consistent provider and database resolution across terminals regardless of the working directory.

To safely copy an existing legacy `forge.sqlite3` into the state directory without overwriting or deleting the source database:
```bash
forge db migrate-state /path/to/legacy/forge.sqlite3
```

Behavior guarantees:
- Model output must pass a typed contract and repository grounding; malformed, truncated, unsupported or fabricated findings are rejected.
- Model-derived findings are reported as `suspected` pending deterministic evidence validation; only deterministic evidence may classify a finding as `confirmed`.
- Findings are classified as `confirmed`, `suspected`, `unresolved` or `rejected`; rejected, duplicate and exhausted-budget entries remain visible in the analysis state.
- Cloud providers (Groq, Gemini, DeepSeek) are never used implicitly; they require explicit `--cloud` authorization.
- Authorized provider credentials can be imported from the FRIDAY `.env` (allowlisted variables only) using:
```bash
forge provider import-credentials [--source /path/to/.env]
```

Set `FORGE_PROVIDER_MODELS` to a JSON object keyed by provider, such as
`{"ollama":"qwen2.5:3b"}`. An explicit `--model` takes precedence. In
`inspect-path`, `FORGE_LLM_MAX_REQUESTS` caps completion HTTP requests across
retries and fallback, and `FORGE_LLM_TIMEOUT_SECONDS` bounds the inference
window. JSON output includes attempted models, request counts and reported
token usage. See [provider reliability settings](docs/specs/local-ollama-structured-output.md#provider-transport-and-routing).

### End-to-End Orchestration Workflow
Initiate an autonomous defect investigation:
```bash
forge orchestrate run \
  --repo https://github.com/example/repo.git \
  --desc "Fix IndexError when parsing empty input payload" \
  --file src/parser.py
```

Inspect workflow progression and generated repair plans:
```bash
forge orchestrate status <WORKFLOW_ID>
forge orchestrate inspect <WORKFLOW_ID>
```

Authorize an execution plan through the non-negotiable human review boundary:
```bash
forge orchestrate approve <WORKFLOW_ID> \
  --approver "operator@domain.com" \
  --plan-id <PLAN_ID> \
  --plan-digest <SHA256_HEX> \
  --strategy candidate_1 \
  --file src/parser.py
```

Synthesize a comprehensive audit dossier upon completion:
```bash
forge orchestrate report <WORKFLOW_ID> --format markdown
```

---

## Verification, Benchmarks & Language Support

FORGE is backed by a deterministic offline regression & security suite plus reproducible local benchmarks:

```bash
# Run unit and security test suites (offline CI gate)
pytest tests/unit tests/security

# Run opt-in live local Ollama integration tests
FORGE_LIVE_OLLAMA_TESTS=1 FORGE_LLM_MODEL=qwen2.5:3b pytest tests/integration/test_ollama_live_validation.py

# Run reproducible performance & defect-repair benchmarks
PYTHONPATH=app python3 app/forge/benchmarks/benchmark_phase13_m4_performance.py --include-ollama --ollama-model qwen2.5:3b --json-out docs/benchmarks/perf_ollama_qwen2.5_3b.json
forge benchmark repair --mode offline --format markdown          # simulated_mock verification
forge benchmark repair --mode offline --docker --format markdown # real Docker (fails closed if Docker stopped)
```

- **Test Status (Python 3.13.6 on Apple M1, 8 GB RAM):** `2,386 passed, 15 skipped, 0 failed` offline; `6/6` `FORGE_DOCKER_TESTS=1` Docker isolation & end-to-end acceptance tests passing (`forge-runner:py311`).
- **Observed Validation Evidence (Distinguished by Scope):**
  - *Synthetic & Historical Repair Benchmarks:* `11/11` (`60.01s`) offline deterministic Docker verification ([repair_docker_offline.json](docs/benchmarks/repair_docker_offline.json)) and `1/1` (`28.78s`) live `qwen2.5:3b` + Docker `REP02_incorrect_logic` verification.
  - *Real-World Read-Only Inspection (`pytest`):* `274` Python files analyzed in `24.12s` (`0` accepted findings, `1` ungrounded claim rejected; no repair/publication triggered).
  - *Owned Acceptance Repositories:* Calculator fixture `VERIFIED_FIXED` in 1 attempt (`1 failed -> 1 passed`, `BLOCKED_DUPLICATE` on repeat); `thisisanimesh01/forge-textops-acceptance#1` published via single-command `forge` and left unmerged. FORGE makes **no** claim of third-party PR acceptance or unrestricted autonomous repair.
- **Known Limitations & Safeguards:** Deep AST/semantic checks target Python 3.11–3.13; `python:3.11-slim` lacks `pytest` (configure `FORGE_DOCKER_IMAGE=forge-runner:py311`); concurrent Docker + `qwen2.5:3b` on 8 GB M1 RAM requires bounded prompts/tokens; cloud providers require explicit `--cloud` authorization; all PRs require explicit digest-bound approval and are never auto-merged.
- **Codebase Size Methodology:** `89,615+` raw Python lines in `app/forge`.

---

## Documentation Index

- [Placement Readiness & Interview Guide](docs/PLACEMENT_READINESS.md): Architecture walkthroughs, verified metrics, role-specific resume bullets, and 30+ interview Q&As.
- [Final Placement & Release Audit](docs/FORGE_PLACEMENT_FINAL_AUDIT.md): BEFORE-vs-AFTER engineering audit, security evidence, and release recommendation.
- [Operator Guide](docs/OPERATOR_GUIDE.md): Complete operations handbook, workflow lifecycle, and CLI reference.
- [Security Threat Model](docs/SECURITY_THREAT_MODEL.md): Fail-secure guarantees, sandbox boundaries, and SSRF protections.
- [Beta Contract & Guarantees](docs/BETA_CONTRACT.md): Operational invariants and service contract.
- [Known Limitations](docs/BETA_KNOWN_ISSUES.md): Current operational boundaries and environment constraints.
- [Phase 13 Release Report](docs/phase13/FORGE_FINAL_RELEASE_REPORT.md): Final production readiness and system release verification.
- [Phase 13 Acceptance Report](docs/phase13/PHASE13_M5_ACCEPTANCE_REPORT.md): Comprehensive gate results and test metrics.
- [Phase 13 Performance Benchmark](docs/phase13/PHASE13_M4_PERFORMANCE_BENCHMARK_REPORT.md): Cache efficiency, latency, and scalability profiles.

---

## Project Status & Roadmap

The development roadmap of FORGE is **100% complete**:
- **Phase 11**: Intelligent Repository Understanding (Architecture, Symbol Graphs, Impact Analysis)
- **Phase 12**: Advanced Intelligence & Autonomous Defect Repair (Diagnosis, Planning, Patch Synthesis, Quality Gates)
- **Phase 13**: Autonomous Engineering Orchestration & Production Readiness (M1–M5 Final Release)
- **Phase 14**: Hybrid AI Intelligence, Defect Discovery and Interactive Selection (M1–M3 complete)
- **Phase 15 (v0.2.0)**:
  - **P15-M1**: Autonomous Defect Reproduction and Root-Cause Analysis (complete)
  - **P15-M2**: Intelligent Patch Generation, Focused Regression Testing, and Isolated Before-and-After Sandbox Verification (`forge.workflow.p15_repair`, complete)
  - **P15-M3**: Comprehensive Verification, Controlled Repair Retries (`forge.workflow.p15_orchestrator`), Reproducible Benchmark (`forge.benchmarks.p15_repair_benchmark`), and Phase 15 Acceptance (complete)
- **Phase 16 (v0.2.0)**:
  - **P16-M1**: Read-Only GitHub Authentication, Repository Identity, Contribution Policy Intelligence, Duplicate Detection, and Verified Contribution Eligibility Gate (`forge contribution-preflight`, complete)
  - **P16-M2**: Authorized Contribution Planning, Safe Fork Management, Isolated Contribution Workspace, Verified Commit/Push, and Pull Request Generation (`forge contribution-publish`, complete)
  - **P16-M3**: Bounded PR CI Monitoring, Failure Diagnosis, Verified Follow-Up Remediation, Maintainer Feedback Intelligence, and Final Review Readiness Gate (`forge contribution-monitor`, complete; target PRs are never auto-merged)
- **Phase 17 (v0.2.0)**:
  - **P17-M1**: Real-World End-to-End Acceptance & Open-Source Repair Evaluation (`forge.benchmarks.p17_real_world_eval`, validated historical oracles, batched verification, Track A/B separation, model-backed lifecycle CLI, complete)
  - **P17-M2**: Performance Optimization, Security Hardening & Production Reliability (monotonic session deadlines across restarts, Docker health & verification batching, hardened `baseline_cache`, lifecycle test safety validation, causal oracle checks, complete)
  - **Final Terminal UX & Single-Command Acceptance**: Centralized Rich/Typer terminal presentation (`forge.ui`), sanitized untrusted repository/model output, `NO_COLOR`/narrow-terminal/plain-text support, clean `--json` stdout, and verified single-command `forge <repository-folder>` interactive repair and digest-bound PR publication (complete; awaits final release review)

---

## License

FORGE is licensed under the [Apache 2.0 License](LICENSE).
