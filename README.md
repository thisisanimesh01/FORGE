# FORGE: Autonomous Software Engineering Agent

[![CI](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml/badge.svg)](https://github.com/thisisanimesh01/FORGE/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.1.0b1-orange.svg)](pyproject.toml)
[![Python Version](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-fail--closed-red.svg)](docs/SECURITY_THREAT_MODEL.md)

FORGE (**F**ind bugs, **O**bserve and understand code, **R**epair defects, **G**enerate and verify tests, **E**ngineer pull requests) is a local-first, human-supervised software engineering intelligence platform. FORGE coordinates end-to-end defect investigation, causal root-cause analysis, digest-bound repair planning, and container-isolated regression verification under strict human governance.

> **Current Release Status:** `0.1.0b1` (Supervised Beta) · **Verified Offline Suite:** `2,170 passed, 8 skipped, 0 failed` (Python 3.13.6) · **Supply Chain:** `0` known CVEs (`pip-audit`) · **Local Ollama Integration:** `3/3` live tests passing (`qwen2.5:3b`)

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
    J -- Passed --> K["9. Tamper-Evident Dossier & Publication"]
    J -- Failed --> H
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

### 2. Setup
```bash
git clone https://github.com/thisisanimesh01/FORGE.git
cd forge
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### 3. Start Local Inference (Apple M1 8 GB Tiered Recommendations)
```bash
ollama serve
# Lightweight (8 GB unified memory, 1.4–1.9 GB):
ollama pull qwen2.5:3b   # or qwen3:1.7b
# Standard (8 GB M1 with headroom, 2.5 GB):
ollama pull qwen3:4b
# Higher-Resource (16 GB+ RAM):
ollama pull qwen2.5-coder:7b
```

### 4. Verify System Health & Run Reproducible Demo
```bash
forge --version
forge doctor
python3 scripts/demo_e2e.py
```

`scripts/demo_e2e.py` creates an isolated buggy Python Git repository in a temporary directory, maps its AST/call/module graphs, halts at `AWAITING_HUMAN_APPROVAL`, records a digest-bound operator approval, verifies isolated execution, and confirms the original repository remains untouched (`Original Repo Clean: True`, `SHA-256 Event Chain Valid: True`).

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
PYTHONPATH=app python3 app/forge/benchmarks/benchmark_phase13_m4_performance.py --profiles small concurrent_workflows
forge benchmark repair --mode offline --format markdown
```

- **Test Status (Python 3.13.6 on Apple M1):** `2,170 passed, 8 skipped, 0 failed` offline (3 Docker daemon tests skipped when Docker is stopped; 3 opt-in Ollama live tests pass `3/3` when enabled; 2 Docker-gated unit skips).
- **Repair Benchmark (`qwen2.5:3b` on M1 8 GB):** `11/11` (`100.0%`) in deterministic offline mode; `6/11` (`54.5%`) exact outcome match with `0%` false-fix rate, `0%` regression rate, and `100%` scope compliance in live `qwen2.5:3b` mode (5 empty-diff 3B proposals cleanly rejected fail-closed).
- **Language Support Depth:** Deep AST symbol indexing, call graphs, module dependency graphs, change-impact analysis, and AST semantic verification are supported for **Python 3.11–3.13**. Other languages receive file-type breakdown and text/diff inspection only.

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

*There are no subsequent development phases (Phases 14+).*

---

## License

FORGE is licensed under the [Apache 2.0 License](LICENSE).
