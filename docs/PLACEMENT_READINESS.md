# FORGE — Placement Readiness & Technical Interview Guide

**Project:** FORGE (`0.1.0b1`) — Find bugs, Observe and understand code, Repair defects, Generate and verify tests, Engineer pull requests  
**Repository:** `https://github.com/thisisanimesh01/FORGE`  
**License:** Apache 2.0  

---

## A. Project Explanation

- **Problem Solved:** Conversational AI coding assistants often mutate files directly on the developer's host, execute untrusted repository scripts without isolation, send proprietary source code to cloud APIs, and lack verifiable root-cause evidence or audit trails.
- **Target Users:** Software engineers, security-conscious engineering teams, and DevSecOps operators who want automated defect investigation and supervised patch synthesis with hard containment and human approval boundaries.
- **Technical Approach & Core Architecture:** FORGE is a local-first Python 3.11–3.13 CLI and orchestration engine structured around an explicit 18-state workflow state machine (`forge.orchestration`), AST-based Python repository intelligence (`forge.repository`, `forge.analysis`), causal root-cause analysis (`forge.causality`), digest-bound human approval (`forge.repair_execution.ledger`), fail-closed Docker sandboxing (`forge.sandbox`), and tamper-evident SHA-256 hash-chained SQLite audit ledgers (`forge.storage`).
- **Key Engineering Trade-Offs:**
  - **Fail-closed Docker requirement vs. convenience:** Refuses to run target repository tests on the host when Docker is unavailable (`SKIPPED_SANDBOX_UNAVAILABLE`), trading convenience for host safety.
  - **Local-only Ollama vs. large cloud models:** Eliminates external data leakage and API costs, trading raw 70B+ model accuracy for local 1.7B–4B feasibility on 8 GB hardware backed by deterministic AST/budget validators.
  - **Python-first AST depth vs. multi-language breadth:** Deep symbol/call/module/impact analysis is implemented cleanly using Python's `ast` module rather than shipping fragile regex parsers for unsupported languages.

---

## B. Technologies Genuinely Used

- **Language & Runtime:** Python 3.11, 3.12, 13 (tested locally on Python 3.13.6, Apple M1 arm64)
- **CLI & Schema Validation:** Typer, Rich, Pydantic v2, Pydantic-Settings
- **Persistence & Concurrency:** SQLite (WAL mode, pooled connections in `forge.storage.sqlite_pool`), SHA-256 hash-chained event logs
- **Local AI Inference:** Local Ollama (`http://localhost:11434/v1` OpenAI-compatible HTTP client via `httpx` with SSRF URL/DNS pinning)
- **Isolation & Security:** Docker (`--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges:true`, UID `1000:1000`, 64 MB `tmpfs`), regex secret redaction (`redact_secrets`)
- **Testing & Supply Chain:** `pytest`, `pytest-asyncio`, `pip-audit`, `build`, `compileall`, GitHub Actions (pinned action SHAs, `harden-runner`, OIDC SLSA provenance attestation)

---

## C. Verified Metrics (Observed on Apple MacBook Air M1, 8 GB RAM)

- **Offline Test Suite:** `2,182 passed, 8 skipped, 0 failed` (`2,190` collected).
- **Real Docker Integration (`FORGE_DOCKER_TESTS=1`):** `3/3 passed` in `11.83s` (`test_docker_sandbox_integration.py` + `test_phase10_docker_runtime_isolation.py`).
- **Live Local Ollama Integration (`FORGE_LIVE_OLLAMA_TESTS=1`, `qwen2.5:3b`):** `3/3 passed` in `4.73s`.
- **Dependency Vulnerability Audit (`pip-audit -r requirements/constraints.txt`):** `0` known vulnerabilities.
- **Repository Intelligence Performance ([perf_ollama_qwen2.5_3b.json](benchmarks/perf_ollama_qwen2.5_3b.json), all 10 profiles, `iterations=3`, `warmup=1`):**
  - Small repo (15 modules): cold index `134.18 ms`, warm `53.69 ms`, 1-file delta `59.02 ms`, cached context `3.85 ms` (`259.74 rps`).
  - Large repo (250 modules): cold index `2,321.79 ms`, warm `1,026.29 ms`, 1-file delta `964.57 ms`, cached context `31.01 ms`, peak memory `39.66 MB`.
  - Concurrent SQLite workflows: 100 workflows/events/checkpoints in `38.84 ms`, 8 threads x 40 workflows in `12.45 ms`.
  - Local Ollama `qwen2.5:3b` HTTP client reuse: `106.83 ms` median vs `142.83 ms` fresh client (~25% faster).
- **Defect Repair Benchmark (11 fixtures — Simulated Verification vs. Docker Runtime):**
  - *Simulated mock verification (`verification_mode=simulated_mock`, `MagicMockSandbox`):* `11/11` (`100.0%`) in deterministic offline mode (`3.08s`); `6/11` (`54.5%`) with live `qwen2.5:3b` synthesis (`304.81s`, 5 empty-diff 3B proposals rejected by budget validator). Simulated verification does **not** prove runtime patch correctness.
  - *Docker-backed verification (`FORGE_DOCKER_IMAGE=forge-runner:py311`, `verification_mode=docker_sandbox`):* **11/11 (`100.0%`, `60.01s`)** in [repair_docker_offline.json](benchmarks/repair_docker_offline.json) executing real pre-patch reproduction and post-patch regression checks inside `--network none` containers. Concurrent Docker + `qwen2.5:3b` on 8 GB M1 hits `docker info` timeouts (`sandbox_unavailable` fail-closed).
- **Explicit Limitations:** `python:3.11-slim` lacks `pytest` (use `forge-runner:py311`); concurrent Docker + Ollama on 8 GB M1 RAM exceeds `docker info` latency bounds; Python-only AST depth; `cli.py` is a 4,873-line module; raw Python LOC in `app/forge` is `89,615` (`find app/forge -name "*.py" -print0 | xargs -0 wc -l`).

---

## D. Role-Specific Resume Bullet Points (Evidence-Backed)

### Software Engineer / Software Development Engineer
- Engineered **FORGE**, an ~89.6K-LOC (`find app/forge -name "*.py" | xargs wc -l`) local-first debugging and repair platform in Python 3.11–3.13 with an 18-state orchestration engine, validated by **2,182 passing offline tests**, **3/3 Docker integration tests**, and **0 known CVEs** (`pip-audit`).
- Built an incremental Python AST indexer, call-graph, and module dependency-graph pipeline achieving **1,026.29 ms** warm indexing on 250-module repositories and **3.85–31.01 ms** cached context retrieval.

### AI Systems Engineer
- Designed an evidence-grounded LLM investigation and repair pipeline for local Ollama models (`qwen2.5:3b` / `qwen3:4b`) on 8 GB M1 hardware, achieving **6/11** (`54.5%`) specification-match under simulated verification with deterministic AST/diff-budget gates rejecting 5 empty-diff proposals fail-closed.
- Implemented shared `httpx` connection pooling and SSRF DNS-pinning for local LLM endpoints, reducing median per-call HTTP overhead from **142.83 ms to 106.83 ms** (~25%) while disabling cloud fallback by default.

### Backend Engineer
- Architected a WAL-mode SQLite persistence layer (`forge.storage`) with connection pooling, idempotency keys, and SHA-256 hash-chained audit events, sustaining **100 workflow writes in 38.84 ms** and **8-thread concurrent execution in 12.45 ms**.
- Enforced tamper-evident human approval gates binding operator identity, OS principal verification, file scope, and SHA-256 plan digests before isolated patch execution.

### Developer Tools / Security Engineer
- Built a fail-closed Docker execution policy (`--network none`, `--read-only`, `--cap-drop ALL`, UID `1000:1000`) and symlink-aware protected-file guard that refuses host execution when Docker is unavailable.
- Delivered a Typer CLI (`forge doctor`, `inspect`, `orchestrate`, `benchmark`, `release verify`) and reproducible E2E demonstration verifying target repository immutability and SLSA-ready release artifacts.

---

## E. 30+ Project-Specific Interview Questions & Answers

1. **Why did you build FORGE around an explicit state machine instead of an open-ended agent loop?**
   To guarantee deterministic transitions, prevent repair execution before human approval (`AWAITING_HUMAN_APPROVAL`), and support crash recovery from persisted SQLite checkpoints.
2. **How does FORGE prevent an LLM from modifying arbitrary files?**
   Proposals are validated against an allowlisted file scope, protected-file boundaries (`.env*`, `*.db*`, `.git`), and a SHA-256 plan digest bound to the human approval record.
3. **What happens if Docker is unavailable when running verification?**
   FORGE fails closed (`SKIPPED_SANDBOX_UNAVAILABLE`) and refuses to execute untrusted target repository code on the host.
4. **How do you prevent path traversal and symlink escapes during repository indexing?**
   `discover_workspace_python_files` and `is_protected_path` disable `followlinks`, inspect `lstat` modes, resolve symlinks with `assert_contained_path`, and reject targets escaping the workspace root.
5. **How does FORGE's incremental indexing work?**
   `IncrementalRepositoryIndex` tracks file digests/mtimes and rebuilds only changed modules and affected graph edges, cutting 250-module index time from `2,295 ms` (cold) to `854 ms` (warm) / `875 ms` (1-file delta).
6. **What is the depth of FORGE's language support?**
   Full AST symbol indexing, call graphs, module dependency graphs, change-impact analysis, and AST semantic verification are Python-only (3.11–3.13); other languages get file-type breakdown and text search only.
7. **How does FORGE stop prompt injection inside target repositories?**
   Repository files are treated as untrusted data; the LLM has no shell tool and can only emit structured JSON proposals, which must pass deterministic AST and test-suite verification.
8. **How is the approval gate protected against replay or tampering?**
   `OrchestrationApprovalManager` checks plan digest (`SHA-256`), strategy ID, file scope, expiry timestamp, OS principal (`operator_principal`), and records consumed approvals in `ApprovalLedger`.
9. **How do you handle SSRF when connecting to an LLM endpoint?**
   `url_safety.py` enforces `http`/`https` only, blocks non-canonical IP encodings, private/metadata ranges, and 3xx redirects, and pins the resolved IP for `httpx` requests.
10. **Why use SQLite in WAL mode instead of an external database?**
    FORGE is local-first; WAL mode enables concurrent reads alongside writes with zero external daemon dependencies, achieving 100 workflow reads in `7.83 ms`.
11. **How do you detect audit log tampering?**
    Each `OrchestrationEvent` hashes its payload and links to the previous event's SHA-256 hash; `verify_audit_trail()` recomputes the chain and raises `AuditTrailTamperedError` on mismatch.
12. **What happens if the target repo's `HEAD` moves after a plan is generated?**
    Pre-approval revision drift checks compare current `HEAD` against `base_commit_sha` and halt with `RevisionDriftError`.
13. **How did you optimize FORGE for an 8 GB Apple M1 MacBook Air?**
    Used `tracemalloc` profiling, bounded context token budgets (`max_context_tokens=8000`), shared `httpx` client reuse, and tiered Ollama model sizing (`qwen2.5:3b` / `qwen3:4b` instead of 7B–8B models).
14. **Why did `qwen2.5:3b` score 54.5% (6/11) under simulated verification, and why must it be separated from Docker runtime verification?**
    On 5 harder fixtures, the 3B model emitted empty diffs and FORGE's deterministic budget validator rejected all 5 fail-closed. However, because `simulated_mock` uses `MagicMockSandbox`, it only validates plan/diff generation and policy gates—real runtime correctness requires `--docker` (`docker_sandbox`).
15. **How does `PatchAnchoring` avoid fragile line-number edits?**
    It anchors replacements to exact trusted source content digests and validates AST syntax and indentation before applying changes in an isolated scratch workspace.
16. **How does `forge.causality` prevent superficial symptom-masking fixes?**
    It builds fault trees linking reproduction failures to upstream root-cause nodes and checks for contradictions before allowing repair planning.
17. **How are secrets prevented from leaking into logs or SQLite?**
    `redact_secrets()` scrubs API keys, Bearer tokens, AWS keys, and private key headers before persisting events, evidence, or reports.
18. **How does `git_mediator.py` protect `.git` metadata?**
    Target repositories are acquired into isolated mirrors, `.git` is excluded from LLM file tools and repair scopes, and publication is a separate explicitly authorized stage.
19. **How do you test concurrency and crash recovery?**
    `test_phase13_m2_autonomy_recovery.py` and `benchmark_phase13_m4_performance.py` test 8-thread concurrent workflows, idempotency keys, and checkpoint recovery from interrupted states.
20. **What does `forge doctor` check?**
    Python >=3.11, `git`, Docker daemon & socket permissions, SQLite schema version, and configured LLM provider health without mutating target repos.
21. **Why is `FORGE_ALLOW_CLOUD_FALLBACK` locked to `False`?**
    To guarantee that a local Ollama outage never silently leaks proprietary source code to a cloud API.
22. **How do you verify release artifacts?**
    `forge release manifest` generates `SHA256SUMS.txt` and `release_manifest.json`, and `scripts/verify_release_artifacts.py` checks digests, version alignment, and scans for leaked `.env`/`.sqlite3`/`tests/` files.
23. **How does `ChangeImpactAnalyzer` work?**
    It combines symbol/call graphs and module dependency graphs to compute transitive callers and dependents of modified Python symbols.
24. **What is the difference between `FakeLLMProvider` and `Ollama` in tests?**
    `FakeLLMProvider` and `Fake*Adapter` provide deterministic offline CI coverage (`2,170` tests), while `FORGE_LIVE_OLLAMA_TESTS=1` exercises real local HTTP inference.
25. **How does FORGE handle malformed Python files during indexing?**
    `ast.parse` `SyntaxError`s are caught per file so one broken file never crashes repository-wide indexing.
26. **What is `cli.py`'s biggest architectural debt right now?**
    At 4,855 lines and 97 commands, `cli.py` is monolithic; splitting subcommand groups into `app/forge/cli/` submodules is the clearest next maintainability improvement.
27. **How does `ApprovalLedger` prevent duplicate approval consumption?**
    Approvals are bound to a specific workflow/plan digest and marked consumed atomically in SQLite.
28. **How do you ensure CI stays deterministic without Docker or GPUs?**
    CI runs `pytest tests/unit tests/security`, `pip-audit`, `compileall`, and `build` offline, while Docker/Ollama live tests are explicitly opt-in.
29. **What happens if a patch introduces a regression in unrelated tests?**
    `forge.repair_verification` runs differential baseline checks and classifies the candidate as `regression_detected`, blocking completion.
30. **What would you prioritize next if taking FORGE from Beta to v1.0?**
    Modularizing `cli.py`, adding Tree-sitter parsers for JS/TS/Go, and expanding real-world multi-file repair benchmarks with 7B+ local models on 16 GB+ hardware.

---

## F. Project Explanations (Interview Pitches)

- **30-Second Explanation:** FORGE is a local-first, human-supervised software engineering agent in Python. Given a buggy repository, it builds AST symbol, call, and dependency graphs, diagnoses root causes from concrete evidence, proposes digest-bound repair plans, pauses for explicit human approval, verifies fixes in an isolated sandbox, and records everything in a tamper-evident SHA-256 SQLite audit ledger.
- **1-Minute Explanation:** Unlike conversational coding assistants that edit host files or send code to cloud APIs, FORGE enforces strict security and engineering boundaries. It indexes Python repositories via AST without executing untrusted code, runs local Ollama inference with cloud fallback disabled, and halts at an `AWAITING_HUMAN_APPROVAL` gate bound to the plan's SHA-256 digest and file scope. Approved patches run in isolated scratch workspaces with Docker-enforced verification (`--network none`, non-root, `--cap-drop ALL`), backed by 2,170 offline tests and reproducible M1 benchmarks.
- **3-Minute Technical Explanation:** *(Walk through the 5 core subsystems: (1) Safe Acquisition & Python AST Intelligence in `forge.repository` / `forge.analysis`, (2) Diagnosis, Causality & Planning in `forge.diagnosis` / `forge.causality` / `forge.repair_planning`, (3) 18-State Orchestrator & Approval Ledger in `forge.orchestration` / `forge.repair_execution`, (4) Fail-Closed Docker Sandbox & Quality Gates in `forge.sandbox` / `forge.repair_verification`, and (5) WAL-mode SQLite Persistence & Hash-Chained Audit Trail in `forge.storage`, highlighting the M1 8 GB benchmarks and `qwen2.5:3b` vs offline results.)*
- **Detailed Architecture Walkthrough:** See the Mermaid lifecycle diagram in [README.md](../README.md) and the 9-boundary threat model in [SECURITY_THREAT_MODEL.md](SECURITY_THREAT_MODEL.md).
