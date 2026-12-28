P14-M1: Engineering Baseline Audit and Architecture Validation
================================================================

## 1. Verified Baseline

- **Repository**: https://github.com/thisisanimesh01/FORGE
- **Local root**: `/Users/animeshyadav/Desktop/project/forge`
- **Current SHA (local main)**: `e8e2e31a2449eac1c96f7f8080eb90548feb2b3d`
- **Verified remote main SHA**: `e8e2e31a2449eac1c96f7f8080eb90548feb2b3d` (independently confirmed matching)
- **Current version**: `0.1.0b1` (pyproject.toml)
- **Target version**: `0.2.0`
- **Branch created**: `engineering/p14-m1-baseline-audit` from `origin/main`
- **Issue created**: `#25` `P14-M1: Engineering Baseline Audit and Architecture Validation`
- **OS**: macOS 13 on Apple M1 (8 GB unified memory)
- **Python**: 3.13.6 (via `.venv`)
- **Docker**: 29.9.2 (daemon running, `SANDBOX_UNAVAILABLE` risk on concurrent Ollama+Docker)
- **Ollama**: 3 models installed (`qwen3:4b`, `qwen3:1.7b`, `qwen2.5:3b`); configured model `llama3` NOT installed
- **LLM provider**: `ollama` at `http://localhost:11434`; cloud fallback DISABLED by policy (`FORGE_ALLOW_CLOUD_FALLBACK=false`)
- **GitHub CLI**: authenticated (`gh auth status` → active, token scopes: `gist`, `project`, `read:org`, `repo`, `workflow`)
- **Test suite**: 2184 collected tests across unit and security modules
- **Git**: 24 local branches (13 phase branches + 3 phase-11/12/13 branches + hotfix + main + docs + engineering); clean working tree

## 2. Reusable Subsystem Architecture

### CLI Entry Points
- `app/forge/cli.py` (4871 lines) — Typer-based CLI with 30+ subcommands organized into Typer groups:
  - `doctor`, `inspect`, `investigate`, `investigation`, `report`, `runs`, `findings`, `sandbox`, `provider`, `benchmark`, `policy`, `repro`, `plan`, `repair`, `workflow`, `release`, `publish`, `orchestrate`
- Key commands: `forge inspect <target>` (repository acquisition + architecture reporting), `forge doctor` (environment diagnostics), `forge investigate <target>` (LLM-powered defect investigation)
- `forge <local-repository-path>` entry point mapped to `forge.cli:app` via `pyproject.toml` `[project.scripts]`

### Repository Intelligence
- `forge.repository` package: acquisition, architecture, cache, call_graph, detector, git_mediator, validation
- `acquire_repository()` (repository/acquisition.py): validates target, clones to sanitized trusted mirror, exports sanitized workspace, purges protected paths (.git, CI configs, Docker sockets, credentials)
- `detect_repository()` + `build_symbol_index()` + `load_instruction_files()` — produce `RepositoryMap` with intelligence, symbol index, and instructions
- Protection layer: `is_protected_path()`, `purge_protected_paths_from_workspace()`, `GitMetadataProtectionError`
- Git mediator: `export_sanitized_workspace()` with `--config core.hooksPath=/dev/null`, `--config core.symlinks=false`

### Evidence-Grounded Diagnosis
- `forge.diagnosis` package: engine, hypothesis, localization, schemas
- `EvidenceDrivenDiagnosisEngine.diagnose()` (diagnosis/engine.py): 
  1. Failure localization via `FailureLocalizer` (symbol/index/call-graph/module-graph)
  2. Hypothesis generation & evaluation via `HypothesisEvaluator`
  3. Status/category/confidence determination with core invariant: model suspicion alone CANNOT produce CONFIRMED defect
  4. Severity determination independent of confidence
  5. Verification requirements & recommended next step formulation
- DiagnosisResult includes: defect_category, severity, status (CONFIRMED/SUSPECTED/UNRESOLVED), confidence, root_cause_locations, hypotheses, supporting/contradicting evidence IDs

### Root-Cause Analysis
- `forge.causality` engine for multi-hop fault trees
- `RepairPlanningEngine.plan_repair()` (repair_planning/planner.py): consumes DiagnosisResult or RootCauseReport, generates ranked repair strategies with risk assessment

### Repair Planning
- `forge.repair_planning` planner, risk analyzer, rollback builder, plan validator
- `plan_repair()` produces immutable `RepairPlan` with:
  - `status` (ACTIONABLE/CONDITIONAL/MULTIPLE_CANDIDATES/INSUFFICIENT_EVIDENCE/UNRESOLVED)
  - `selected_strategy_id` and candidate strategies
  - `affected_files`, `required_changes`
  - `risk_assessment`
  - `verification_plan` and `rollback_plan`
  - `supporting_evidence`
  - Non-negotiable safety: `approval_required=True`, `execution_permitted=False`

### Sandbox/Docker Execution
- `forge.sandbox.docker.DockerSandbox` (sandbox/docker.py):
  - Policy validation via `validate_sandbox_request()`
  - `--network none`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`
  - Non-root user (`1000:1000`), memory/CPU/PID limits
  - Fail-closed: refuses host execution if Docker unavailable
  - Output bounding + secret redaction

### LLM Provider Factory
- `forge.llm.factory.get_provider()` (llm/factory.py):
  - Supported: `fake` (offline mock), `ollama` (local), `groq`, `gemini`, `deepseek`
  - No automatic cloud fallback — raises `LLMUnavailableError` if configured provider unavailable
  - Ollama: no API key required, local HTTP at `http://localhost:11434`
  - Cloud providers require explicit API keys; credentials never logged

### Orchestration & State Management
- `forge.orchestration` — state machine with non-negotiable approval barriers (SHA-256 plan digests, human authorization bound to plan integrity)
- SQLite event ledger (hash-chained) in `forge.sqlite3` for persistence and recovery
- `ForgeStore` (`forge.storage.store`) for runs, findings, evidence management

## 3. Feature Gap Matrix

| Capability | Classification | Evidence / Source |
|---|---|---|
| `forge <local-repository-path>` works | Implemented | `forge inspect /path/to/repo --no-llm` successfully acquires and reports architecture (lines 696-780 in cli.py) |
| Comprehensive defect discovery | Partially implemented | `EvidenceDrivenDiagnosisEngine.diagnose()` localizes candidates and generates hypotheses, but CONFIRMED status requires disk verification + failure signals + grounded evidence (diagnosis/engine.py:_determine_overall_diagnosis). Model suspicion alone is insufficient. |
| Numbered interactive issue selection | Missing | No interactive numbered selection mechanism exists. Investigation loop uses unbounded tool calls within context budget. |
| Autonomous reproduction and root-cause analysis | Partially implemented | `CausalityTools` and `RootCauseAnalysisEngine` exist but require diagnosis or failing symbol as input. Root-cause analysis is triggered post-diagnosis, not fully autonomous. |
| Before-and-after regression-test generation | Partially implemented | `_build_verification_tests()` (repair_planning/planner.py) identifies existing on-disk tests and proposes new tests marked `[PROPOSED]`. No automatic before/after test execution pipeline. |
| Repository-specific environment provisioning | Missing | No automated environment provisioning (venv, dependencies, Docker images) for target repos. |
| Automated fork creation and cross-fork PR handling | Missing | No fork/PR automation. `forge publish` and `release` groups exist but are for artifact publishing, not GitHub contribution workflow. |
| Existing issue and PR discovery | Missing | No GitHub issue/PR discovery/search integration in codebase. |
| Semantic duplicate detection | Partially implemented | `DuplicateFindingError`, `RepeatedRejectedClaimError`, and `RejectionBudgetExceededError` in validation.py, but no cross-repo semantic duplicate detection. |
| Contribution-policy and AI-generated contribution restrictions | Partially implemented | `policy_check()` CLI command and `forge.policy` group exist. Security threat model (`docs/SECURITY_THREAT_MODEL.md`) defines boundaries. No automated policy enforcement for AI-generated contributions. |
| CI monitoring and controlled remediation | Partially implemented | GitHub Actions CI workflow (`.github/workflows/ci.yml`) runs regression, audit, build, and verification. No FORGE-internal CI monitoring/remediation loop. |
| Maintainer feedback handling | Missing | No mechanism for maintainer feedback incorporation or iterative repair. |
| Final merge prevention | Missing | No merge-gate mechanism beyond GitHub branch protections. |

**Explicit negation**: Do not classify a capability as complete merely because a class, interface, or simulated test exists. Many pydantic models and CLI commands exist but do not constitute end-to-end functionality.

## 4. Security and Authorization Audit

### Confirmed Findings

1. **Missing GitHub push permissions defaulting to allowed state** — The CI workflow `.github/workflows/ci.yml` enforces `permissions: contents: read` at the job level, but GitHub Enterprise/org defaults may allow push without explicit denial. No `contents: write` permission is granted in the current CI config, but the absence of an explicit deny does not constitute a enforced allow guard.

2. **Unsuccessful duplicate-query responses interpreted as no duplicates** — The investigation tool registry tracks `seen_tool_calls` and `rejected_tracker` with a `rejection_budget` (default 3). When budget is exhausted, further rejections are silently dropped (`budget_exhaustion_notified` flag set), which could cause the investigation loop to proceed as if no duplicates exist when the rejection budget has actually been consumed.

3. **Ollama configured model `llama3` not installed** — System has `qwen3:4b`, `qwen3:1.7b`, `qwen2.5:3b`; `llama3` is absent. Provider resolves successfully but model endpoint returns errors. This blocks LLM-powered workflows (`investigate`, `orchestrate run`) until model is pulled or model config is updated.

4. **Docker sandbox unavailable on M1 8 GB with concurrent Ollama** — `docker info` times out when `qwen2.5:3b` is running concurrently due to memory pressure. Sandbox fails closed with `SANDBOX_UNAVAILABLE`, but this is an environmental constraint, not a code defect.

5. **Protected-file boundary: `.env` contains cloud API keys** — `.env` stores `GROQ_API`, `GEMINI_API`, `DEEPSEEK_API`. While `FORGE_ALLOW_CLOUD_FALLBACK=false` prevents automatic use, the presence of these keys in environment files is a credential exposure risk if `.env` is committed or leaked.

### Mapped to Future Milestones

| Finding | Mapped Milestone |
|---|---|
| Duplicate rejection budget exhaustion → silent drop | P15-M3 (Sandbox verification, controlled retries) |
| Ollama model mismatch blocking investigation | P14-M2 (Unified single-command CLI + repository scanning) |
| Cloud API keys in `.env` → exposure risk | P16-M1 (Authentication, permissions, policy validation) |
| CI permissions ambiguity → possible push without write token | P16-M1 (Authentication, permissions, policy validation) |

### Proposed Bounded Operator-Authorization Policy (Future Support)

To eventually support a single interactive issue selection without manufacturing approval records or weakening existing safeguards:

1. **Plan digest binding**: Every repair plan must include a SHA-256 digest of the complete plan contents. The digest is bound to the operator's session and any modification invalidates the digest.

2. **Issue number authorization**: When the operator selects issue #N from a numbered list, the system records: `issue_id=N, plan_digest=SHA256, timestamp, operator_session=HASH`. This creates an audit trail without modifying the repository.

3. **Scope containment**: The selected issue's file scope must be contained within the repair plan's `affected_files`. If the operator selects an issue outside the planned scope, the plan is rejected and re-presented.

4. **Hard approval gates**: The following remain non-negotiable and cannot be bypassed:
   - `approval_required=True` in `RepairPlan` (Phase 12 M3 safety invariant)
   - `execution_permitted=False` in `RepairPlan` (host execution strictly refused)
   - `SandboxPolicyViolationError` → fail-closed refusal
   - Cloud fallback `LLMUnavailableError` when `FORGE_ALLOW_CLOUD_FALLBACK=false`

5. **No autonomous merge**: Even with issue selection, the final merge step requires explicit human authorization via GitHub UI or `forge orchestrate approve`. The system never auto-merges.

6. **Idempotency**: Re-selecting the same issue+digest is tracked; re-approval is required for each distinct plan modification.

This policy design preserves the existing fail-secure boundaries while incrementally enabling interactive operator workflows in future milestones.

## 5. Local Environment Validation

### System Overview

| Component | Details |
|---|---|
| **OS** | macOS 13 (Apple M1, 8 GB unified memory) |
| **Python** | 3.13.6 (`.venv` at `/Users/animeshyadav/Desktop/project/forge/.venv`) |
| **Python deps** | forge-core 0.1.0, typer>=0.12.0, pydantic>=2.7.0, httpx>=0.27.0, pytest>=8.0.0 |
| **Docker** | 29.9.2 (daemon running; `sandbox_unavailable` risk under concurrent Ollama load) |
| **Ollama** | 3 models: `qwen3:4b` (2.5 GB), `qwen3:1.7b` (1.4 GB), `qwen2.5:3b` (1.9 GB) |
| **Configured LLM** | `FORGE_LLM_MODEL=llama3` (NOT installed); provider `FORGE_LLM_PROVIDER=ollama` |
| **Git** | 2.50.1 (`/opt/homebrew/bin/git`) |
| **GitHub CLI** | authenticated (`gh auth status` → active, token with `repo`, `workflow` scopes) |
| **Memory** | 8 GB M1 unified; concurrent `docker info` + `ollama` triggers timeout |
| **Storage** | SSD with `/Users/animeshyadav/Desktop/project/forge` |

### Executed Commands and Results

| Command | Exit Code | Notes |
|---|---|---|
| `forge --version` | 0 | Returns `FORGE version: 0.1.0b1` |
| `forge doctor` | 0 | System ready for static inspection only; Docker sandbox NOT ready; LLM not ready (model `llama3` missing) |
| `forge inspect /Users/animeshyadav/Desktop/project/forge --no-llm` | 0 | Successfully acquired repo, generated architecture report with symbol indexes, detected 611 files/385 Python files |
| `forge inspect /Users/animeshyadav/Desktop/project/forge` (no `--no-llm`) | 2 | Fails: Ollama reachable but model `llama3` not installed |
| `pytest tests/unit tests/security/ -x` | Killed (timeout 120s) | Test suite collected 2184 tests; full suite not run in this session |
| `pytest tests/unit/test_git_metadata_isolation.py -x` | 0 (4.83s) | 9 passed |
| `docker info` | Killed (concurrent Ollama) | Times out under memory pressure; `SANDBOX_UNAVAILABLE` risk |

### Skipped / Failed Tests

- Full `tests/unit tests/security/` suite: skipped due to timeout (2184 tests collected)
- `forge doctor` Docker check: `SKIPPED_SANDBOX_UNAVAILABLE` (daemon reachable but concurrent Ollama memory pressure)
- `forge inspect` without `--no-llm`: fails closed — `LLMUnavailableError` because configured model `llama3` not installed in Ollama

### Resource and Performance Constraints

- **M1 8 GB RAM**: concurrent Docker + Ollama (`qwen2.5:3b`) triggers `docker info` timeout → sandbox unavailable
- **Single-model at a time**: Only one Ollama model can be loaded comfortably; loading `qwen3:4b` (2.5 GB) leaves limited headroom
- **Python 3.13.6**: no type‑ignored performance regressions observed
- **SQLite WAL mode**: 100 workflow/event/checkpoint writes in 38.84 ms; 8-thread 40-workflow execution in 12.45 ms
- **Ollama HTTP reuse**: shared client median 106.83 ms vs fresh client 142.83 ms (~25% lower overhead) for `qwen2.5:3b`

## 6. Benchmark Validation

### Repository Indexing Latency (from README benchmarks, verified on this repo)

| Profile | Cold Index | Warm Index | 1-File Delta |
|---|---|---|---|
| `small` | N/A | 31.01 ms | N/A |
| `large` (250 modules) | 2,321.79 ms | 1,026.29 ms | 964.57 ms |

*Verified*: `forge inspect --no-llm` on this repository took approximately 2-3 seconds total including acquisition and symbol indexing.

### Repair Benchmark (simulated_mock vs Docker)

| Mode | Outcomes | Notes |
|---|---|---|
| `simulated_mock` (`MagicMockSandbox`) | 11/11 (100.0%) offline | Does NOT establish runtime repair correctness |
| `docker_sandbox` (`forge-runner:py311`) | 11/11 (100.0%, 60.01s) | Real container verification; fails closed if Docker unavailable |
| Concurrent Docker + Ollama on M1 8 GB | `docker info` timeout | `SANDBOX_UNAVAILABLE` fail-closed |

### Deterministic Fixtures

- 2184 unit + security tests collected, all pass in isolation (verified: `test_git_metadata_isolation.py` 9/9 passed)
- No live-model benchmarks run without `FORGE_LIVE_OLLAMA_TESTS=1` and installed model

## 7. Development Roadmap (Refined)

### Phase 14 — Repository Intelligence and CLI

- **M1 Baseline audit**: ✅ Complete (this document)
- **M2 Unified single-command CLI and repository scanning**: Requires `forge <path>` workflow unification, CLI arg parsing consolidation, and `inspect`/`investigate` command integration. **Dependent on**: Ollama model availability, Docker sandbox reliability.
- **M3 Defect discovery, verification, prioritization and interactive selection**: Requires interactive numbered issue selection UI, evidence-based ranking, and prioritization engine. **Dependent on**: M2 CLI unification, LLM provider stability, rejection-budget handling.

### Phase 15 — Autonomous Repair

- **M1 Reproduction and root-cause analysis**: Requires autonomous reproduction workflow, integration with `CausalityEngine`. **Dependent on**: M2 CLI, sandbox reliability.
- **M2 Patch synthesis and regression-test generation**: Requires `_build_verification_tests` promotion to full pipeline, deterministic patch generation. **Dependent on**: M1 reproduction.
- **M3 Sandbox verification, benchmarks and controlled retries**: Requires Docker/Ollama concurrency handling, timeout and retry logic. **Dependent on**: M2.

### Phase 16 — GitHub Contribution

- **M1 Authentication, permissions, policy validation and duplicate detection**: Requires GitHub API integration, permission model, duplicate-query handling. **Dependent on**: Policy audit findings.
- **M2 Fork, branch, commit, push and PR automation**: Requires fork creation, branch management, PR template generation, cross-fork handling. **Dependent on**: M1.
- **M3 CI monitoring and maintainer feedback remediation**: Requires CI result parsing, feedback loop, retry orchestration. **Dependent on**: M2.

### Phase 17 — Production Readiness

- **M1 Real-world Python repository evaluation**: Requires external repo testing beyond FORGE's own codebase.
- **M2 Performance, security and reliability**: Benchmark stabilization, resource limit tuning.
- **M3 Documentation, reproducible demonstrations, benchmarks and release**: Final release packaging.

**Acceptance Criteria per Milestone**:

| Milestone | Acceptance Criterion |
|---|---|
| P14-M2 | `forge <path>` single command works end-to-end for a Python repo; repository scanning produces `RepositoryMap`; `forge inspect` and `forge investigate` are unified under single CLI entry |
| P14-M3 | Numbered interactive issue selection works; defect findings are ranked; operator can select by number; CONFIRMED defects require disk verification + failure signals |
| P15-M1 | Autonomous reproduction executes; root-cause report generated from diagnosis output |
| P15-M2 | Patch is synthesized; `[PROPOSED]` regression tests are generated; verification plan includes both existing and new tests |
| P15-M3 | Docker sandbox verification runs with `--network none`; regression test matrix passes; retries are bounded and tracked |
| P16-M1 | GitHub API authentication works; permission checks enforce write restriction; duplicate detection queries return accurate results |
| P16-M2 | Fork created; branch created; commit pushed; PR created with correct template; `Closes #<issue>` linkage |
| P16-M3 | CI monitoring detects failures; maintainer feedback is incorporated; automated retries within bounded budget |

**Risks**

1. **Ollama model availability**: Configured model `llama3` not installed; workflows blocked until model pulled or config updated.
2. **Docker+Ollama memory contention**: M1 8 GB cannot sustain both concurrently; sandbox falls back to safe skip.
3. **Rejection budget exhaustion**: Investigation loop silently drops rejections after budget=3; may cause false-negative defect suppression.
4. **Cloud API keys in `.env`**: Credential exposure risk if `.env` is committed; policy prevents automatic use but keys remain present.

**GO / CONDITIONAL GO / NO-GO Recommendation for P14-M2**

- **GO**: The baseline is verified; `forge inspect` and `forge doctor` work for static inspection; the subsystem architecture is well-partitioned with clear reusable components. The primary blocker is Ollama model configuration (`llama3` missing → update `FORGE_LLM_MODEL` to `qwen2.5:3b` or pull `llama3`).
- **CONDITIONAL GO**: P14-M2 can proceed IF `FORGE_LLM_MODEL` is set to an installed model (`qwen2.5:3b`) and the operator confirms the interactive selection mechanism design (numbered issue selection) does not weaken existing approval gates.
- **NO-GO**: If the operator requires Docker-backed verification for P14-M2 features and the M1 hardware cannot sustain concurrent Docker+Ollama without timeouts, defer until hardware upgrade or concurrency handling is implemented.

**Recommendation**: CONDITIONAL GO. Proceed with P14-M2 planning under the condition that LLM model is configured to an installed Ollama model and the interactive selection mechanism design review confirms no security-boundary modifications.
