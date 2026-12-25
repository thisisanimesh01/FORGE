# FORGE — Baseline Engineering Audit & Validation Plan

**Project:** FORGE (`0.1.0b1`)  
**Repository:** `https://github.com/thisisanimesh01/FORGE`  
**Tracking Issue:** [#23](https://github.com/thisisanimesh01/FORGE/issues/23)  
**Baseline `main` / `origin/main` SHA:** `f28da4fc9bbf4e3ed938a008815ada67cf3387b6`  
**Validation Branch:** `engineering/forge-placement-readiness`  
**Hardware / OS:** Apple MacBook Air M1 (8 GB unified memory), macOS, Python 3.13.6  

---

## 1. Baseline Verification Snapshot

| Check | Baseline Result | Notes |
| :--- | :--- | :--- |
| `pytest tests` (offline, from repo root) | `2,169 passed, 8 skipped, 0 failed` (2,177 collected) | 3 Docker tests skipped (daemon not running); 3 Ollama live tests skipped (opt-in); 2 unit Docker-gated skips |
| `pytest tests/integration/test_ollama_live_validation.py` (`FORGE_LIVE_OLLAMA_TESTS=1`, `FORGE_LLM_MODEL=qwen2.5:3b`) | `3 passed in 5.82s` | Verified against local Ollama (`http://localhost:11434`) |
| `python -m pip_audit -r requirements/constraints.txt` | `No known vulnerabilities found` | 0 CVEs across pinned runtime & dev constraints |
| `python -m compileall -q app/forge` | Exit code `0` | All 80,432 lines across `app/forge/` compile cleanly |
| Source secret pattern scan | `0` real credentials leaked | 3 synthetic `sk-...` test fixtures in redaction tests |
| Local Ollama inventory | `qwen3:4b` (2.5 GB), `qwen2.5:3b` (1.9 GB), `qwen3:1.7b` (1.4 GB) | Suitable for 8 GB unified memory |
| Docker Engine | Not running (`docker.sock` absent) | Fail-closed policy active; host execution refused |

---

## 2. Classified Baseline Findings

### P1 (High)
1. **Environment-dependent unit test (`tests/unit/test_deterministic_edit_anchoring.py:606-633`)**: `test_original_fixture_and_historical_audit_records_unchanged` inspects `settings.db_path` in the current working directory and asserts `len(wfs) >= 5`. When an empty `forge.sqlite3` exists in `cwd`, this unit test fails (`assert 0 >= 5`). Unit tests must be deterministic and isolated from developer-local database state.
2. **Missing standard `--version` / `-V` CLI flag (`app/forge/cli.py`)**: `forge version` works, but `forge --version` exits with code 2 (`No such option: --version`).

### P2 (Medium)
3. **Misleading `forge doctor` inference readiness label (`app/forge/cli.py`, `app/forge/diagnostics.py`)**: `forge doctor` prints `Local Inference: [READY]` even when `llm_provider == "fake"` (offline deterministic mock, not live local Ollama).
4. **Oversized CLI module (`app/forge/cli.py`, 4,831 lines / 97 commands)**: Monolithic CLI file; functional and tested, but warrants targeted UX/help/version/interruption hardening without destabilizing public CLI contracts.
5. **Apple M1 8 GB model recommendations misaligned (`README.md`, `app/forge/llm/factory.py`)**: README recommends 7B/8B models (`deepseek-r1:8b`, `qwen2.5-coder:7b`) that leave minimal headroom on 8 GB unified memory, while `factory.py` defaults Ollama to `llama3`. Tiered lightweight/standard/high-resource configs backed by local measurements are needed.
6. **Historical test count drift (`README.md`, `docs/phase13/FORGE_FINAL_RELEASE_REPORT.md`)**: Documents `2,169 passed, 2 skipped` (2,171 total) whereas current suite collects 2,177 tests (`2,169 passed, 8 skipped` offline).

### P3 (Low)
7. **Legacy cloud provider descriptions in `app/forge/config.py`**: `ForgeSettings.llm_provider` description lists cloud providers alongside `ollama` and `fake`, even though `allow_cloud_fallback=False` is strictly enforced.

---

## 3. Execution Plan (Workstreams)

- **FORGE-READY-01**: Baseline audit and persistent engineering plan *(Complete)*
- **FORGE-READY-02**: Architecture, repository intelligence, and investigation/repair validation & targeted fixes
- **FORGE-READY-03**: Security threat model, credential/Git-history scan, and state-machine/recovery validation
- **FORGE-READY-04**: Automated testing, coverage analysis, and quality gates
- **FORGE-READY-05**: Local Ollama / M1 8 GB optimization, performance benchmarks, and real-world defect repair benchmarks
- **FORGE-READY-06**: Reproducible end-to-end demonstration and CLI/developer experience validation
- **FORGE-READY-07**: Documentation, README redesign, Mermaid diagrams, and placement-readiness guide (`docs/PLACEMENT_READINESS.md`)
- **FORGE-READY-08**: Final BEFORE-vs-AFTER engineering audit (`docs/FORGE_PLACEMENT_FINAL_AUDIT.md`), PR creation, and CI verification
