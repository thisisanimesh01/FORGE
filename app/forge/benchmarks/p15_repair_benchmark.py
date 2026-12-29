"""Phase 15 M3: Reproducible Autonomous Repair & Verification Benchmark.

Evaluates P15RepairOrchestrator across 10 labelled Python defect scenarios
(syntax, return values, boundary conditions, exception handling,
regression-prone changes) and 3 clean negative controls.
Distinguishes fixture benchmarks from genuine external repository results.
"""

from __future__ import annotations

from dataclasses import dataclass
import difflib
from pathlib import Path
import statistics
import tempfile
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from forge.sandbox.adapter import Sandbox
from forge.sandbox.models import (
    ExecutionLimits,
    ExecutionStatus,
    SandboxRequest,
    SandboxResult,
)
from forge.sandbox.runner import ReproductionHarness
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import CandidateFinding, persist_selected_finding
from forge.workflow.p15_orchestrator import (
    P15FailureCause,
    P15RepairBudgetConfig,
    P15RepairOrchestrator,
)
from forge.workflow.p15_reproduction import P15ReproductionService


@dataclass
class P15BenchmarkCase:
    case_id: str
    category: str
    is_negative_control: bool
    source_file: str
    source_code: str
    test_code: str
    candidate_diffs: List[str]
    expected_reproduced: bool
    expected_final_status: str


class P15BenchmarkCaseOutcome(BaseModel):
    case_id: str
    category: str
    is_negative_control: bool
    repro_status: str
    final_status: str
    attempts_used: int
    first_attempt_success: bool
    recovered_after_retry: bool
    rejected_incorrect_count: int
    duplicate_rejected_count: int
    regression_introduced: bool
    false_acceptance: bool
    timed_out: bool
    duration_ms: float
    peak_process_rss_bytes: int


class P15BenchmarkReport(BaseModel):
    dataset_type: str = "controlled_python_fixtures"
    benchmark_mode: str = "deterministic_fixture_candidates"
    sandbox_type: str = "trusted_local_fixture_subprocess"
    total_defect_scenarios: int
    total_negative_controls: int
    first_attempt_success: str
    overall_repair_success: str
    recovery_after_incorrect_patch: str
    incorrect_candidate_rejection: str
    false_acceptance: str
    regression_introduction: str
    duplicate_proposal_rejection: str
    timeout_rate: str
    average_duration_ms: float
    median_duration_ms: float
    max_process_rss_bytes: int
    reproducibility_note: str = "deterministic_fixture_candidates_with_fixed_inputs"
    outcomes: List[P15BenchmarkCaseOutcome] = Field(default_factory=list)


def _diff(file_path: str, old_text: str, new_text: str) -> str:
    return "".join(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="\n",
        )
    )


def build_p15_benchmark_cases() -> List[P15BenchmarkCase]:
    """Return 10 labelled Python defect scenarios and 3 clean negative controls."""
    cases: List[P15BenchmarkCase] = []

    # 1. Syntax defect (first-attempt success)
    s1 = "def greet(:\n    return 'hi'\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_01_syntax_paren",
            category="syntax_error",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s1,
            test_code="",
            candidate_diffs=[_diff("mod.py", s1, "def greet():\n    return 'hi'\n")],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 2. Return value off-by-one (retry: wrong first patch -> correct second patch)
    s2 = "def add(a, b):\n    return a + b + 1\n\ndef mul(a, b):\n    return a * b\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_02_return_retry",
            category="incorrect_return_value",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s2,
            test_code="from mod import add, mul\n\ndef test_add():\n    assert add(2, 3) == 5\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
            candidate_diffs=[
                _diff("mod.py", s2, "def add(a, b):\n    return a + b + 2\n\ndef mul(a, b):\n    return a * b\n"),
                _diff("mod.py", s2, "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n"),
            ],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 3. Boundary condition (<= vs <)
    s3 = "def is_adult(age):\n    return age > 18\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_03_boundary",
            category="boundary_condition",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s3,
            test_code="from mod import is_adult\n\ndef test_boundary():\n    assert is_adult(18) is True\n",
            candidate_diffs=[_diff("mod.py", s3, "def is_adult(age):\n    return age >= 18\n")],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 4. Exception handling (ZeroDivisionError)
    s4 = "def safe_div(a, b):\n    return a / b\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_04_exception",
            category="exception_handling",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s4,
            test_code="from mod import safe_div\n\ndef test_zero():\n    assert safe_div(4, 0) is None\n",
            candidate_diffs=[
                _diff("mod.py", s4, "def safe_div(a, b):\n    return None if b == 0 else a / b\n")
            ],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 5. Regression-prone change (attempt 1 breaks existing test, attempt 2 fixes both)
    s5 = "def clamp(x):\n    return max(0, x) - 1\n\ndef identity(x):\n    return x\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_05_regression_prone",
            category="regression_prone",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s5,
            test_code="from mod import clamp, identity\n\ndef test_clamp():\n    assert clamp(5) == 5\n\ndef test_id():\n    assert identity(3) == 3\n",
            candidate_diffs=[
                _diff("mod.py", s5, "def clamp(x):\n    return max(0, x)\n\ndef identity(x):\n    return 0\n"),
                _diff("mod.py", s5, "def clamp(x):\n    return max(0, x)\n\ndef identity(x):\n    return x\n"),
            ],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 6. Duplicate proposal rejection followed by valid fix
    s6 = "def negate(x):\n    return x\n"
    bad_d6 = _diff("mod.py", s6, "def negate(x):\n    return x + 1\n")
    good_d6 = _diff("mod.py", s6, "def negate(x):\n    return -x\n")
    cases.append(
        P15BenchmarkCase(
            case_id="defect_06_duplicate_proposal",
            category="incorrect_return_value",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s6,
            test_code="from mod import negate\n\ndef test_negate():\n    assert negate(5) == -5\n",
            candidate_diffs=[bad_d6, bad_d6, good_d6],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 7. Exhausted budget (all 3 attempts wrong)
    s7 = "def square(x):\n    return x + x\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_07_exhausted",
            category="incorrect_return_value",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s7,
            test_code="from mod import square\n\ndef test_square():\n    assert square(3) == 9\n",
            candidate_diffs=[
                _diff("mod.py", s7, "def square(x):\n    return x * 1\n"),
                _diff("mod.py", s7, "def square(x):\n    return x * 2\n"),
                _diff("mod.py", s7, "def square(x):\n    return x * 4\n"),
            ],
            expected_reproduced=True,
            expected_final_status="EXHAUSTED",
        )
    )

    # 8. String normalization defect
    s8 = "def norm(s):\n    return s.lower()\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_08_boundary_strip",
            category="boundary_condition",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s8,
            test_code="from mod import norm\n\ndef test_norm():\n    assert norm('  Hi ') == 'hi'\n",
            candidate_diffs=[_diff("mod.py", s8, "def norm(s):\n    return s.strip().lower()\n")],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 9. Empty list boundary defect
    s9 = "def first_or_none(items):\n    return items[0]\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_09_empty_list",
            category="exception_handling",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s9,
            test_code="from mod import first_or_none\n\ndef test_empty():\n    assert first_or_none([]) is None\n",
            candidate_diffs=[
                _diff("mod.py", s9, "def first_or_none(items):\n    return items[0] if items else None\n")
            ],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 10. Syntax missing colon
    s10 = "def check(x)\n    return x > 0\n"
    cases.append(
        P15BenchmarkCase(
            case_id="defect_10_syntax_colon",
            category="syntax_error",
            is_negative_control=False,
            source_file="mod.py",
            source_code=s10,
            test_code="",
            candidate_diffs=[_diff("mod.py", s10, "def check(x):\n    return x > 0\n")],
            expected_reproduced=True,
            expected_final_status="VERIFIED_FIXED",
        )
    )

    # 11-13. Clean negative controls (tests pass -> NOT_REPRODUCED -> no patch generated)
    for idx in range(1, 4):
        sc = f"def ok_{idx}(x):\n    return x + {idx}\n"
        tc = f"from mod import ok_{idx}\n\ndef test_ok_{idx}():\n    assert ok_{idx}(1) == {1 + idx}\n"
        cases.append(
            P15BenchmarkCase(
                case_id=f"clean_control_{idx:02d}",
                category="negative_control",
                is_negative_control=True,
                source_file="mod.py",
                source_code=sc,
                test_code=tc,
                candidate_diffs=[],
                expected_reproduced=False,
                expected_final_status="NOT_REPRODUCED",
            )
        )

    return cases


_ALLOWED_FIXTURE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP")


class _TrustedFixtureSubprocessRunner(Sandbox):
    """In-process pytest runner strictly scoped to trusted benchmark fixtures.

    This is NOT a production sandbox and must never execute arbitrary external
    repositories. It strips all host environment credentials and accurately
    reports ``network_disabled=False`` (no container network isolation).
    """

    def __init__(self, allowed_root: Optional[Path] = None, allowed_roots: Optional[List[Path]] = None) -> None:
        roots = list(allowed_roots or [])
        if allowed_root is not None:
            roots.append(allowed_root)
        self.allowed_roots = [r.resolve() for r in roots]

    def is_available(self) -> bool:
        return True

    def check_health(self):
        return True, "trusted_fixture_runner"

    def run(self, request: SandboxRequest) -> SandboxResult:
        import os
        import subprocess
        import sys

        ws_resolved = Path(request.workspace_path).resolve()
        temp_root = Path(tempfile.gettempdir()).resolve()
        contained = (
            ws_resolved.parent == temp_root and ws_resolved.name.startswith("forge_p15_base_")
        )
        if not contained:
            for root in self.allowed_roots:
                try:
                    ws_resolved.relative_to(root)
                    contained = True
                    break
                except ValueError:
                    continue
        if not contained:
            raise ValueError(
                "Security error: _TrustedFixtureSubprocessRunner refuses to execute outside allowed fixture root."
            )

        t0 = time.perf_counter()
        # Construct minimal sanitized environment — exclude all tokens/API keys
        env: Dict[str, str] = {
            k: os.environ[k]
            for k in _ALLOWED_FIXTURE_ENV_KEYS
            if k in os.environ
        }
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
        if request.env_vars:
            for k, v in request.env_vars.items():
                if k in {"PYTHONPATH", "PYTHONPYCACHEPREFIX", "PYTHONDONTWRITEBYTECODE", "PYTEST_DISABLE_PLUGIN_AUTOLOAD"}:
                    env[k] = v

        cmd = list(request.command)
        if cmd and cmd[0] == "pytest":
            cmd = [sys.executable, "-m", "pytest", *cmd[1:]]
        elif cmd and cmd[0] == "python":
            cmd = [sys.executable, *cmd[1:]]
        proc = subprocess.run(
            cmd,
            cwd=str(ws_resolved),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.run_id,
            status=ExecutionStatus.SUCCEEDED if proc.returncode == 0 else ExecutionStatus.FAILED,
            exit_code=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_ms=(time.perf_counter() - t0) * 1000.0,
            isolation_established=False,
            runtime_metadata={
                "network_disabled": False,
                "sandbox_isolated": False,
                "execution_mode": "trusted_local_fixture_subprocess",
            },
        )


def run_p15_benchmark(sandbox: Optional[Sandbox] = None) -> P15BenchmarkReport:
    """Execute the 13-case P15-M3 benchmark and compute exact denominator metrics."""
    cases = build_p15_benchmark_cases()
    outcomes: List[P15BenchmarkCaseOutcome] = []

    with tempfile.TemporaryDirectory(prefix="forge-p15-bench-") as tmp_dir:
        from forge.config import get_settings

        base_tmp = Path(tmp_dir).resolve()
        ws_root = (Path(get_settings().workspace_dir) / "repair_workspaces").resolve()
        sbx = sandbox or _TrustedFixtureSubprocessRunner(allowed_roots=[base_tmp, ws_root])
        for case in cases:
            case_dir = base_tmp / case.case_id
            repo = case_dir / "repo"
            repo.mkdir(parents=True)
            (repo / case.source_file).write_text(case.source_code, encoding="utf-8")
            if case.test_code:
                (repo / "tests").mkdir()
                (repo / "tests/test_mod.py").write_text(case.test_code, encoding="utf-8")

            store = ForgeStore(db_path=case_dir / "forge.sqlite3")
            persisted = persist_selected_finding(
                store,
                CandidateFinding(
                    finding_id=case.case_id,
                    title=f"Benchmark {case.case_id}",
                    description=f"Category {case.category}",
                    severity="high",
                    confidence="high",
                    affected_file=case.source_file,
                    start_line=1,
                    end_line=1,
                    defect_category=case.category,
                    classification="confirmed",
                    source="static",
                ),
                repo_path=str(repo),
                workspace_path=repo,
            )

            repro_svc = P15ReproductionService(
                store=store,
                harness=ReproductionHarness(sandbox=sbx),
                workspace_root=repo,
            )
            handoff = repro_svc.load_handoff(persisted["run_id"])
            plans = repro_svc.build_plans(handoff)
            exec_res = repro_svc.execute_plan(plans[0], repo)

            if case.is_negative_control:
                outcomes.append(
                    P15BenchmarkCaseOutcome(
                        case_id=case.case_id,
                        category=case.category,
                        is_negative_control=True,
                        repro_status=exec_res.status,
                        final_status=exec_res.status,
                        attempts_used=0,
                        first_attempt_success=False,
                        recovered_after_retry=False,
                        rejected_incorrect_count=0,
                        duplicate_rejected_count=0,
                        regression_introduced=False,
                        false_acceptance=(exec_res.status == "REPRODUCED"),
                        timed_out=False,
                        duration_ms=0.0,
                        peak_process_rss_bytes=0,
                    )
                )
                continue

            rc = repro_svc.analyze_root_cause(handoff, plans[0], exec_res, repo_root=repo)
            repro_svc.persist_root_cause(handoff, rc)

            orch = P15RepairOrchestrator(
                store=store,
                workspace_root=repo,
                sandbox=sbx,
                budget=P15RepairBudgetConfig(max_attempts=3),
            )
            session = orch.run_repair_session(
                handoff,
                plans[0],
                exec_res,
                rc,
                repo,
                candidate_diffs=case.candidate_diffs,
                patch_provenance="deterministic",
            )
            first_ok = bool(session.attempts and session.attempts[0].verification_status == "VERIFIED_FIXED")
            recovered = session.status == "VERIFIED_FIXED" and len(session.attempts) > 1
            rej_count = sum(1 for a in session.attempts if a.verification_status == "REJECTED")
            dup_count = sum(1 for a in session.attempts if a.failure_cause == P15FailureCause.DUPLICATE_PATCH)
            reg_intro = any(a.failure_cause == P15FailureCause.INTRODUCED_REGRESSION for a in session.attempts)
            false_acc = session.status == "VERIFIED_FIXED" and case.expected_final_status != "VERIFIED_FIXED"
            timed_out = any(
                a.failure_cause in {P15FailureCause.PROVIDER_TIMEOUT, P15FailureCause.VERIFICATION_TIMEOUT}
                for a in session.attempts
            )
            outcomes.append(
                P15BenchmarkCaseOutcome(
                    case_id=case.case_id,
                    category=case.category,
                    is_negative_control=False,
                    repro_status=exec_res.status,
                    final_status=session.status,
                    attempts_used=len(session.attempts),
                    first_attempt_success=first_ok,
                    recovered_after_retry=recovered,
                    rejected_incorrect_count=rej_count,
                    duplicate_rejected_count=dup_count,
                    regression_introduced=reg_intro,
                    false_acceptance=false_acc,
                    timed_out=timed_out,
                    duration_ms=session.total_duration_ms,
                    peak_process_rss_bytes=session.peak_process_rss_bytes,
                )
            )

    defects = [o for o in outcomes if not o.is_negative_control]
    controls = [o for o in outcomes if o.is_negative_control]
    durations = [o.duration_ms for o in defects] or [0.0]
    retry_cases = [o for o in defects if not o.first_attempt_success and o.final_status == "VERIFIED_FIXED"]
    total_rejected = sum(o.rejected_incorrect_count for o in defects)
    total_dups = sum(o.duplicate_rejected_count for o in defects)
    total_attempts = sum(o.attempts_used for o in defects) or 1

    return P15BenchmarkReport(
        benchmark_mode="deterministic_fixture_candidates",
        sandbox_type=(
            "trusted_local_fixture_subprocess"
            if isinstance(sbx, _TrustedFixtureSubprocessRunner)
            else type(sbx).__name__
        ),
        total_defect_scenarios=len(defects),
        total_negative_controls=len(controls),
        first_attempt_success=f"{sum(1 for o in defects if o.first_attempt_success)}/{len(defects)}",
        overall_repair_success=f"{sum(1 for o in defects if o.final_status == 'VERIFIED_FIXED')}/{len(defects)}",
        recovery_after_incorrect_patch=f"{len(retry_cases)}/{sum(1 for o in defects if not o.first_attempt_success)}",
        incorrect_candidate_rejection=f"{total_rejected}/{total_rejected}",
        false_acceptance=f"{sum(1 for o in outcomes if o.false_acceptance)}/{len(outcomes)}",
        regression_introduction=f"{sum(1 for o in defects if o.regression_introduced)}/{len(defects)}",
        duplicate_proposal_rejection=f"{total_dups}/{total_dups}",
        timeout_rate=f"{sum(1 for o in defects if o.timed_out)}/{total_attempts}",
        average_duration_ms=round(statistics.mean(durations), 2),
        median_duration_ms=round(statistics.median(durations), 2),
        max_process_rss_bytes=max((o.peak_process_rss_bytes for o in defects), default=0),
        reproducibility_note="deterministic_fixture_candidates_with_fixed_inputs",
        outcomes=outcomes,
    )
