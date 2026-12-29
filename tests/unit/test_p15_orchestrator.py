"""Comprehensive unit and security tests for P15-M3 orchestration and verification."""

from __future__ import annotations

import difflib
from pathlib import Path
from typing import List, Optional

import pytest

from forge.benchmarks.p15_repair_benchmark import run_p15_benchmark
from forge.llm.models import LLMRequest, LLMResponse
from forge.llm.provider import LLMTimeoutError, LLMUnavailableError
from forge.sandbox.adapter import Sandbox
from forge.sandbox.models import (
    ExecutionLimits,
    ExecutionStatus,
    SandboxRequest,
    SandboxResult,
)
from forge.sandbox.runner import ReproductionHarness
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_orchestrator import (
    P15FailureCause,
    P15RepairBudgetConfig,
    P15RepairOrchestrator,
)
from forge.workflow.p15_reproduction import P15ReproductionService


class _StubSandbox(Sandbox):
    def __init__(
        self,
        *,
        available: bool = True,
        baseline_reg_stdout: str = "1 failed in 0.01s\nAssertionError",
        baseline_reg_exit: int = 1,
        patched_reg_exits: Optional[List[int]] = None,
        existing_patched_exits: Optional[List[int]] = None,
        skip_required_on_patched: bool = False,
    ) -> None:
        self.available = available
        self.baseline_reg_stdout = baseline_reg_stdout
        self.baseline_reg_exit = baseline_reg_exit
        self.patched_reg_exits = list(patched_reg_exits or [0])
        self.existing_patched_exits = list(existing_patched_exits or [0])
        self.skip_required_on_patched = skip_required_on_patched
        self._patched_reg_calls = 0
        self._existing_calls = 0

    def is_available(self) -> bool:
        return self.available

    def check_health(self):
        return (self.available, "ok" if self.available else "docker unavailable")

    def run(self, request: SandboxRequest) -> SandboxResult:
        if request.run_id == "reproduction_harness":
            return SandboxResult(
                request_id=request.request_id,
                run_id=request.run_id,
                status=ExecutionStatus.FAILED,
                exit_code=1,
                stdout="FAILED tests/test_calc.py::test_add - AssertionError\nassert add(1, 2) == 3\n1 failed in 0.01s\n",
                stderr="",
                duration_ms=5.0,
                isolation_details={"network_disabled": True},
            )
        is_baseline = request.run_id.startswith("base_")
        cmd_str = " ".join(request.command)
        is_reg = "test_p15_regression_" in cmd_str
        if is_reg:
            if is_baseline:
                code = self.baseline_reg_exit
                out = self.baseline_reg_stdout
            else:
                idx = min(self._patched_reg_calls, len(self.patched_reg_exits) - 1)
                code = self.patched_reg_exits[idx]
                self._patched_reg_calls += 1
                out = "1 skipped in 0.01s" if self.skip_required_on_patched else ("1 passed in 0.01s" if code == 0 else "1 failed in 0.01s")
        else:
            if is_baseline:
                code = 0
                out = "1 passed in 0.01s"
            else:
                idx = min(self._existing_calls, len(self.existing_patched_exits) - 1)
                code = self.existing_patched_exits[idx]
                self._existing_calls += 1
                out = "1 passed in 0.01s" if code == 0 else "1 failed in 0.01s"
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.run_id,
            status=ExecutionStatus.SUCCEEDED if code == 0 else ExecutionStatus.FAILED,
            exit_code=code,
            stdout=out,
            stderr="",
            duration_ms=5.0,
            isolation_details={"network_disabled": True},
        )


def _setup_repo(tmp_path: Path, sandbox: _StubSandbox):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b + 1\n\ndef mul(a, b):\n    return a * b\n",
        encoding="utf-8",
    )
    (repo / "tests/test_calc.py").write_text(
        "from calc import add, mul\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
        encoding="utf-8",
    )
    store = ForgeStore(db_path=tmp_path / "forge.sqlite3")
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="f_add",
            title="add off-by-one",
            description="add returns a+b+1",
            severity="high",
            confidence="high",
            affected_file="calc.py",
            start_line=1,
            end_line=2,
            defect_category="logic_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(repo),
        workspace_path=repo,
    )
    repro = P15ReproductionService(
        store=store,
        harness=ReproductionHarness(sandbox=sandbox),
        workspace_root=repo,
    )
    handoff = repro.load_handoff(persisted["run_id"])
    plan_res = repro.build_plans(handoff)[0]
    exec_res = repro.execute_plan(plan_res, repo)
    rc = repro.analyze_root_cause(handoff, plan_res, exec_res, repo_root=repo)
    repro.persist_root_cause(handoff, rc)
    return repo, store, handoff, plan_res, exec_res, rc


def _diff(old_body: str, new_body: str) -> str:
    return "".join(
        difflib.unified_diff(
            old_body.splitlines(keepends=True),
            new_body.splitlines(keepends=True),
            fromfile="a/calc.py",
            tofile="b/calc.py",
            lineterm="\n",
        )
    )


_ORIG = "def add(a, b):\n    return a + b + 1\n\ndef mul(a, b):\n    return a * b\n"
_GOOD = _diff(_ORIG, "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n")
_WRONG = _diff(_ORIG, "def add(a, b):\n    return a + b + 2\n\ndef mul(a, b):\n    return a * b\n")


def test_first_attempt_success_and_repo_integrity(tmp_path: Path) -> None:
    sbx = _StubSandbox(patched_reg_exits=[0])
    repo, store, handoff, plan_res, exec_res, rc = _setup_repo(tmp_path, sbx)
    before = compute_content_manifest_digest(repo)

    orch = P15RepairOrchestrator(store=store, workspace_root=repo, sandbox=sbx)
    session = orch.run_repair_session(
        handoff, plan_res, exec_res, rc, repo, candidate_diffs=[_GOOD], patch_provenance="deterministic"
    )
    assert session.status == "VERIFIED_FIXED"
    assert len(session.attempts) == 1
    assert session.remaining_attempts == 2
    assert session.final_dossier is not None
    assert compute_content_manifest_digest(repo) == before


def test_failed_attempt_followed_by_successful_retry_and_duplicate_rejection(tmp_path: Path) -> None:
    sbx = _StubSandbox(patched_reg_exits=[1, 0])
    repo, store, handoff, plan_res, exec_res, rc = _setup_repo(tmp_path, sbx)
    orch = P15RepairOrchestrator(store=store, workspace_root=repo, sandbox=sbx)

    session = orch.run_repair_session(
        handoff,
        plan_res,
        exec_res,
        rc,
        repo,
        candidate_diffs=[_WRONG, _WRONG, _GOOD],
        patch_provenance="deterministic",
    )
    assert session.status == "VERIFIED_FIXED"
    assert len(session.attempts) == 3
    assert session.attempts[0].failure_cause == P15FailureCause.WRONG_PATCH
    assert session.attempts[1].failure_cause == P15FailureCause.DUPLICATE_PATCH
    assert session.attempts[2].failure_cause == P15FailureCause.NONE
    assert session.remaining_attempts == 0


def test_exhausted_attempts_and_provider_failures(tmp_path: Path) -> None:
    sbx = _StubSandbox(patched_reg_exits=[1, 1, 1])
    repo, store, handoff, plan_res, exec_res, rc = _setup_repo(tmp_path, sbx)
    orch = P15RepairOrchestrator(
        store=store, workspace_root=repo, sandbox=sbx, budget=P15RepairBudgetConfig(max_attempts=2)
    )
    s1 = orch.run_repair_session(
        handoff, plan_res, exec_res, rc, repo, candidate_diffs=[_WRONG, _diff(_ORIG, "def add(a, b):\n    return a + b + 3\n\ndef mul(a, b):\n    return a * b\n")]
    )
    assert s1.status == "EXHAUSTED"
    assert len(s1.attempts) == 2

    class _TimeoutProvider:
        def is_available(self) -> bool:
            return True

        def generate(self, request: LLMRequest) -> LLMResponse:
            raise LLMTimeoutError("timed out")

    s2 = orch.run_repair_session(
        handoff, plan_res, exec_res, rc, repo, provider=_TimeoutProvider(), provider_name="ollama"
    )
    assert s2.status == "BLOCKED"
    assert s2.attempts[0].failure_cause == P15FailureCause.PROVIDER_TIMEOUT


def test_missing_dependency_required_skip_and_infra_failure(tmp_path: Path) -> None:
    sbx_dep = _StubSandbox(baseline_reg_stdout="ModuleNotFoundError: No module named 'pytest_mock'")
    repo, store, handoff, plan_res, exec_res, rc = _setup_repo(tmp_path / "d", sbx_dep)
    orch = P15RepairOrchestrator(store=store, workspace_root=repo, sandbox=sbx_dep)
    s_dep = orch.run_repair_session(handoff, plan_res, exec_res, rc, repo, candidate_diffs=[_GOOD])
    assert s_dep.status == "BLOCKED"
    assert s_dep.attempts[0].failure_cause == P15FailureCause.MISSING_DEPENDENCY

    sbx_skip = _StubSandbox(skip_required_on_patched=True)
    repo2, store2, handoff2, plan_res2, exec_res2, rc2 = _setup_repo(tmp_path / "s", sbx_skip)
    orch2 = P15RepairOrchestrator(store=store2, workspace_root=repo2, sandbox=sbx_skip)
    s_skip = orch2.run_repair_session(handoff2, plan_res2, exec_res2, rc2, repo2, candidate_diffs=[_GOOD])
    assert s_skip.attempts[0].verification_status == "REJECTED"

    sbx_down = _StubSandbox()
    repo3, store3, handoff3, plan_res3, exec_res3, rc3 = _setup_repo(tmp_path / "i", sbx_down)
    sbx_down.available = False
    orch3 = P15RepairOrchestrator(store=store3, workspace_root=repo3, sandbox=sbx_down)
    s_down = orch3.run_repair_session(handoff3, plan_res3, exec_res3, rc3, repo3, candidate_diffs=[_GOOD])
    assert s_down.status == "SANDBOX_UNAVAILABLE"


def test_restart_recovery_tamper_detection_and_cancellation(tmp_path: Path) -> None:
    sbx = _StubSandbox(patched_reg_exits=[1, 0])
    repo, store, handoff, plan_res, exec_res, rc = _setup_repo(tmp_path, sbx)
    orch = P15RepairOrchestrator(store=store, workspace_root=repo, sandbox=sbx)

    # Cancel after 0 attempts
    cancelled = orch.run_repair_session(
        handoff, plan_res, exec_res, rc, repo, candidate_diffs=[_GOOD], cancel_check=lambda: True
    )
    assert cancelled.status == "CANCELLED"

    # Run 1 wrong attempt (simulating interruption before attempt 2), then resume
    orch_one = P15RepairOrchestrator(
        store=store, workspace_root=repo, sandbox=sbx, budget=P15RepairBudgetConfig(max_attempts=1)
    )
    s_partial = orch_one.run_repair_session(handoff, plan_res, exec_res, rc, repo, candidate_diffs=[_WRONG])
    assert len(s_partial.attempts) == 1
    s_partial.status = "IN_PROGRESS"
    s_partial.remaining_attempts = 1
    orch_one.persist_repair_session(handoff, s_partial)

    reloaded = P15RepairOrchestrator(store=ForgeStore(db_path=store.db_path), workspace_root=repo, sandbox=sbx)
    loaded_session = reloaded.load_repair_session(handoff.run_id)
    assert loaded_session is not None
    resumed = reloaded.run_repair_session(
        handoff,
        plan_res,
        exec_res,
        rc,
        repo,
        candidate_diffs=[_WRONG, _GOOD],
        existing_session=loaded_session,
    )
    assert resumed.status == "VERIFIED_FIXED"
    assert len(resumed.attempts) == 2

    # Tampered session digest fails closed
    conn = store._conn()
    try:
        with conn:
            conn.execute(
                "UPDATE evidence SET content = replace(content, ?, ?) WHERE run_id = ? AND provenance = ?",
                ("VERIFIED_FIXED", "TAMPERED_STATUS", handoff.run_id, "forge:p15:repair_session"),
            )
    finally:
        conn.close()
    with pytest.raises(ValueError, match="digest"):
        reloaded.load_repair_session(handoff.run_id)


def test_p15_benchmark_suite_runs_cleanly(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    from forge.benchmarks.p15_repair_benchmark import _TrustedFixtureSubprocessRunner

    # Ensure credentials in host env are never leaked into fixture subprocesses
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret_benchmark_leak_test")
    monkeypatch.setenv("FORGE_GITHUB_TOKEN", "ghp_secret_forge_leak_test")
    monkeypatch.setenv("GEMINI_API_KEY", "AIza_secret_gemini_leak_test")

    runner = _TrustedFixtureSubprocessRunner(allowed_root=tmp_path)
    ws = tmp_path / "fixture"
    ws.mkdir()
    (ws / "check_env.py").write_text(
        "import os; assert 'GITHUB_TOKEN' not in os.environ; assert 'FORGE_GITHUB_TOKEN' not in os.environ; assert 'GEMINI_API_KEY' not in os.environ\n",
        encoding="utf-8",
    )
    res = runner.run(
        SandboxRequest(
            request_id="req_env",
            run_id="run_env",
            workspace_path=ws,
            command=["python", "check_env.py"],
        )
    )
    assert res.exit_code == 0
    assert res.isolation_established is False
    assert res.runtime_metadata["network_disabled"] is False
    assert res.runtime_metadata["sandbox_isolated"] is False

    # Refuse execution outside allowed fixture root
    with pytest.raises(ValueError, match="refuses to execute outside"):
        runner.run(
            SandboxRequest(
                request_id="req_esc",
                run_id="run_esc",
                workspace_path=Path("/tmp"),
                command=["python", "-c", "pass"],
            )
        )

    report = run_p15_benchmark()
    assert report.total_defect_scenarios == 10
    assert report.total_negative_controls == 3
    assert report.false_acceptance == "0/13"
    assert report.overall_repair_success == "9/10"
    assert report.benchmark_mode == "deterministic_fixture_candidates"
