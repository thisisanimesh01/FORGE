"""Unit and security tests for P15-M2 Intelligent Patch Generation and Regression Testing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import difflib
from pathlib import Path
from typing import Any, List, Optional

import pytest

from forge.llm.models import LLMRequest, LLMResponse
from forge.repair_execution.approval import compute_plan_digest
from forge.repair_execution.schemas import ApprovalStatus, RepairApproval
from forge.sandbox.adapter import Sandbox
from forge.sandbox.contracts import ReproductionRequest
from forge.sandbox.models import (
    ExecutionLimits,
    ExecutionStatus,
    FailureClassification,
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
from forge.workflow.p15_repair import (
    P15RepairHandoffError,
    P15RepairService,
)
from forge.workflow.p15_reproduction import P15ReproductionService


class _ScriptedSandbox(Sandbox):
    """Deterministic sandbox stub for offline unit tests."""

    def __init__(
        self,
        *,
        available: bool = True,
        repro_stdout: str = "",
        repro_stderr: str = "",
        repro_exit: int = 1,
        baseline_reg_exit: int = 1,
        patched_reg_exit: int = 0,
        existing_baseline_exit: int = 0,
        existing_patched_exit: int = 0,
    ) -> None:
        self.available = available
        self.repro_stdout = repro_stdout
        self.repro_stderr = repro_stderr
        self.repro_exit = repro_exit
        self.baseline_reg_exit = baseline_reg_exit
        self.patched_reg_exit = patched_reg_exit
        self.existing_baseline_exit = existing_baseline_exit
        self.existing_patched_exit = existing_patched_exit

    def is_available(self) -> bool:
        return self.available

    def check_health(self):
        return (self.available, "ok" if self.available else "docker daemon stopped")

    def execute_reproduction(
        self,
        request: ReproductionRequest,
        workspace_path: Path,
        limits: Optional[ExecutionLimits] = None,
    ) -> SandboxResult:
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.plan_id,
            status=ExecutionStatus.FAILED if self.repro_exit != 0 else ExecutionStatus.PASSED,
            exit_code=self.repro_exit,
            stdout=self.repro_stdout,
            stderr=self.repro_stderr,
            duration_ms=12.0,
            isolation_details={"network_disabled": True, "image": "python:3.11-slim"},
        )

    def run(self, request: SandboxRequest) -> SandboxResult:
        if request.run_id == "reproduction_harness":
            return SandboxResult(
                request_id=request.request_id,
                run_id=request.run_id,
                status=ExecutionStatus.FAILED if self.repro_exit != 0 else ExecutionStatus.PASSED,
                exit_code=self.repro_exit,
                stdout=self.repro_stdout,
                stderr=self.repro_stderr,
                duration_ms=12.0,
                isolation_details={"network_disabled": True, "image": "python:3.11-slim"},
            )
        is_baseline = request.run_id.startswith("base_")
        cmd_str = " ".join(request.command)
        is_reg = "test_p15_regression_" in cmd_str
        if is_reg:
            code = self.baseline_reg_exit if is_baseline else self.patched_reg_exit
        else:
            code = self.existing_baseline_exit if is_baseline else self.existing_patched_exit
        return SandboxResult(
            request_id=request.request_id,
            run_id=request.run_id,
            status=ExecutionStatus.SUCCEEDED if code == 0 else ExecutionStatus.FAILED,
            exit_code=code,
            stdout="1 passed in 0.01s" if code == 0 else "1 failed in 0.01s\nAssertionError",
            stderr="",
            duration_ms=10.0,
            isolation_details={"network_disabled": True},
        )


def _setup_runtime_repo(tmp_path: Path, *, sandbox: _ScriptedSandbox):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b + 1\n\ndef multiply(a, b):\n    return a * b\n",
        encoding="utf-8",
    )
    (repo / "tests/test_calc.py").write_text(
        "from calc import add, multiply\n\n"
        "def test_add():\n    assert add(1, 2) == 3\n\n"
        "def test_multiply():\n    assert multiply(2, 3) == 6\n",
        encoding="utf-8",
    )
    store = ForgeStore(db_path=tmp_path / "forge.sqlite3")
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="f_add",
            title="add returns off-by-one",
            description="add(a, b) returns a + b + 1 instead of a + b",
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
    harness = ReproductionHarness(sandbox=sandbox)
    repro_svc = P15ReproductionService(store=store, harness=harness, workspace_root=repo)
    handoff = repro_svc.load_handoff(persisted["run_id"])
    plans = repro_svc.build_plans(handoff)
    plan_res = plans[0]
    exec_res = repro_svc.execute_plan(plan_res, repo)
    rc_report = repro_svc.analyze_root_cause(handoff, plan_res, exec_res, repo_root=repo)
    repro_svc.persist_root_cause(handoff, rc_report)
    return repo, store, handoff, plan_res, exec_res, rc_report


def _calc_fix_diff() -> str:
    old = [
        "def add(a, b):\n",
        "    return a + b + 1\n",
        "\n",
        "def multiply(a, b):\n",
        "    return a * b\n",
    ]
    new = [
        "def add(a, b):\n",
        "    return a + b\n",
        "\n",
        "def multiply(a, b):\n",
        "    return a * b\n",
    ]
    return "".join(difflib.unified_diff(old, new, fromfile="a/calc.py", tofile="b/calc.py", lineterm="\n"))


def _repro_sandbox_for_calc() -> _ScriptedSandbox:
    return _ScriptedSandbox(
        repro_stdout="FAILED tests/test_calc.py::test_add - AssertionError\nassert add(1, 2) == 3\n1 failed in 0.02s\n",
        repro_exit=1,
    )


def test_valid_handoff_repair_and_persistence(tmp_path: Path) -> None:
    sandbox = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sandbox)
    before_digest = compute_content_manifest_digest(repo)

    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sandbox)
    svc.validate_reproduction_to_repair_handoff(handoff, plan_res, exec_res, rc, repo_root=repo)
    repair_plan = svc.build_repair_plan(handoff, rc, repo_root=repo)
    assert repair_plan.approval_required is True
    assert repair_plan.execution_permitted is False

    patch, patch_rec, _ = svc.generate_candidate_patch(
        handoff, rc, repair_plan, repo, custom_diff=_calc_fix_diff(), patch_provenance="deterministic"
    )
    reg_test = svc.generate_regression_test(handoff, plan_res, rc, repo)
    dossier = svc.verify_candidate_repair(
        handoff, plan_res, rc, repair_plan, patch, patch_rec, reg_test, repo
    )
    assert dossier.actual_verification_status == "VERIFIED_FIXED"
    assert dossier.approval_required is True
    assert dossier.approval_status == "pending"
    assert dossier.before_and_after_results is not None
    assert dossier.before_and_after_results.baseline_failure_evidence.outcome == "failed"
    assert dossier.before_and_after_results.patched_passing_evidence.outcome == "passed"
    assert compute_content_manifest_digest(repo) == before_digest

    svc.persist_repair_dossier(handoff, dossier)
    # Restart recovery via fresh store & service
    restarted_store = ForgeStore(db_path=store.db_path)
    restarted_svc = P15RepairService(store=restarted_store, workspace_root=repo, sandbox=sandbox)
    loaded = restarted_svc.load_repair_dossier(handoff.run_id)
    assert loaded is not None
    assert loaded.dossier_id == dossier.dossier_id
    assert loaded.patch_digest == dossier.patch_digest

    # Tampering with persisted dossier content must fail closed on restart
    conn = restarted_store._conn()
    try:
        with conn:
            conn.execute(
                "UPDATE evidence SET content = replace(content, ?, ?) WHERE run_id = ? AND provenance = ?",
                (dossier.patch_digest, "f" * 64, handoff.run_id, "forge:p15:repair_dossier"),
            )
    finally:
        conn.close()
    with pytest.raises(ValueError, match="digest"):
        restarted_svc.load_repair_dossier(handoff.run_id)


def test_reject_non_reproduced_and_snapshot_mismatch(tmp_path: Path) -> None:
    sandbox = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sandbox)
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sandbox)

    for bad_status in ("NOT_REPRODUCED", "BLOCKED", "INCONCLUSIVE"):
        bad_exec = exec_res.model_copy(update={"status": bad_status})
        with pytest.raises(P15RepairHandoffError):
            svc.validate_reproduction_to_repair_handoff(handoff, plan_res, bad_exec, rc, repo_root=repo)

    # Tamper with report_id
    bad_rc = rc.model_copy(update={"report_id": "rc_tampered"})
    with pytest.raises(P15RepairHandoffError):
        svc.validate_reproduction_to_repair_handoff(handoff, plan_res, exec_res, bad_rc, repo_root=repo)

    # Snapshot mismatch after reproduction
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    with pytest.raises(P15RepairHandoffError):
        svc.validate_reproduction_to_repair_handoff(handoff, plan_res, exec_res, rc, repo_root=repo)


@pytest.mark.parametrize(
    "bad_diff",
    [
        "",
        "not a unified diff",
        "--- a/../etc/passwd\n+++ b/../etc/passwd\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/.env\n+++ b/.env\n@@ -1,1 +1,1 @@\n-KEY=1\n+KEY=2\n",
        "--- a/other.py\n+++ b/other.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
        "--- a/calc.py\n+++ b/calc.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return NONEXISTENT\n+    return a + b\n",
    ],
)
def test_reject_unsafe_or_malformed_patches(tmp_path: Path, bad_diff: str) -> None:
    sandbox = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sandbox)
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sandbox)
    repair_plan = svc.build_repair_plan(handoff, rc, repo_root=repo)
    with pytest.raises(ValueError):
        svc.generate_candidate_patch(handoff, rc, repair_plan, repo, custom_diff=bad_diff)


def test_reject_unconditional_or_flaky_regression_tests(tmp_path: Path) -> None:
    sandbox = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sandbox)
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sandbox)

    bad_tests = [
        "def test_always_passes():\n    try:\n        assert 1 == 2\n    except Exception:\n        pass\n",
        "import time\nfrom calc import add\ndef test_flaky():\n    time.sleep(1)\n    assert add(1, 2) == 3\n",
        "import requests\nfrom calc import add\ndef test_net():\n    assert add(1, 2) == 3\n",
    ]
    for code in bad_tests:
        with pytest.raises(ValueError):
            svc.generate_regression_test(handoff, plan_res, rc, repo, custom_test_code=code)


def test_reject_unconditional_pass_and_introduced_regression(tmp_path: Path) -> None:
    # 1. Baseline passes -> REJECTED
    sbx_uncond = _ScriptedSandbox(
        repro_stdout="FAILED tests/test_calc.py::test_add - AssertionError\nassert add(1, 2) == 3\n1 failed in 0.02s\n",
        baseline_reg_exit=0,
        patched_reg_exit=0,
    )
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path / "u", sandbox=sbx_uncond)
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sbx_uncond)
    rp = svc.build_repair_plan(handoff, rc, repo_root=repo)
    patch, rec, _ = svc.generate_candidate_patch(handoff, rc, rp, repo, custom_diff=_calc_fix_diff())
    reg = svc.generate_regression_test(handoff, plan_res, rc, repo)
    d1 = svc.verify_candidate_repair(handoff, plan_res, rc, rp, patch, rec, reg, repo)
    assert d1.actual_verification_status == "REJECTED"

    # 2. Introduced regression on existing test -> REJECTED
    sbx_reg = _ScriptedSandbox(
        repro_stdout="FAILED tests/test_calc.py::test_add - AssertionError\nassert add(1, 2) == 3\n1 failed in 0.02s\n",
        baseline_reg_exit=1,
        patched_reg_exit=0,
        existing_baseline_exit=0,
        existing_patched_exit=1,
    )
    repo2, store2, handoff2, plan_res2, exec_res2, rc2 = _setup_runtime_repo(tmp_path / "r", sandbox=sbx_reg)
    svc2 = P15RepairService(store=store2, workspace_root=repo2, sandbox=sbx_reg)
    rp2 = svc2.build_repair_plan(handoff2, rc2, repo_root=repo2)
    patch2, rec2, _ = svc2.generate_candidate_patch(handoff2, rc2, rp2, repo2, custom_diff=_calc_fix_diff())
    reg2 = svc2.generate_regression_test(handoff2, plan_res2, rc2, repo2)
    d2 = svc2.verify_candidate_repair(handoff2, plan_res2, rc2, rp2, patch2, rec2, reg2, repo2)
    assert d2.actual_verification_status == "REJECTED"


def test_sandbox_unavailable_and_provider_failure(tmp_path: Path) -> None:
    sbx_down = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sbx_down)
    sbx_down.available = False
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sbx_down)
    rp = svc.build_repair_plan(handoff, rc, repo_root=repo)
    patch, rec, _ = svc.generate_candidate_patch(handoff, rc, rp, repo, custom_diff=_calc_fix_diff())
    reg = svc.generate_regression_test(handoff, plan_res, rc, repo)
    dossier = svc.verify_candidate_repair(handoff, plan_res, rc, rp, patch, rec, reg, repo)
    assert dossier.actual_verification_status == "SANDBOX_UNAVAILABLE"

    class _BrokenProvider:
        def is_available(self) -> bool:
            return False

        def generate(self, request: LLMRequest) -> LLMResponse:
            raise RuntimeError("unreachable")

    with pytest.raises(RuntimeError):
        svc.generate_candidate_patch(handoff, rc, rp, repo, provider=_BrokenProvider())


def test_approval_gate_enforcement(tmp_path: Path) -> None:
    sandbox = _repro_sandbox_for_calc()
    repo, store, handoff, plan_res, exec_res, rc = _setup_runtime_repo(tmp_path, sandbox=sandbox)
    svc = P15RepairService(store=store, workspace_root=repo, sandbox=sandbox)
    rp = svc.build_repair_plan(handoff, rc, repo_root=repo)
    patch, _, _ = svc.generate_candidate_patch(handoff, rc, rp, repo, custom_diff=_calc_fix_diff())

    # Missing approval is strictly rejected
    with pytest.raises(ValueError):
        svc.execute_approved_repair(rp, None, patch, repo)

    # Mismatched plan digest is strictly rejected
    now = datetime.now(timezone.utc)
    bad_approval = RepairApproval(
        approval_id="app_bad",
        repair_plan_id=rp.plan_id,
        approved_strategy_id=rp.selected_strategy_id,
        plan_digest="0" * 64,
        approved_file_paths=list(rp.affected_files),
        approver_reference="operator@local",
        approval_status=ApprovalStatus.APPROVED,
        approval_timestamp=now.isoformat(),
        approval_expiry=(now + timedelta(hours=1)).isoformat(),
    )
    res = svc.execute_approved_repair(rp, bad_approval, patch, repo)
    assert res.execution_status.value == "blocked"
