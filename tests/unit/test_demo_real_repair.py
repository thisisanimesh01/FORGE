"""Comprehensive regression tests for scripts/demo_real_repair.py using controlled test doubles."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import demo_real_repair as demo  # noqa: E402
from forge.diagnostics import DiagnosticCategory, DiagnosticCheck
from forge.llm.fake import FakeLLMProvider
from forge.llm.models import LLMResponse
from forge.repair_execution.ledger import ApprovalLedger
from forge.sandbox.models import ExecutionStatus, SandboxResult


def _healthy_check(name: str) -> DiagnosticCheck:
    return DiagnosticCheck(name=name, category=DiagnosticCategory.AVAILABLE_HEALTHY, message="ok", is_healthy=True)


def _unhealthy_check(name: str, msg: str = "unavailable") -> DiagnosticCheck:
    return DiagnosticCheck(name=name, category=DiagnosticCategory.UNAVAILABLE_REQUIRED, message=msg, is_healthy=False)


class ControlledSandboxDouble:
    """Controlled sandbox test double for exercising demo_real_repair branches without Docker."""

    def __init__(self, repro_result: SandboxResult, verify_result: SandboxResult, healthy: bool = True):
        self.repro_result = repro_result
        self.verify_result = verify_result
        self.healthy = healthy
        self.calls = 0

    def check_health(self):
        return (True, "ok") if self.healthy else (False, "Docker daemon down")

    def run(self, request):
        self.calls += 1
        if self.calls == 1:
            return self.repro_result
        return self.verify_result


def _valid_repro_res() -> SandboxResult:
    return SandboxResult(
        request_id="req_1",
        run_id="run_real_demo",
        status=ExecutionStatus.FAILED,
        exit_code=1,
        stdout="FAILED tests/test_discount.py::test_vip_exact_threshold - AssertionError: assert 100.0 == 80.0",
        stderr="",
        duration_ms=25.0,
    )


def _valid_verify_res() -> SandboxResult:
    return SandboxResult(
        request_id="req_2",
        run_id="run_real_demo",
        status=ExecutionStatus.SUCCEEDED,
        exit_code=0,
        stdout="2 passed in 0.05s",
        stderr="",
        duration_ms=20.0,
    )


def _valid_llm_provider() -> FakeLLMProvider:
    diff = (
        "--- a/pricing/discount.py\n"
        "+++ b/pricing/discount.py\n"
        "@@ -3,5 +3,5 @@\n"
        " def calculate_discount(subtotal: float, tier: str) -> float:\n"
        '     """Return discounted total; VIP orders >= 100 receive 20% off."""\n'
        '-    if tier == "vip" and subtotal > 100.0:\n'
        '+    if tier == "vip" and subtotal >= 100.0:\n'
        "         return round(subtotal * 0.80, 2)\n"
        "     return round(subtotal, 2)\n"
    )
    payload = {
        "root_cause": "Boundary condition uses > instead of >= for 100.0 threshold",
        "proposed_change": "Change > to >=",
        "target_file": "pricing/discount.py",
        "expected_behavior": "VIP orders >= 100.0 receive 20% discount",
        "regression_risks": [],
        "verification_plan": "pytest -q",
        "confidence": 0.95,
        "uncertainty_notes": None,
        "unified_diff": diff,
    }
    return FakeLLMProvider(
        scripted_responses=[
            LLMResponse(content=json.dumps(payload), finish_reason="stop", prompt_tokens=10, completion_tokens=10, total_tokens=20)
        ]
    )


def test_demo_blocks_when_docker_unavailable():
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _unhealthy_check("Docker Sandbox Runtime"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
    )
    assert code == 2


def test_demo_blocks_when_ollama_unavailable():
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker Sandbox Runtime"),
        llm_checker=lambda _s, _t: _unhealthy_check("LLM"),
    )
    assert code == 2


def test_demo_fails_on_reproduction_infrastructure_error():
    infra_res = SandboxResult(
        request_id="req_1",
        run_id="run_real_demo",
        status=ExecutionStatus.FAILED,
        exit_code=127,
        stdout="",
        stderr="No module named pytest",
        duration_ms=10.0,
    )
    sb = ControlledSandboxDouble(repro_result=infra_res, verify_result=_valid_verify_res())
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
    )
    assert code == 1


def test_demo_fails_on_unexpected_baseline_success():
    sb = ControlledSandboxDouble(repro_result=_valid_verify_res(), verify_result=_valid_verify_res())
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
    )
    assert code == 1


def test_demo_fails_on_invalid_repair_plan():
    bad_provider = FakeLLMProvider(
        scripted_responses=[
            LLMResponse(content="not valid json", finish_reason="stop", prompt_tokens=1, completion_tokens=1, total_tokens=2)
        ]
    )
    sb = ControlledSandboxDouble(repro_result=_valid_repro_res(), verify_result=_valid_verify_res())
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: bad_provider,
    )
    assert code == 1


def test_demo_declines_when_human_rejects_or_non_interactive():
    sb = ControlledSandboxDouble(repro_result=_valid_repro_res(), verify_result=_valid_verify_res())
    code_non_tty = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
        interactive_override=False,
    )
    assert code_non_tty == 2

    code_declined = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
        interactive_override=True,
        approval_prompt_fn=lambda _p: "no",
    )
    assert code_declined == 1


def test_demo_fails_on_regression_failure():
    reg_res = SandboxResult(
        request_id="req_2",
        run_id="run_real_demo",
        status=ExecutionStatus.FAILED,
        exit_code=1,
        stdout="FAILED tests/test_discount.py::test_standard_tier_no_discount",
        stderr="",
        duration_ms=20.0,
    )
    sb = ControlledSandboxDouble(repro_result=_valid_repro_res(), verify_result=reg_res)
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
        interactive_override=True,
        approval_prompt_fn=lambda _p: "yes",
        approver_override="reviewer",
    )
    assert code == 1


def test_demo_succeeds_with_controlled_doubles():
    sb = ControlledSandboxDouble(repro_result=_valid_repro_res(), verify_result=_valid_verify_res())
    code = demo.execute_real_repair_workflow(
        docker_checker=lambda _: _healthy_check("Docker"),
        llm_checker=lambda _s, _t: _healthy_check("LLM"),
        sandbox_factory=lambda: sb,
        provider_factory=lambda *_a, **_k: _valid_llm_provider(),
        interactive_override=True,
        approval_prompt_fn=lambda _p: "yes",
        approver_override="reviewer",
    )
    assert code == 0


def test_verify_persisted_authorization_rejects_expired_and_tampered(tmp_path: Path):
    ledger = ApprovalLedger(db_path=tmp_path / "ledger.db")
    now = datetime.now(timezone.utc)
    expired = (now - timedelta(minutes=5)).isoformat()
    ledger.record_approval(
        approval_id="apr_exp",
        workflow_id="wf_1",
        repair_plan_id="plan_1",
        plan_digest="a" * 64,
        approved_strategy_id="strat",
        approved_file_paths=["pricing/discount.py"],
        approval_timestamp=(now - timedelta(hours=1)).isoformat(),
        approval_expiry=expired,
        approver_reference="reviewer",
        operator_principal="reviewer",
    )
    ok_exp, msg_exp = demo.verify_persisted_authorization(
        ledger=ledger,
        approval_id="apr_exp",
        workflow_id="wf_1",
        expected_digest="a" * 64,
        expected_files=["pricing/discount.py"],
        approver="reviewer",
    )
    assert ok_exp is False
    assert "expired" in msg_exp.lower()

    ok_tamper, msg_tamper = demo.verify_persisted_authorization(
        ledger=ledger,
        approval_id="apr_exp",
        workflow_id="wf_1",
        expected_digest="b" * 64,
        expected_files=["pricing/discount.py"],
        approver="reviewer",
    )
    assert ok_tamper is False
    assert "digest" in msg_tamper.lower()
