"""Focused P17-M2 tests for deadline enforcement, cache integrity, Docker health caching,
lifecycle test validation, oracle causal checks, and fault injection.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import subprocess
import time
from types import SimpleNamespace

import pytest

from forge.repair_planning.schemas import RepairPlanStatus
from forge.repair_verification.schemas import (
    CheckOutcome,
    SelectedCheck,
    TestScopeCategory,
    VerificationPolicy,
)
from forge.sandbox.docker import _HEALTH_CACHE, _HEALTH_CACHE_LOCK, DockerSandbox
from forge.sandbox.models import ExecutionStatus, SandboxResult
from forge.workflow.p14_selection import compute_content_manifest_digest
from forge.workflow.p15_orchestrator import P15RepairBudgetConfig, P15RepairOrchestrator
from forge.workflow.p15_repair import (
    P15CandidatePatchRecord,
    P15RegressionTestArtifact,
    P15RepairService,
)


def _init_repo(repo: Path) -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_app.py").write_text(
        "from app import add\ndef test_add():\n    assert add(2, 1) == 3\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def _make_repair_inputs(repo_root: Path):
    snap = compute_content_manifest_digest(repo_root)
    reg_code = "from app import add\ndef test_reg():\n    assert add(2, 1) == 3\n"
    reg_digest = hashlib.sha256(reg_code.encode("utf-8")).hexdigest()
    reg_artifact = P15RegressionTestArtifact(
        test_file="tests/test_reg.py",
        test_names=["test_reg"],
        test_code=reg_code,
        test_digest=reg_digest,
    )
    diff_text = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def add(a, b):\n"
        "-    return a - b\n"
        "+    return a + b\n"
    )
    patch_digest = hashlib.sha256(diff_text.encode("utf-8")).hexdigest()
    handoff = SimpleNamespace(
        run_id="run_1",
        finding_id="f_1",
        repo_snapshot_digest=snap,
        affected_files=["app.py"],
        repro_plan_id="plan_1",
        repro_attempt_id="att_1",
        repro_evidence_id="ev_1",
        root_cause_report_id="rc_1",
    )
    plan_result = SimpleNamespace(
        plan_id="rp_1",
        selected_strategy="minimal",
        plan=SimpleNamespace(command=SimpleNamespace(args=["tests/test_reg.py::test_reg"])),
    )
    root_cause = SimpleNamespace(
        report_id="rc_1",
        status="confirmed",
        affected_files=["app.py"],
        summary="wrong operator",
        causal_mechanism="uses subtraction",
        expected_behavior="add(2, 1) == 3",
        reproduction_evidence_id="ev_1",
        evidence_ids=["ev_1"],
    )
    repair_plan = SimpleNamespace(
        plan_id="rp_1",
        status=RepairPlanStatus.ACTIONABLE,
        selected_strategy_id="strat_1",
        strategy_name="minimal",
        affected_files=["app.py"],
        affected_symbols=[],
        required_changes=[],
        candidate_strategies=[],
        rollback_plan=None,
        strategy_candidates=[],
        selected_strategy_rationale="minimal fix",
        summary="minimal fix",
        risk_assessment=None,
        steps=[],
    )
    candidate_patch = SimpleNamespace(
        patch_id="pat_1",
        unified_diff=diff_text,
        affected_files=["app.py"],
        digest=patch_digest,
        patch_digest=patch_digest,
    )
    patch_record = P15CandidatePatchRecord(
        patch_id="pat_1",
        patch_digest=patch_digest,
        base_snapshot_digest=snap,
        affected_files=["app.py"],
        unified_diff=diff_text,
        provenance="genuine_model",
        reproduction_evidence_id="ev_1",
        root_cause_report_id="rc_1",
    )
    return handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact


def test_expired_deadline_stops_multi_check_verification_without_launching_containers(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact = _make_repair_inputs(repo_root)

    class _CountingSandbox:
        def __init__(self) -> None:
            self.docker_image = "forge-runner:py311"
            self.image_digest = "sha256:abc"
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def check_health(self) -> tuple[bool, str]:
            return True, "ok"

        def run(self, req: object) -> SandboxResult:
            self.calls += 1
            return SandboxResult(
                request_id=getattr(req, "request_id", "req_1"),
                run_id=getattr(req, "run_id", "run_1"),
                status=ExecutionStatus.SUCCEEDED,
                exit_code=0,
                stdout="1 passed\n",
                stderr="",
                duration_ms=5.0,
                timed_out=False,
            )

    sbx = _CountingSandbox()
    service = P15RepairService(sandbox=sbx)  # type: ignore[arg-type]
    checks = [
        SelectedCheck(
            check_id=f"chk_{i}",
            category=TestScopeCategory.REGRESSION if i == 0 else TestScopeCategory.TARGETED,
            command=["pytest", "tests/test_reg.py"],
            target_files=["app.py"],
            is_required=(i == 0),
            rationale="test",
        )
        for i in range(4)
    ]

    dossier = service.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=checks,
        deadline_monotonic=time.monotonic() - 1.0,
    )
    assert sbx.calls == 0
    assert dossier.actual_verification_status == "INCONCLUSIVE"


def test_baseline_cache_invalidation_on_image_policy_and_timeout_rejection(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact = _make_repair_inputs(repo_root)

    class _ConfigurableSandbox:
        def __init__(self, image: str, timeout_on_baseline: bool = False) -> None:
            self.docker_image = image
            self.image_digest = f"sha256:{image}"
            self.timeout_on_baseline = timeout_on_baseline
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def check_health(self) -> tuple[bool, str]:
            return True, "ok"

        def run(self, req: object) -> SandboxResult:
            self.calls += 1
            is_base = "base_" in getattr(req, "run_id", "")
            if self.timeout_on_baseline and is_base:
                return SandboxResult(
                    request_id=getattr(req, "request_id", "req_1"),
                    run_id=getattr(req, "run_id", "run_1"),
                    status=ExecutionStatus.TIMED_OUT,
                    exit_code=None,
                    stdout="",
                    stderr="timeout",
                    duration_ms=10.0,
                    timed_out=True,
                )
            return SandboxResult(
                request_id=getattr(req, "request_id", "req_1"),
                run_id=getattr(req, "run_id", "run_1"),
                status=ExecutionStatus.FAILED if is_base else ExecutionStatus.SUCCEEDED,
                exit_code=1 if is_base else 0,
                stdout="1 failed\n" if is_base else "1 passed\n",
                stderr="",
                duration_ms=10.0,
                timed_out=False,
            )

    check = SelectedCheck(
        check_id="regression_test",
        category=TestScopeCategory.REGRESSION,
        command=["pytest", "tests/test_reg.py"],
        target_files=["app.py"],
        is_required=True,
        rationale="test",
    )
    cache: dict = {}

    # 1. Timeout baseline result must NOT be cached
    sbx_timeout = _ConfigurableSandbox("forge-runner:py311", timeout_on_baseline=True)
    svc_timeout = P15RepairService(sandbox=sbx_timeout)  # type: ignore[arg-type]
    svc_timeout.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[check],
        baseline_cache=cache,
    )
    assert len(cache) == 0

    # 2. Valid baseline result is cached for matching image + policy
    sbx_ok = _ConfigurableSandbox("forge-runner:py311")
    svc_ok = P15RepairService(sandbox=sbx_ok)  # type: ignore[arg-type]
    d1 = svc_ok.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[check],
        baseline_cache=cache,
        policy=VerificationPolicy(memory_limit_mb=512),
    )
    assert d1.before_and_after_results.baseline_docker_invocations == 1
    assert len(cache) == 1

    # 3. Cache hit with identical image & policy
    d2 = svc_ok.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[check],
        baseline_cache=cache,
        policy=VerificationPolicy(memory_limit_mb=512),
    )
    assert d2.before_and_after_results.baseline_docker_invocations == 0

    # 4. Changing docker_image invalidates cache
    sbx_py312 = _ConfigurableSandbox("forge-runner:py312")
    svc_py312 = P15RepairService(sandbox=sbx_py312)  # type: ignore[arg-type]
    d3 = svc_py312.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[check],
        baseline_cache=cache,
        policy=VerificationPolicy(memory_limit_mb=512),
    )
    assert d3.before_and_after_results.baseline_docker_invocations == 1

    # 5. Changing VerificationPolicy.memory_limit_mb invalidates cache
    d4 = svc_ok.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
        checks_override=[check],
        baseline_cache=cache,
        policy=VerificationPolicy(memory_limit_mb=1024),
    )
    assert d4.before_and_after_results.baseline_docker_invocations == 1


def test_docker_sandbox_health_cache_and_digest(monkeypatch: pytest.MonkeyPatch) -> None:
    with _HEALTH_CACHE_LOCK:
        _HEALTH_CACHE.clear()

    calls: list[list[str]] = []

    def _fake_run(cmd, capture_output=True, text=True, timeout=15.0):
        calls.append(cmd)
        if "info" in cmd:
            return SimpleNamespace(returncode=0, stdout="27.0.0\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="sha256:deadbeef1234\n", stderr="")

    monkeypatch.setattr("forge.sandbox.docker.subprocess.run", _fake_run)
    sbx = DockerSandbox(docker_image="forge-runner:py311", docker_binary="/usr/bin/docker")
    ok1, _ = sbx.check_health()
    ok2, _ = sbx.check_health()
    assert ok1 and ok2
    assert sbx.image_digest == "sha256:deadbeef1234"
    assert len(calls) == 2  # only 1 info + 1 image inspect across 2 calls


def test_lifecycle_rejects_non_test_and_unconditional_extra_test(tmp_path: Path) -> None:
    from forge.publication.lifecycle_orchestrator import ContributionLifecycleOrchestrator

    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    before_dig = compute_content_manifest_digest(repo_root)

    # 1. Non-test path rejected
    ok1, err1 = ContributionLifecycleOrchestrator._validate_followup_extra_test(
        extra_test_file="app_helper.py",
        extra_test_code="def test_x(): assert 1 == 1\n",
        ws_dir=repo_root,
        repo_root=repo_root,
        affected_files=["app.py"],
    )
    assert not ok1 and "valid pytest test file" in (err1 or "")

    # 2. Unconditional assert True rejected
    ok2, err2 = ContributionLifecycleOrchestrator._validate_followup_extra_test(
        extra_test_file="tests/test_new_extra.py",
        extra_test_code="from app import add\ndef test_x():\n    add(1, 2)\n    assert True\n",
        ws_dir=repo_root,
        repo_root=repo_root,
        affected_files=["app.py"],
    )
    assert not ok2 and "assert True" in (err2 or "")

    # 3. Existing test overwrite rejected
    ok3, err3 = ContributionLifecycleOrchestrator._validate_followup_extra_test(
        extra_test_file="tests/test_app.py",
        extra_test_code="from app import add\ndef test_x():\n    assert add(1, 2) == 3\n",
        ws_dir=repo_root,
        repo_root=repo_root,
        affected_files=["app.py"],
    )
    assert not ok3 and "overwrite an existing file" in (err3 or "")
    assert compute_content_manifest_digest(repo_root) == before_dig


def test_oracle_rejects_module_not_found_even_with_exit_1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from forge.benchmarks import p17_real_world_eval as eval_mod

    spec = eval_mod.REAL_WORLD_DEFECTS[0]
    monkeypatch.setattr(
        eval_mod,
        "_checkout_isolated_copy",
        lambda src, dst, sha: (dst / "tests").mkdir(parents=True, exist_ok=True),
    )

    def _fake_docker(workspace, image, cmd, timeout_seconds=180):
        if "pre_" in str(workspace):
            return {"exit_code": 1, "stdout": "ModuleNotFoundError: No module named 'packaging'", "stderr": ""}
        return {"exit_code": 0, "stdout": "1 passed in 0.05s", "stderr": ""}

    monkeypatch.setattr(eval_mod, "_run_in_docker", _fake_docker)
    with pytest.raises(ValueError, match="Benchmark oracle validation failed"):
        eval_mod.validate_benchmark_dataset(tmp_path, defects=[spec])


def test_sandbox_unavailable_fails_closed_preserving_repo(tmp_path: Path) -> None:
    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    before_dig = compute_content_manifest_digest(repo_root)
    handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact = _make_repair_inputs(repo_root)

    class _UnavailableSandbox:
        def is_available(self) -> bool:
            return False

        def check_health(self) -> tuple[bool, str]:
            return False, "Docker daemon not running"

    svc = P15RepairService(sandbox=_UnavailableSandbox())  # type: ignore[arg-type]
    dossier = svc.verify_candidate_repair(
        handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact, repo_root,  # type: ignore[arg-type]
    )
    assert dossier.actual_verification_status == "SANDBOX_UNAVAILABLE"
    assert dossier.original_repository_integrity_ok is True
    assert compute_content_manifest_digest(repo_root) == before_dig


def test_slow_provider_respects_session_deadline_and_stops(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact = _make_repair_inputs(repo_root)
    handoff.repository_identity = SimpleNamespace(content_manifest_digest=handoff.repo_snapshot_digest)
    handoff.finding_title = "wrong operator"
    handoff.source_locations = []
    root_cause.observed_behavior = "add(2, 1) returned 1"
    repair_plan.candidate_strategies = []
    repair_plan.rollback_plan = None
    repair_plan.summary = "fix add"
    repair_plan.affected_symbols = []
    execution = SimpleNamespace(status="REPRODUCED")

    class _SlowProvider:
        def __init__(self) -> None:
            self.calls = 0

        def is_available(self) -> bool:
            return True

        def generate(self, req: object) -> object:
            self.calls += 1
            time.sleep(2.0)
            return SimpleNamespace(content="{}")

    slow = _SlowProvider()
    orch = P15RepairOrchestrator(
        budget=P15RepairBudgetConfig(
            max_attempts=2,
            model_timeout_seconds=0.15,
            verification_command_timeout_seconds=10.0,
            total_session_timeout_seconds=2.0,
        )
    )
    monkeypatch.setattr(
        orch.repair_service,
        "validate_reproduction_to_repair_handoff",
        lambda *a, **k: None,
    )
    monkeypatch.setattr(
        orch.repair_service,
        "build_repair_plan",
        lambda *a, **k: repair_plan,
    )
    t0 = time.perf_counter()
    session = orch.run_repair_session(
        handoff,  # type: ignore[arg-type]
        plan_result,  # type: ignore[arg-type]
        execution,  # type: ignore[arg-type]
        root_cause,  # type: ignore[arg-type]
        repo_root,
        provider=slow,  # type: ignore[arg-type]
        provider_name="gemini",
        model_name="slow-test",
    )
    elapsed = time.perf_counter() - t0
    assert elapsed < 1.2
    assert session.status in {"TIMEOUT", "BLOCKED"}, (session.status, session.termination_reason)
    assert slow.calls == 1, (session.status, session.termination_reason)
    assert "deadline" in (session.termination_reason or "").lower()


def test_contribution_orchestrator_runs_comprehensive_plan(tmp_path: Path) -> None:
    from forge.publication.contribution_orchestrator import ContributionOrchestrator

    repo_root = tmp_path / "repo"
    _init_repo(repo_root)
    handoff, plan_result, root_cause, repair_plan, candidate_patch, patch_record, reg_artifact = _make_repair_inputs(repo_root)

    executed_cmds: list[list[str]] = []

    class _RecordingSandbox:
        def is_available(self) -> bool:
            return True

        def check_health(self) -> tuple[bool, str]:
            return True, "ok"

        def run(self, req: object) -> SandboxResult:
            executed_cmds.append(list(getattr(req, "command", [])))
            return SandboxResult(
                request_id=getattr(req, "request_id", "req_1"),
                run_id=getattr(req, "run_id", "run_1"),
                status=ExecutionStatus.SUCCEEDED,
                exit_code=0,
                stdout="1 passed\n",
                stderr="",
                duration_ms=5.0,
                timed_out=False,
            )

    orch = ContributionOrchestrator.__new__(ContributionOrchestrator)
    from forge.repair_verification.sandbox import VerificationSandbox
    orch.sandbox = VerificationSandbox(sandbox=_RecordingSandbox())  # type: ignore[arg-type]

    dossier = SimpleNamespace(
        finding_id="f_1",
        candidate_patch=patch_record,
        regression_test_artifacts=reg_artifact,
    )
    from forge.repair_execution.patch_validator import compute_patch_digest
    plan = SimpleNamespace(
        plan_id="cplan_1",
        patch_digest=compute_patch_digest(patch_record.unified_diff),
        regression_test_digest=reg_artifact.test_digest,
    )

    ws_dir = tmp_path / "ws"
    import shutil
    shutil.copytree(repo_root, ws_dir)
    staged = orch._apply_and_verify_patch(ws_dir, repo_root, dossier, plan)  # type: ignore[arg-type]
    assert "app.py" in staged
    assert reg_artifact.test_file in staged
    # Must run regression test, py_compile, AND targeted existing test batch (tests/test_app.py)
    assert any("py_compile" in c for c in executed_cmds)
    assert any(reg_artifact.test_file in c for c in executed_cmds)
    assert any(any("test_app.py" in arg for arg in c) for c in executed_cmds)
