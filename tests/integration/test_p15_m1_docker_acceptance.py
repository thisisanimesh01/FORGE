"""Opt-in end-to-end P15-M1 acceptance through FORGE's reproduction service."""

import json
import os
from pathlib import Path

import pytest

from forge.reproduction.manager import ReproductionCaseManager
from forge.sandbox.docker import DockerSandbox
from forge.sandbox.runner import ReproductionHarness
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_reproduction import (
    P15PlanResult,
    P15ReproductionService,
)


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not os.environ.get("FORGE_DOCKER_TESTS"),
        reason="Set FORGE_DOCKER_TESTS=1 to run genuine Docker P15 acceptance.",
    ),
]


def _persist_selection(repo: Path, database: Path, source: str):
    store = ForgeStore(db_path=database)
    persisted = persist_selected_finding(
        store,
        CandidateFinding(
            finding_id="acceptance-selected-defect",
            title="Selected addition logic defect",
            description="Addition returns an incorrect value.",
            severity="high",
            confidence="high",
            affected_file=source,
            start_line=1,
            end_line=1,
            defect_category="logic_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(repo),
        workspace_path=repo,
    )
    return store, persisted


def test_p15_genuine_docker_acceptance_and_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Run syntax, multi-plan runtime, negative control, restart, and RCA via P15."""
    image = os.environ.get("FORGE_DOCKER_IMAGE", "python:3.11-slim")

    syntax_repo = tmp_path / "syntax_repo"
    syntax_repo.mkdir()
    (syntax_repo / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    syntax_before = compute_content_manifest_digest(syntax_repo)
    syntax_store, syntax_persisted = _persist_selection(
        syntax_repo, tmp_path / "syntax.sqlite3", "broken.py"
    )
    syntax_service = P15ReproductionService(
        store=syntax_store, workspace_root=syntax_repo
    )
    syntax_handoff = syntax_service.load_handoff(syntax_persisted["run_id"])
    syntax_service.verify_handoff(syntax_handoff, syntax_repo)
    syntax_plans = syntax_service.build_plans(syntax_handoff)
    assert len(syntax_plans) == 1
    syntax_execution = syntax_service.execute_plan(syntax_plans[0], syntax_repo)
    assert syntax_execution.status == "REPRODUCED", (
        f"classification={syntax_execution.classification_outcome}, "
        f"reason={syntax_execution.reason}, "
        f"stdout={syntax_execution.attempt.stdout_excerpt!r}, "
        f"stderr={syntax_execution.attempt.stderr_excerpt!r}, "
        f"matched={syntax_execution.attempt.matched_patterns!r}"
    )
    assert syntax_execution.classification_outcome == "reproduced"
    assert syntax_execution.attempt.exit_code == 1
    assert len(syntax_execution.attempt.matched_patterns) == 2
    assert syntax_execution.attempt.isolation_details["network_disabled"] is True
    assert compute_content_manifest_digest(syntax_repo) == syntax_before

    runtime_repo = tmp_path / "runtime_repo"
    (runtime_repo / "tests").mkdir(parents=True)
    (runtime_repo / "calc.py").write_text(
        "def add(a, b):\n"
        "    return a + b + 1\n"
        "\ndef multiply(a, b):\n"
        "    return a * b\n",
        encoding="utf-8",
    )
    (runtime_repo / "tests/test_a_control.py").write_text(
        "from calc import multiply\n"
        "def test_control():\n"
        "    assert multiply(2, 3) == 6\n",
        encoding="utf-8",
    )
    (runtime_repo / "tests/test_b_selected_defect.py").write_text(
        "from calc import add\n"
        "def test_selected_defect():\n"
        "    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    (runtime_repo / "tests/test_z_unrelated.py").write_text(
        "from calc import add\n"
        "def test_unrelated_assertion():\n"
        "    assert 1 == 2\n"
        "    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )
    runtime_before = compute_content_manifest_digest(runtime_repo)
    runtime_store, runtime_persisted = _persist_selection(
        runtime_repo, tmp_path / "runtime.sqlite3", "calc.py"
    )
    service = P15ReproductionService(store=runtime_store, workspace_root=runtime_repo)
    handoff = service.load_handoff(runtime_persisted["run_id"])
    service.verify_handoff(handoff, runtime_repo)
    plans = service.build_plans(handoff)
    assert [plan.plan.command.args[-1] for plan in plans] == [
        "tests/test_a_control.py::test_control",
        "tests/test_b_selected_defect.py::test_selected_defect",
        "tests/test_z_unrelated.py::test_unrelated_assertion",
    ]
    assert len({plan.plan.plan_id for plan in plans}) == 3
    executions = [service.execute_plan(plan, runtime_repo) for plan in plans]
    assert executions[0].status == "NOT_REPRODUCED", (
        f"classification={executions[0].classification_outcome}, "
        f"reason={executions[0].reason}, "
        f"stdout={executions[0].attempt.stdout_excerpt!r}, "
        f"stderr={executions[0].attempt.stderr_excerpt!r}"
    )
    assert executions[0].classification_outcome == "not_reproduced"
    successful = executions[1]
    successful_plan = next(
        plan for plan in plans if plan.plan.plan_id == successful.plan_id
    )
    assert successful.status == "REPRODUCED", (
        f"classification={successful.classification_outcome}, "
        f"reason={successful.reason}, "
        f"stdout={successful.attempt.stdout_excerpt!r}, "
        f"stderr={successful.attempt.stderr_excerpt!r}, "
        f"matched={successful.attempt.matched_patterns!r}, "
        f"expected={successful_plan.plan.expected_output_patterns!r}"
    )
    assert successful.classification_outcome == "reproduced"
    assert successful.classification.is_reproduced is True
    assert successful.classification.oracle_verified is True
    assert len(successful.attempt.matched_patterns) == 3
    assert successful.attempt.isolation_details["network_disabled"] is True
    assert successful.attempt.isolation_details["read_only_root"] is True
    assert successful.attempt.isolation_details["memory_limit"] == "512m"
    unrelated = executions[2]
    assert unrelated.status == "INCONCLUSIVE"
    assert unrelated.classification_outcome == "unrelated_failure"
    assert unrelated.classification.is_reproduced is False

    # A missing approved image is an actual sandbox health failure; no host fallback occurs.
    infra_plan = successful_plan.plan.model_copy(
        update={"plan_id": f"{successful_plan.plan.plan_id}_missing_image"}
    )
    infra_plan_result = P15PlanResult(
        plan=infra_plan,
        validation=successful_plan.validation.model_copy(
            update={"plan_id": infra_plan.plan_id}
        ),
        strategy=successful_plan.strategy,
        rationale=successful_plan.rationale,
        executable=True,
    )
    infra_service = P15ReproductionService(
        store=runtime_store,
        harness=ReproductionHarness(
            sandbox=DockerSandbox(docker_image="forge-acceptance-image:missing")
        ),
        workspace_root=runtime_repo,
    )
    infra_execution = infra_service.execute_plan(infra_plan_result, runtime_repo)
    assert infra_execution.status == "BLOCKED"
    assert infra_execution.classification_outcome == "environment_blocked"
    assert infra_execution.attempt.exit_code is None

    # Reload from disk and resume: the same case/attempt/evidence are returned, not rerun.
    restarted_store = ForgeStore(db_path=tmp_path / "runtime.sqlite3")
    restarted_service = P15ReproductionService(
        store=restarted_store, workspace_root=runtime_repo
    )
    restarted_handoff = restarted_service.load_handoff(runtime_persisted["run_id"])
    restarted_service.verify_handoff(restarted_handoff, runtime_repo)
    resumed = restarted_service.execute_plan(successful_plan, runtime_repo)
    assert resumed.case_id == successful.case_id
    assert resumed.attempt.attempt_id == successful.attempt.attempt_id
    assert resumed.attempt.evidence_id == successful.attempt.evidence_id
    assert len(ReproductionCaseManager(store=restarted_store).list_attempts(resumed.case_id)) == 1

    report = restarted_service.analyze_root_cause(
        restarted_handoff, successful_plan, resumed, runtime_repo
    )
    assert report.plan_id == successful_plan.plan.plan_id
    assert report.reproduction_case_id == resumed.case_id
    assert report.reproduction_attempt_id == resumed.attempt.attempt_id
    assert report.reproduction_evidence_id == resumed.attempt.evidence_id
    assert compute_content_manifest_digest(runtime_repo) == runtime_before

    monkeypatch.setenv("FORGE_DB_PATH", str(tmp_path / "runtime.sqlite3"))
    from typer.testing import CliRunner
    from forge.cli import app

    cli_result = CliRunner().invoke(
        app,
        [
            "p15-resume",
            runtime_persisted["run_id"],
            "--workspace",
            str(runtime_repo),
        ],
    )
    assert cli_result.exit_code == 0, cli_result.output
    cli_payload = json.loads(cli_result.stdout)
    assert cli_payload["root_cause"]["plan_id"] == successful_plan.plan.plan_id

    record = {
        "image": image,
        "syntax": {
            "plan_id": syntax_plans[0].plan.plan_id,
            "case_id": syntax_execution.case_id,
            "attempt_id": syntax_execution.attempt.attempt_id,
            "evidence_id": syntax_execution.attempt.evidence_id,
            "exit_code": syntax_execution.attempt.exit_code,
            "matched_patterns": syntax_execution.attempt.matched_patterns,
            "duration_ms": syntax_execution.attempt.duration_ms,
            "classification": syntax_execution.classification_outcome,
        },
        "runtime": [
            {
                "plan_id": plan.plan.plan_id,
                "case_id": execution.case_id,
                "attempt_id": execution.attempt.attempt_id,
                "evidence_id": execution.attempt.evidence_id,
                "exit_code": execution.attempt.exit_code,
                "matched_patterns": execution.attempt.matched_patterns,
                "duration_ms": execution.attempt.duration_ms,
                "classification": execution.classification_outcome,
            }
            for plan, execution in zip(plans, executions)
        ],
        "infrastructure": {
            "classification": infra_execution.classification_outcome,
            "exit_code": infra_execution.attempt.exit_code,
            "diagnostic": infra_execution.reason,
        },
        "restart": {
            "case_id": resumed.case_id,
            "attempt_id": resumed.attempt.attempt_id,
            "evidence_id": resumed.attempt.evidence_id,
        },
        "root_cause": report.model_dump(mode="json"),
        "p15_resume_cli": {
            "exit_code": cli_result.exit_code,
            "plan_id": cli_payload["root_cause"]["plan_id"],
        },
        "repository_integrity": {
            "syntax_repo_unchanged": compute_content_manifest_digest(syntax_repo)
            == syntax_before,
            "runtime_repo_unchanged": compute_content_manifest_digest(runtime_repo)
            == runtime_before,
        },
    }
    print(f"P15_M1_ACCEPTANCE={json.dumps(record, sort_keys=True)}")
