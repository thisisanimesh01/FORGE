"""Opt-in end-to-end P15-M3 & Phase 15 acceptance with real Docker, Ollama, and CLI."""

from __future__ import annotations

import difflib
import json
import os
from pathlib import Path
import time

import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.llm.factory import get_provider
from forge.sandbox.docker import DockerSandbox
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


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not os.environ.get("FORGE_DOCKER_TESTS"),
        reason="Set FORGE_DOCKER_TESTS=1 to run genuine Docker P15-M3 acceptance.",
    ),
]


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


def _setup_reproduced(repo: Path, db_path: Path, finding: CandidateFinding):
    store = ForgeStore(db_path=db_path)
    persisted = persist_selected_finding(
        store,
        finding,
        repo_path=str(repo),
        workspace_path=repo,
    )
    repro = P15ReproductionService(store=store, workspace_root=repo)
    handoff = repro.load_handoff(persisted["run_id"])
    repro.verify_handoff(handoff, repo)
    plans = repro.build_plans(handoff)
    assert plans
    executions = [repro.execute_plan(p, repo) for p in plans]
    reproduced = [e for e in executions if e.status == "REPRODUCED"]
    assert reproduced, f"Expected REPRODUCED, got {[e.status for e in executions]}"
    exec_res = reproduced[0]
    plan_res = next(p for p in plans if p.plan.plan_id == exec_res.plan_id)
    rc = repro.analyze_root_cause(handoff, plan_res, exec_res, repo_root=repo)
    repro.persist_root_cause(handoff, rc)
    return store, handoff, plan_res, exec_res, rc


def test_p15_m3_genuine_docker_retry_exhaustion_infra_and_cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Exercise genuine Docker retry, exhaustion, negative control, infra failure, Ollama, and CLI."""
    # 1. Runtime retry: wrong first patch -> REJECTED, correct second patch -> VERIFIED_FIXED
    rt_repo = tmp_path / "rt_repo"
    (rt_repo / "tests").mkdir(parents=True)
    orig_calc = "def add(a, b):\n    return a + b + 1\n\ndef mul(a, b):\n    return a * b\n"
    (rt_repo / "calc.py").write_text(orig_calc, encoding="utf-8")
    (rt_repo / "tests/test_calc.py").write_text(
        "from calc import add, mul\n\ndef test_add():\n    assert add(1, 2) == 3\n\ndef test_mul():\n    assert mul(2, 3) == 6\n",
        encoding="utf-8",
    )
    rt_before = compute_content_manifest_digest(rt_repo)
    store, handoff, plan_res, exec_res, rc = _setup_reproduced(
        rt_repo,
        tmp_path / "rt.sqlite3",
        CandidateFinding(
            finding_id="m3-rt-1",
            title="Off-by-one in calc.add",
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
    )
    wrong_diff = _diff("calc.py", orig_calc, "def add(a, b):\n    return a + b + 2\n\ndef mul(a, b):\n    return a * b\n")
    good_diff = _diff("calc.py", orig_calc, "def add(a, b):\n    return a + b\n\ndef mul(a, b):\n    return a * b\n")

    orch = P15RepairOrchestrator(store=store, workspace_root=rt_repo)
    session = orch.run_repair_session(
        handoff,
        plan_res,
        exec_res,
        rc,
        rt_repo,
        candidate_diffs=[wrong_diff, good_diff],
        patch_provenance="deterministic",
    )
    assert session.status == "VERIFIED_FIXED"
    assert len(session.attempts) == 2
    assert session.attempts[0].failure_cause == P15FailureCause.WRONG_PATCH
    assert session.attempts[1].failure_cause == P15FailureCause.NONE
    assert compute_content_manifest_digest(rt_repo) == rt_before

    # Restart recovery via fresh store
    reloaded = P15RepairOrchestrator(store=ForgeStore(db_path=store.db_path), workspace_root=rt_repo)
    loaded_sess = reloaded.load_repair_session(handoff.run_id)
    assert loaded_sess is not None and loaded_sess.session_id == session.session_id

    # 2. Exhausted repair session in real Docker
    ex_store = ForgeStore(db_path=tmp_path / "ex.sqlite3")
    ex_orch = P15RepairOrchestrator(
        store=ex_store,
        workspace_root=rt_repo,
        budget=P15RepairBudgetConfig(max_attempts=2),
    )
    # Persist handoff/rc into ex_store
    ex_store, ex_h, ex_p, ex_e, ex_rc = _setup_reproduced(
        rt_repo,
        tmp_path / "ex2.sqlite3",
        CandidateFinding(
            finding_id="m3-ex-1",
            title="Off-by-one in calc.add",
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
    )
    ex_orch = P15RepairOrchestrator(
        store=ex_store,
        workspace_root=rt_repo,
        budget=P15RepairBudgetConfig(max_attempts=2),
    )
    wrong_2 = _diff("calc.py", orig_calc, "def add(a, b):\n    return a + b + 3\n\ndef mul(a, b):\n    return a * b\n")
    ex_sess = ex_orch.run_repair_session(
        ex_h, ex_p, ex_e, ex_rc, rt_repo, candidate_diffs=[wrong_diff, wrong_2], patch_provenance="deterministic"
    )
    assert ex_sess.status == "EXHAUSTED"
    assert len(ex_sess.attempts) == 2

    # 3. Infrastructure failure (missing Docker image) fails closed
    infra_orch = P15RepairOrchestrator(
        store=ex_store,
        workspace_root=rt_repo,
        sandbox=DockerSandbox(docker_image="forge-missing-image:never"),
    )
    infra_sess = infra_orch.run_repair_session(
        ex_h, ex_p, ex_e, ex_rc, rt_repo, candidate_diffs=[good_diff], patch_provenance="deterministic"
    )
    assert infra_sess.status == "SANDBOX_UNAVAILABLE"

    # 4. Clean negative control
    clean_repo = tmp_path / "clean_repo"
    (clean_repo / "tests").mkdir(parents=True)
    (clean_repo / "ok.py").write_text("def ok(x):\n    return x + 1\n", encoding="utf-8")
    (clean_repo / "tests/test_ok.py").write_text("from ok import ok\n\ndef test_ok():\n    assert ok(2) == 3\n", encoding="utf-8")
    c_store = ForgeStore(db_path=tmp_path / "clean.sqlite3")
    c_p = persist_selected_finding(
        c_store,
        CandidateFinding(
            finding_id="m3-clean",
            title="Clean control",
            description="No defect",
            severity="low",
            confidence="high",
            affected_file="ok.py",
            start_line=1,
            end_line=2,
            defect_category="logic_error",
            classification="confirmed",
            source="static",
        ),
        repo_path=str(clean_repo),
        workspace_path=clean_repo,
    )
    c_repro = P15ReproductionService(store=c_store, workspace_root=clean_repo)
    c_h = c_repro.load_handoff(c_p["run_id"])
    c_pl = c_repro.build_plans(c_h)[0]
    c_ex = c_repro.execute_plan(c_pl, clean_repo)
    assert c_ex.status == "NOT_REPRODUCED"

    # 5. Installed CLI end-to-end on syntax defect + p15-resume
    import subprocess

    cli_repo = tmp_path / "cli_repo"
    cli_repo.mkdir()
    (cli_repo / "broken.py").write_text("def broken(:\n    return 1\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=cli_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@forge.local"], cwd=cli_repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "FORGE Test"], cwd=cli_repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "broken.py"], cwd=cli_repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=cli_repo, check=True, capture_output=True)
    cli_before = compute_content_manifest_digest(cli_repo)
    cli_db = tmp_path / "cli.sqlite3"
    from forge.config import ForgeSettings
    _fake_settings = lambda: ForgeSettings(db_path=str(cli_db))
    monkeypatch.setattr("forge.config.get_settings", _fake_settings)
    monkeypatch.setattr("forge.cli.get_settings", _fake_settings)
    monkeypatch.setattr("forge.workflow.p14_selection.select_finding_interactively", lambda entries, input_stream=None: 0)

    runner = CliRunner()
    res = runner.invoke(app, ["inspect-path", str(cli_repo), "--no-llm"])
    assert res.exit_code == 0, res.output
    cli_store = ForgeStore(db_path=cli_db)
    runs = cli_store.list_runs(limit=5)
    assert runs, "Expected persisted run in CLI store"
    run_id = runs[0].run_id
    resume_res = runner.invoke(app, ["p15-resume", run_id, "--format", "json"])
    assert resume_res.exit_code == 0, resume_res.output
    resume_payload = json.loads(resume_res.stdout)
    p15 = resume_payload
    assert (resume_payload.get("repair_session") or {}).get("status") == "VERIFIED_FIXED"
    assert (resume_payload.get("repair_dossier") or {}).get("actual_verification_status") == "VERIFIED_FIXED"
    assert compute_content_manifest_digest(cli_repo) == cli_before

    # 6. Genuine Ollama qwen2.5:3b on multiple labelled defects (when enabled)
    if os.environ.get("FORGE_OLLAMA_TESTS"):
        ollama_model = os.environ.get("FORGE_OLLAMA_MODEL", "qwen2.5:3b")
        provider = get_provider(provider_name="ollama", model=ollama_model)
        assert provider.is_available()

        # Defect A: syntax defect
        syn_repo = tmp_path / "ollama_syn"
        syn_repo.mkdir()
        (syn_repo / "broken.py").write_text("def broken(:\n    return 1\n", encoding="utf-8")
        s_store, s_h, s_p, s_e, s_rc = _setup_reproduced(
            syn_repo,
            tmp_path / "o_syn.sqlite3",
            CandidateFinding(
                finding_id="m3-o-syn",
                title="SyntaxError in broken.py",
                description="Missing closing paren",
                severity="high",
                confidence="high",
                affected_file="broken.py",
                start_line=1,
                end_line=1,
                defect_category="syntax_error",
                classification="confirmed",
                source="static",
            ),
        )
        o_orch_syn = P15RepairOrchestrator(store=s_store, workspace_root=syn_repo)
        o_syn_sess = o_orch_syn.run_repair_session(
            s_h, s_p, s_e, s_rc, syn_repo, provider=provider, provider_name="ollama", model_name=ollama_model
        )
        assert o_syn_sess.status == "VERIFIED_FIXED"

        # Defect B: runtime defect
        o_orch_rt = P15RepairOrchestrator(store=store, workspace_root=rt_repo)
        o_rt_sess = o_orch_rt.run_repair_session(
            handoff, plan_res, exec_res, rc, rt_repo, provider=provider, provider_name="ollama", model_name=ollama_model
        )
        assert o_rt_sess.status in {"VERIFIED_FIXED", "EXHAUSTED", "BLOCKED"}
        print(
            f"\n[P15-M3 ACCEPTANCE] retry_status={session.status} retry_attempts={len(session.attempts)} "
            f"exhausted_status={ex_sess.status} infra_status={infra_sess.status} "
            f"clean_control={c_ex.status} cli_status={p15['repair_session']['status']} "
            f"ollama_syn={o_syn_sess.status} ollama_rt={o_rt_sess.status} "
            f"peak_rss_mb={o_syn_sess.peak_process_rss_bytes / (1024 * 1024):.1f}"
        )
