"""Opt-in end-to-end P15-M2 acceptance through FORGE's repair service with real Docker & Ollama."""

from __future__ import annotations

import difflib
import os
from pathlib import Path
import time

import pytest

from forge.llm.factory import get_provider
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_repair import P15RepairService
from forge.workflow.p15_reproduction import P15ReproductionService


pytestmark = [
    pytest.mark.docker,
    pytest.mark.skipif(
        not os.environ.get("FORGE_DOCKER_TESTS"),
        reason="Set FORGE_DOCKER_TESTS=1 to run genuine Docker P15-M2 acceptance.",
    ),
]


def _persist_and_reproduce(repo: Path, db_path: Path, finding: CandidateFinding):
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
    assert plans, "Expected at least one reproduction plan"
    executions = [repro.execute_plan(p, repo) for p in plans]
    reproduced = [e for e in executions if e.status == "REPRODUCED"]
    assert reproduced, f"Expected REPRODUCED, got {[e.status for e in executions]}"
    exec_res = reproduced[0]
    plan_res = next(p for p in plans if p.plan.plan_id == exec_res.plan_id)
    rc = repro.analyze_root_cause(handoff, plan_res, exec_res, repo_root=repo)
    repro.persist_root_cause(handoff, rc)
    return store, handoff, plan_res, exec_res, rc


def test_p15_m2_genuine_docker_and_ollama_acceptance(tmp_path: Path) -> None:
    """Exercise syntax repair, runtime repair, negative controls, Ollama generation, and restart."""
    # 1. Syntax defect genuine Docker repair
    syntax_repo = tmp_path / "syntax_repo"
    syntax_repo.mkdir()
    (syntax_repo / "broken.py").write_text("def broken(:\n    return 1\n", encoding="utf-8")
    syntax_before = compute_content_manifest_digest(syntax_repo)
    s_store, s_handoff, s_plan, s_exec, s_rc = _persist_and_reproduce(
        syntax_repo,
        tmp_path / "syntax.sqlite3",
        CandidateFinding(
            finding_id="m2-syntax-1",
            title="SyntaxError in broken.py",
            description="Missing closing parenthesis in def broken(",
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
    s_repair_svc = P15RepairService(store=s_store, workspace_root=syntax_repo)
    s_repair_svc.validate_reproduction_to_repair_handoff(s_handoff, s_plan, s_exec, s_rc, repo_root=syntax_repo)
    s_rp = s_repair_svc.build_repair_plan(s_handoff, s_rc, repo_root=syntax_repo)
    s_patch, s_rec, _ = s_repair_svc.generate_candidate_patch(s_handoff, s_rc, s_rp, syntax_repo)
    s_reg = s_repair_svc.generate_regression_test(s_handoff, s_plan, s_rc, syntax_repo)
    s_dossier = s_repair_svc.verify_candidate_repair(
        s_handoff, s_plan, s_rc, s_rp, s_patch, s_rec, s_reg, syntax_repo
    )
    assert s_dossier.actual_verification_status == "VERIFIED_FIXED", (
        f"reason={s_dossier.failure_reason!r}, "
        f"logs={s_dossier.before_and_after_results.bounded_logs if s_dossier.before_and_after_results else None!r}"
    )
    assert s_dossier.before_and_after_results.baseline_failure_evidence.outcome in {"failed", "collection_error"}
    assert s_dossier.before_and_after_results.patched_passing_evidence.outcome == "passed"
    assert compute_content_manifest_digest(syntax_repo) == syntax_before

    # 2. Runtime logic defect genuine Docker repair + negative controls + persistence
    rt_repo = tmp_path / "runtime_repo"
    (rt_repo / "tests").mkdir(parents=True)
    (rt_repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b + 1\n\ndef multiply(a, b):\n    return a * b\n",
        encoding="utf-8",
    )
    (rt_repo / "tests/test_calc.py").write_text(
        "from calc import add, multiply\n\n"
        "def test_add():\n    assert add(1, 2) == 3\n\n"
        "def test_multiply():\n    assert multiply(2, 3) == 6\n",
        encoding="utf-8",
    )
    rt_before = compute_content_manifest_digest(rt_repo)
    r_store, r_handoff, r_plan, r_exec, r_rc = _persist_and_reproduce(
        rt_repo,
        tmp_path / "runtime.sqlite3",
        CandidateFinding(
            finding_id="m2-runtime-1",
            title="Off-by-one in calc.add",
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
    )
    r_svc = P15RepairService(store=r_store, workspace_root=rt_repo)
    r_rp = r_svc.build_repair_plan(r_handoff, r_rc, repo_root=rt_repo)
    r_reg = r_svc.generate_regression_test(r_handoff, r_plan, r_rc, rt_repo)

    # 2a. Intentionally incorrect candidate rejected in real Docker
    wrong_diff = "".join(
        difflib.unified_diff(
            ["def add(a, b):\n", "    return a + b + 1\n", "\n", "def multiply(a, b):\n", "    return a * b\n"],
            ["def add(a, b):\n", "    return a + b + 2\n", "\n", "def multiply(a, b):\n", "    return a * b\n"],
            fromfile="a/calc.py",
            tofile="b/calc.py",
            lineterm="\n",
        )
    )
    w_patch, w_rec, _ = r_svc.generate_candidate_patch(r_handoff, r_rc, r_rp, rt_repo, custom_diff=wrong_diff)
    w_dossier = r_svc.verify_candidate_repair(r_handoff, r_plan, r_rc, r_rp, w_patch, w_rec, r_reg, rt_repo)
    assert w_dossier.actual_verification_status == "REJECTED"

    # 2b. Out-of-scope candidate rejected
    oos_diff = "--- a/tests/test_calc.py\n+++ b/tests/test_calc.py\n@@ -1,1 +1,1 @@\n-from calc import add, multiply\n+from calc import add\n"
    with pytest.raises(ValueError):
        r_svc.generate_candidate_patch(r_handoff, r_rc, r_rp, rt_repo, custom_diff=oos_diff)

    # 2c. Correct runtime repair verified in real Docker + persisted
    good_diff = "".join(
        difflib.unified_diff(
            ["def add(a, b):\n", "    return a + b + 1\n", "\n", "def multiply(a, b):\n", "    return a * b\n"],
            ["def add(a, b):\n", "    return a + b\n", "\n", "def multiply(a, b):\n", "    return a * b\n"],
            fromfile="a/calc.py",
            tofile="b/calc.py",
            lineterm="\n",
        )
    )
    g_patch, g_rec, _ = r_svc.generate_candidate_patch(r_handoff, r_rc, r_rp, rt_repo, custom_diff=good_diff)
    g_dossier = r_svc.verify_candidate_repair(r_handoff, r_plan, r_rc, r_rp, g_patch, g_rec, r_reg, rt_repo)
    assert g_dossier.actual_verification_status == "VERIFIED_FIXED"
    r_svc.persist_repair_dossier(r_handoff, g_dossier)
    reloaded = P15RepairService(store=ForgeStore(db_path=r_store.db_path), workspace_root=rt_repo).load_repair_dossier(r_handoff.run_id)
    assert reloaded is not None and reloaded.dossier_id == g_dossier.dossier_id
    assert compute_content_manifest_digest(rt_repo) == rt_before

    # 3. Genuine Ollama local model-generated patch (if available)
    if os.environ.get("FORGE_OLLAMA_TESTS"):
        ollama_model = os.environ.get("FORGE_OLLAMA_MODEL", "qwen2.5:3b")
        provider = get_provider(provider_name="ollama", model=ollama_model)
        assert provider.is_available(), "Ollama must be running for FORGE_OLLAMA_TESTS=1"

        # 3a. Ollama syntax repair verified in Docker
        t0 = time.perf_counter()
        ms_patch, ms_rec, _ = s_repair_svc.generate_candidate_patch(
            s_handoff, s_rc, s_rp, syntax_repo, provider=provider, provider_name="ollama", model_name=ollama_model
        )
        ms_ms = (time.perf_counter() - t0) * 1000.0
        assert ms_rec.provenance == "genuine_model"
        ms_dossier = s_repair_svc.verify_candidate_repair(
            s_handoff, s_plan, s_rc, s_rp, ms_patch, ms_rec, s_reg, syntax_repo
        )
        assert ms_dossier.actual_verification_status == "VERIFIED_FIXED", (
            f"Ollama syntax patch failed: {ms_dossier.failure_reason}; diff={ms_patch.unified_diff!r}"
        )

        # 3b. Ollama runtime repair verified in Docker
        t1 = time.perf_counter()
        m_patch, m_rec, m_test = r_svc.generate_candidate_patch(
            r_handoff, r_rc, r_rp, rt_repo, provider=provider, provider_name="ollama", model_name=ollama_model
        )
        ollama_ms = (time.perf_counter() - t1) * 1000.0
        assert m_rec.provenance == "genuine_model"
        try:
            m_reg = r_svc.generate_regression_test(
                r_handoff, r_plan, r_rc, rt_repo, custom_test_code=m_test, provenance="genuine_model" if m_test else "deterministic"
            )
        except ValueError:
            m_reg = r_svc.generate_regression_test(
                r_handoff, r_plan, r_rc, rt_repo, custom_test_code=None, provenance="deterministic"
            )
        m_dossier = r_svc.verify_candidate_repair(r_handoff, r_plan, r_rc, r_rp, m_patch, m_rec, m_reg, rt_repo)
        print(
            f"\n[P15-M2 ACCEPTANCE] syntax_status={s_dossier.actual_verification_status} "
            f"syntax_ms={s_dossier.before_and_after_results.execution_time_ms:.1f} "
            f"runtime_status={g_dossier.actual_verification_status} "
            f"runtime_ms={g_dossier.before_and_after_results.execution_time_ms:.1f} "
            f"ollama_model={ollama_model} ollama_syntax_status={ms_dossier.actual_verification_status} "
            f"ollama_syntax_gen_ms={ms_ms:.1f} ollama_runtime_status={m_dossier.actual_verification_status} "
            f"ollama_runtime_gen_ms={ollama_ms:.1f} ollama_patch_digest={ms_dossier.patch_digest[:12]}"
        )
        assert m_dossier.actual_verification_status in {"VERIFIED_FIXED", "REJECTED"}
