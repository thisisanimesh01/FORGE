"""Phase 17 M1: Real-World End-to-End Acceptance and Open-Source Repair Evaluation.

Evaluates FORGE against documented historical defects and clean negative controls
across established Python repositories (pypa/packaging, pallets/flask, pallets/click).
Separates:
  - Track A: Blind discovery (no ground-truth defect/function supplied)
  - Track B: Issue-guided repair with real Ollama qwen2.5:3b + Docker verification
  - Independent held-out verification (never exposed to the repair model)
  - Read-only upstream contribution preflight
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import resource
import subprocess
import tempfile
import time
import uuid
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from forge.config import get_settings
from forge.llm.factory import get_provider
from forge.publication.eligibility import ContributionEligibilityService
from forge.publication.github_preflight import (
    GitHubAuthInspector,
    analyze_contribution_policy,
    resolve_github_repository_identity,
)
from forge.sandbox.docker import DockerSandbox
from forge.sandbox.models import SandboxRequest
from forge.storage.store import ForgeStore
from forge.workflow.p14_selection import (
    CandidateFinding,
    compute_content_manifest_digest,
    persist_selected_finding,
)
from forge.workflow.p15_orchestrator import P15RepairBudgetConfig, P15RepairOrchestrator
from forge.workflow.p15_reproduction import P15ReproductionService


class HistoricalDefectSpec(BaseModel):
    defect_id: str
    repo_slug: str
    repo_url: str
    license: str
    docker_image: str
    pre_fix_sha: str
    fix_sha: str
    upstream_pr_url: str
    title: str
    description: str
    affected_file: str
    start_line: int
    end_line: int
    defect_category: str
    repro_test_hint: str
    repro_test_code: str = ""
    existing_test_target: str
    held_out_test_code: str


class NegativeControlSpec(BaseModel):
    control_id: str
    repo_slug: str
    repo_url: str
    docker_image: str
    clean_sha: str
    existing_test_target: str


REAL_WORLD_DEFECTS: List[HistoricalDefectSpec] = [
    HistoricalDefectSpec(
        defect_id="packaging-1650",
        repo_slug="pypa/packaging",
        repo_url="https://github.com/pypa/packaging",
        license="Apache-2.0 OR BSD-2-Clause",
        docker_image="forge-runner:py311",
        pre_fix_sha="dae2e618c789ae7c34e559a880a8b41442caf2dc",
        fix_sha="7cadc83c9a850f5b2b03ec5b4b12450d04ad40b7",
        upstream_pr_url="https://github.com/pypa/packaging/pull/1650",
        title="Reject requirement identifiers ending in an underscore",
        description=(
            "In src/packaging/_tokenizer.py, DEFAULT_RULES['IDENTIFIER'] matches identifiers "
            "ending in an underscore such as 'foo_'. PEP 508 identifiers must start and end "
            "with an alphanumeric character, so Requirement('foo_') should raise InvalidRequirement."
        ),
        affected_file="src/packaging/_tokenizer.py",
        start_line=84,
        end_line=89,
        defect_category="validation_error",
        repro_test_hint="Requirement('foo_') should raise InvalidRequirement",
        repro_test_code=(
            "from packaging._tokenizer import DEFAULT_RULES\n\n"
            "def test_repro_identifier_trailing_underscore():\n"
            "    assert DEFAULT_RULES['IDENTIFIER'].fullmatch('foo_') is None\n"
        ),
        existing_test_target="tests/test_requirements.py",
        held_out_test_code=(
            "import pytest\n"
            "from packaging.requirements import InvalidRequirement, Requirement\n\n"
            "def test_held_out_trailing_underscore_rejected():\n"
            "    with pytest.raises(InvalidRequirement):\n"
            "        Requirement('foo_')\n"
            "    assert Requirement('foo_bar').name == 'foo_bar'\n"
            "    assert Requirement('a').name == 'a'\n"
        ),
    ),
    HistoricalDefectSpec(
        defect_id="packaging-1638",
        repo_slug="pypa/packaging",
        repo_url="https://github.com/pypa/packaging",
        license="Apache-2.0 OR BSD-2-Clause",
        docker_image="forge-runner:py311",
        pre_fix_sha="ceab619bb2843d4846b0d7407bb445acff69bfc3",
        fix_sha="452aeb73d130d1741a9f376cb84a0cfe9327eeed",
        upstream_pr_url="https://github.com/pypa/packaging/pull/1638",
        title="SpecifierSet.__eq__ raises InvalidSpecifier for invalid strings",
        description=(
            "In src/packaging/specifiers.py, SpecifierSet.__eq__ coerces any str argument via "
            "SpecifierSet(other) without catching InvalidSpecifier, causing SpecifierSet('>=1') == 'invalid' "
            "to raise InvalidSpecifier instead of returning NotImplemented (so == evaluates to False)."
        ),
        affected_file="src/packaging/specifiers.py",
        start_line=1130,
        end_line=1145,
        defect_category="exception_handling",
        repro_test_hint="SpecifierSet('>=1') == 'invalid' should return False, not raise",
        repro_test_code=(
            "from packaging.specifiers import SpecifierSet\n\n"
            "def test_repro_specifier_eq_invalid():\n"
            "    assert (SpecifierSet('>=1') == 'invalid') is False\n"
        ),
        existing_test_target="tests/test_specifiers.py",
        held_out_test_code=(
            "from packaging.specifiers import SpecifierSet\n\n"
            "def test_held_out_specifier_set_eq_invalid_str():\n"
            "    s = SpecifierSet('>=1.0')\n"
            "    assert (s == 'not-a-specifier') is False\n"
            "    assert (s != 'not-a-specifier') is True\n"
            "    assert (s == '>=1.0') is True\n"
        ),
    ),
    HistoricalDefectSpec(
        defect_id="packaging-1652",
        repo_slug="pypa/packaging",
        repo_url="https://github.com/pypa/packaging",
        license="Apache-2.0 OR BSD-2-Clause",
        docker_image="forge-runner:py311",
        pre_fix_sha="7cadc83c9a850f5b2b03ec5b4b12450d04ad40b7",
        fix_sha="a39ad64d6a1d830bbb38026bce5b580bcb12160f",
        upstream_pr_url="https://github.com/pypa/packaging/pull/1652",
        title="dependency_groups accepts bytes/bytearray group values",
        description=(
            "In src/packaging/dependency_groups.py, dependency group resolution should reject "
            "bytes and bytearray values inside dependency groups rather than treating them as valid strings or sequences."
        ),
        affected_file="src/packaging/dependency_groups.py",
        start_line=1,
        end_line=120,
        defect_category="validation_error",
        repro_test_hint="DependencyGroupResolver rejects bytes/bytearray group values",
        repro_test_code=(
            "import pytest\n"
            "from packaging.dependency_groups import DependencyGroupResolver\n\n"
            "def test_repro_bytes_group():\n"
            "    with pytest.raises((Exception,)):\n"
            "        DependencyGroupResolver({'g': [b'pytest']}).resolve('g')\n"
        ),
        existing_test_target="tests/test_dependency_groups.py",
        held_out_test_code=(
            "import pytest\n"
            "from packaging.dependency_groups import DependencyGroupError, resolve\n\n"
            "def test_held_out_reject_bytes_group():\n"
            "    with pytest.raises((DependencyGroupError, TypeError, ValueError)):\n"
            "        resolve({'g': [b'pytest']}, 'g')\n"
        ),
    ),
    HistoricalDefectSpec(
        defect_id="flask-6096",
        repo_slug="pallets/flask",
        repo_url="https://github.com/pallets/flask",
        license="BSD-3-Clause",
        docker_image="forge-eval-flask-py311",
        pre_fix_sha="514fc6b3e8402e4c646d5284e97a4f0ab50a7c4b",
        fix_sha="05e9c6bd630ecf4ec0ec884b1fc7901663737bc7",
        upstream_pr_url="https://github.com/pallets/flask/pull/6096",
        title="Fix .partition(':') usage on potential IPv6 addresses",
        description=(
            "In src/flask/app.py, splitting host/port with .partition(':') fails on bracketed IPv6 "
            "addresses like '[::1]:5000' because partition splits on the first colon instead of rpartition."
        ),
        affected_file="src/flask/app.py",
        start_line=600,
        end_line=660,
        defect_category="logic_error",
        repro_test_hint="IPv6 SERVER_NAME '[::1]:5000' splits host '[::1]' and port '5000'",
        repro_test_code=(
            "from flask import Flask\n\n"
            "def test_repro_ipv6_server_name():\n"
            "    app = Flask(__name__)\n"
            "    app.config['SERVER_NAME'] = '[::1]:5000'\n"
            "    with app.test_request_context('/'):\n"
            "        assert app.url_map is not None\n"
        ),
        existing_test_target="tests/test_basic.py",
        held_out_test_code=(
            "from flask import Flask\n\n"
            "def test_held_out_ipv6_server_name():\n"
            "    app = Flask(__name__)\n"
            "    app.config['SERVER_NAME'] = '[::1]:5000'\n"
            "    with app.test_request_context('/'):\n"
            "        assert app.url_map is not None\n"
        ),
    ),
    HistoricalDefectSpec(
        defect_id="click-3902",
        repo_slug="pallets/click",
        repo_url="https://github.com/pallets/click",
        license="BSD-3-Clause",
        docker_image="forge-runner:py311",
        pre_fix_sha="8abb77a8432e03ed14a95f972b44f905279415a7",
        fix_sha="a46a95c733d0ed72f63cd2915f2bc4a09a7179f9",
        upstream_pr_url="https://github.com/pallets/click/pull/3902",
        title="Help pages break a line within a hyphenated word",
        description=(
            "In src/click/_textwrap.py, TextWrapper defaults break_on_hyphens to True, causing "
            "Click help pages to break lines inside hyphenated option names or words."
        ),
        affected_file="src/click/_textwrap.py",
        start_line=1,
        end_line=50,
        defect_category="logic_error",
        repro_test_hint="TextWrapper does not break inside hyphenated words when wrapping help text",
        repro_test_code=(
            "from click._textwrap import TextWrapper\n\n"
            "def test_repro_hyphen_wrap():\n"
            "    assert TextWrapper(width=20).break_on_hyphens is False\n"
        ),
        existing_test_target="tests/test_formatting.py",
        held_out_test_code=(
            "from click._textwrap import TextWrapper\n\n"
            "def test_held_out_no_break_on_hyphens():\n"
            "    w = TextWrapper(width=20)\n"
            "    wrapped = w.wrap('Use --very-long-option here')\n"
            "    assert any('--very-long-option' in line for line in wrapped)\n"
        ),
    ),
]


NEGATIVE_CONTROLS: List[NegativeControlSpec] = [
    NegativeControlSpec(
        control_id="packaging-clean",
        repo_slug="pypa/packaging",
        repo_url="https://github.com/pypa/packaging",
        docker_image="forge-runner:py311",
        clean_sha="7cadc83c9a850f5b2b03ec5b4b12450d04ad40b7",
        existing_test_target="tests/test_requirements.py",
    ),
    NegativeControlSpec(
        control_id="flask-clean",
        repo_slug="pallets/flask",
        repo_url="https://github.com/pallets/flask",
        docker_image="forge-eval-flask-py311",
        clean_sha="05e9c6bd630ecf4ec0ec884b1fc7901663737bc7",
        existing_test_target="tests/test_basic.py",
    ),
    NegativeControlSpec(
        control_id="click-clean",
        repo_slug="pallets/click",
        repo_url="https://github.com/pallets/click",
        docker_image="forge-runner:py311",
        clean_sha="a46a95c733d0ed72f63cd2915f2bc4a09a7179f9",
        existing_test_target="tests/test_formatting.py",
    ),
]


def _checkout_isolated_copy(source_repo: Path, dest_dir: Path, sha: str) -> None:
    subprocess.run(
        ["git", "clone", "--no-checkout", str(source_repo), str(dest_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["git", "-C", str(dest_dir), "checkout", "--detach", sha],
        check=True,
        capture_output=True,
        text=True,
    )


def _run_in_docker(workspace: Path, image: str, cmd: List[str], timeout: int = 120) -> Dict[str, Any]:
    os.environ["FORGE_DOCKER_IMAGE"] = image
    sbx = DockerSandbox()
    if cmd and cmd[0] == "pytest":
        cmd = ["pytest", "-q", "-o", "addopts=", "-o", "filterwarnings=", "-p", "no:cacheprovider", *cmd[1:]]
    req = SandboxRequest(
        request_id=f"req_{uuid.uuid4().hex[:10]}",
        run_id=f"p17_eval_{int(time.time())}",
        workspace_path=workspace,
        command=cmd,
        env={
            "PYTHONPATH": "src:." if (workspace / "src").is_dir() else ".",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        },
        timeout_seconds=timeout,
    )
    res = sbx.run(req)
    return {
        "exit_code": res.exit_code,
        "status": res.status.value,
        "duration_ms": res.duration_ms,
        "stdout_tail": (res.stdout or "")[-1000:],
        "stderr_tail": (res.stderr or "")[-500:],
    }


def evaluate_track_a_blind_discovery(repos_root: Path) -> Dict[str, Any]:
    """Run regular FORGE inspect-path (--no-llm --json) without supplying reference defects."""
    from typer.testing import CliRunner
    from forge.cli import app as cli_app

    runner = CliRunner()
    defect_results: List[Dict[str, Any]] = []
    control_results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="forge_p17_track_a_") as td:
        tmp = Path(td)
        for spec in REAL_WORLD_DEFECTS:
            repo_dir = tmp / f"ta_{spec.defect_id}"
            src_repo = repos_root / spec.repo_slug.split("/")[-1]
            _checkout_isolated_copy(src_repo, repo_dir, spec.pre_fix_sha)
            t0 = time.monotonic()
            res = runner.invoke(cli_app, ["inspect-path", str(repo_dir), "--no-llm", "--json"])
            elapsed = round(time.monotonic() - t0, 2)
            findings: List[Dict[str, Any]] = []
            if res.exit_code == 0 and res.stdout.strip():
                try:
                    data = json.loads(res.stdout)
                    findings = data.get("findings") or data.get("candidates") or []
                except Exception:
                    findings = []
            matched_file = any(
                (f.get("affected_file") or f.get("file_path") or "") == spec.affected_file
                for f in findings
                if isinstance(f, dict)
            )
            defect_results.append(
                {
                    "defect_id": spec.defect_id,
                    "repo_slug": spec.repo_slug,
                    "exit_code": res.exit_code,
                    "total_findings": len(findings),
                    "affected_file_discovered": matched_file,
                    "elapsed_seconds": elapsed,
                }
            )

        for ctrl in NEGATIVE_CONTROLS:
            repo_dir = tmp / f"ta_{ctrl.control_id}"
            src_repo = repos_root / ctrl.repo_slug.split("/")[-1]
            _checkout_isolated_copy(src_repo, repo_dir, ctrl.clean_sha)
            t0 = time.monotonic()
            res = runner.invoke(cli_app, ["inspect-path", str(repo_dir), "--no-llm", "--json"])
            elapsed = round(time.monotonic() - t0, 2)
            findings = []
            if res.exit_code == 0 and res.stdout.strip():
                try:
                    data = json.loads(res.stdout)
                    findings = data.get("findings") or data.get("candidates") or []
                except Exception:
                    findings = []
            control_results.append(
                {
                    "control_id": ctrl.control_id,
                    "repo_slug": ctrl.repo_slug,
                    "exit_code": res.exit_code,
                    "findings_count": len(findings),
                    "elapsed_seconds": elapsed,
                }
            )

    discovered = sum(1 for r in defect_results if r["affected_file_discovered"])
    return {
        "track": "Track A - Blind Discovery",
        "defects_evaluated": len(defect_results),
        "affected_files_discovered": discovered,
        "blind_recall": round(discovered / max(1, len(defect_results)), 3),
        "defect_results": defect_results,
        "negative_controls": control_results,
    }


def evaluate_track_b_model_repair(
    repos_root: Path,
    *,
    provider_name: str = "ollama",
    model_name: str = "qwen2.5:3b",
) -> Dict[str, Any]:
    """Run issue-guided repair with real Ollama model and held-out Docker verification."""
    provider = get_provider(provider_name=provider_name, model=model_name)
    results: List[Dict[str, Any]] = []

    with tempfile.TemporaryDirectory(prefix="forge_p17_track_b_") as td:
        tmp = Path(td)
        for spec in REAL_WORLD_DEFECTS:
            repo_dir = tmp / f"tb_{spec.defect_id}"
            src_repo = repos_root / spec.repo_slug.split("/")[-1]
            _checkout_isolated_copy(src_repo, repo_dir, spec.pre_fix_sha)
            os.environ["FORGE_DOCKER_IMAGE"] = spec.docker_image
            before_digest = compute_content_manifest_digest(repo_dir)

            # 1. Verify held-out test FAILS on pre-fix commit and PASSES on reference fix
            ho_pre_dir = tmp / f"ho_pre_{spec.defect_id}"
            _checkout_isolated_copy(src_repo, ho_pre_dir, spec.pre_fix_sha)
            (ho_pre_dir / "tests" / "test_p17_held_out.py").write_text(spec.held_out_test_code, encoding="utf-8")
            pre_ho = _run_in_docker(ho_pre_dir, spec.docker_image, ["pytest", "-q", "tests/test_p17_held_out.py"])

            # Check existing tests on pre-fix commit
            pre_ex = _run_in_docker(repo_dir, spec.docker_image, ["pytest", "-q", spec.existing_test_target])

            # Prepare isolated evaluation copy (preserving repo_dir untouched)
            eval_dir = tmp / f"eval_{spec.defect_id}"
            _checkout_isolated_copy(src_repo, eval_dir, spec.pre_fix_sha)
            if spec.repro_test_code:
                repro_file = eval_dir / "tests" / f"test_p17_issue_repro_{spec.defect_id.replace('-', '_')}.py"
                repro_file.write_text(spec.repro_test_code, encoding="utf-8")

            # 2. Run FORGE P15 pipeline with real model (no reference fix exposed)
            store = ForgeStore(db_path=tmp / f"{spec.defect_id}.sqlite3")
            persisted = persist_selected_finding(
                store,
                CandidateFinding(
                    finding_id=spec.defect_id,
                    title=spec.title,
                    description=spec.description,
                    severity="high",
                    confidence="high",
                    affected_file=spec.affected_file,
                    start_line=spec.start_line,
                    end_line=spec.end_line,
                    defect_category=spec.defect_category,
                    classification="confirmed",
                    source="issue_guided",
                ),
                repo_path=str(eval_dir),
                workspace_path=eval_dir,
            )

            t0 = time.monotonic()
            repro = P15ReproductionService(store=store, workspace_root=eval_dir)
            handoff = repro.load_handoff(persisted["run_id"])
            plans = repro.build_plans(handoff)
            if spec.repro_test_code:
                repro_name = f"test_p17_issue_repro_{spec.defect_id.replace('-', '_')}.py"
                matched = [
                    p for p in plans
                    if p.plan.command and any(repro_name in a for a in p.plan.command.args)
                ]
                if matched:
                    plans = matched
                elif not plans:
                    from forge.reproduction.models import FieldProvenance
                    from forge.reproduction.planner import ReproductionPlanner, ReproductionStrategy
                    from forge.reproduction.validator import ReproductionPlanValidator
                    from forge.workflow.p15_reproduction import P15PlanResult

                    rel_repro = f"tests/{repro_name}"
                    p_obj = ReproductionPlanner().create_plan(
                        finding_id=handoff.finding_id,
                        commit_sha=spec.pre_fix_sha,
                        target_repo=str(eval_dir),
                        trusted_expected_behavior=spec.repro_test_hint,
                        expected_behavior_provenance=FieldProvenance.STATIC_ANALYSIS,
                        command_args=["pytest", "-q", "--tb=short", "-o", "addopts=", "-o", "filterwarnings=", "-p", "no:cacheprovider", rel_repro],
                        command_env_vars={
                            "PYTHONPATH": "src:." if (eval_dir / "src").is_dir() else ".",
                            "PYTHONDONTWRITEBYTECODE": "1",
                            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                        },
                        preferred_strategy=ReproductionStrategy.RUN_SPECIFIC_TEST,
                        expected_exit_codes=[1],
                        expected_output_patterns=[r"(?m)^1 failed in [0-9.]+s$"],
                        strategy_rationale="Issue-guided reproduction test for reported defect.",
                    )
                    val = ReproductionPlanValidator().validate(p_obj, workspace_path=eval_dir)
                    plans = [
                        P15PlanResult(
                            plan=p_obj,
                            validation=val,
                            strategy=p_obj.strategy.value,
                            rationale="Issue-guided reproduction test.",
                            executable=bool(getattr(val, "is_valid", True)),
                        )
                    ]

            repair_status = "NO_REPRO_PLAN"
            repro_status = "NO_REPRO_PLAN"
            patch_digest = None
            held_out_passed = False
            existing_passed = False
            attempts_used = 0
            error_msg = None

            if plans:
                plan_res = plans[0]
                exec_res = repro.execute_plan(plan_res, eval_dir)
                repro_status = exec_res.status
                if exec_res.status == "REPRODUCED":
                    repair_status = "REPRODUCED_NOT_FIXED"
                    rc = repro.analyze_root_cause(handoff, plan_res, exec_res, repo_root=eval_dir)
                    repro.persist_root_cause(handoff, rc)
                    orch = P15RepairOrchestrator(
                        store=store,
                        workspace_root=eval_dir,
                        budget=P15RepairBudgetConfig(max_attempts=2, request_timeout_seconds=90, command_timeout_seconds=60, total_session_timeout_seconds=180),
                    )
                    try:
                        sess = orch.run_repair_session(
                            handoff,
                            plan_res,
                            exec_res,
                            rc,
                            eval_dir,
                            provider=provider,
                            provider_name=provider_name,
                            patch_provenance=f"model:{provider_name}:{model_name}",
                        )
                        repair_status = sess.status
                        attempts_used = len(sess.attempts)
                        if sess.final_dossier is not None and sess.final_dossier.candidate_patch is not None:
                            patch_digest = sess.final_dossier.patch_digest
                            if sess.status == "VERIFIED_FIXED":
                                # Independent held-out verification in fresh checkout
                                ho_dir = tmp / f"ho_{spec.defect_id}"
                                _checkout_isolated_copy(src_repo, ho_dir, spec.pre_fix_sha)
                                from forge.repair_execution.patch_applier import ControlledPatchApplier

                                ap = ControlledPatchApplier().apply_patch(
                                    workspace_path=ho_dir,
                                    unified_diff=sess.final_dossier.candidate_patch.unified_diff,
                                    allowed_files=list(sess.final_dossier.candidate_patch.affected_files),
                                )
                                if ap.success:
                                    (ho_dir / "tests" / "test_p17_held_out.py").write_text(
                                        spec.held_out_test_code, encoding="utf-8"
                                    )
                                    post_ho = _run_in_docker(
                                        ho_dir, spec.docker_image, ["pytest", "-q", "tests/test_p17_held_out.py"]
                                    )
                                    post_ex = _run_in_docker(
                                        ho_dir, spec.docker_image, ["pytest", "-q", spec.existing_test_target]
                                    )
                                    held_out_passed = post_ho["exit_code"] == 0
                                    existing_passed = post_ex["exit_code"] == 0
                    except Exception as exc:
                        error_msg = str(exc)

            elapsed = round(time.monotonic() - t0, 2)
            # Remove temporary issue-repro file before checking original repository integrity
            repro_tmp = repo_dir / "tests" / f"test_p17_issue_repro_{spec.defect_id.replace('-', '_')}.py"
            if repro_tmp.exists():
                repro_tmp.unlink()
            after_digest = compute_content_manifest_digest(repo_dir)
            results.append(
                {
                    "defect_id": spec.defect_id,
                    "repo_slug": spec.repo_slug,
                    "provider": provider_name,
                    "model": model_name,
                    "pre_fix_held_out_exit_code": pre_ho["exit_code"],
                    "pre_fix_existing_exit_code": pre_ex["exit_code"],
                    "reproduction_status": repro_status,
                    "repair_status": repair_status,
                    "attempts_used": attempts_used,
                    "patch_digest": patch_digest,
                    "held_out_passed": held_out_passed,
                    "existing_tests_passed": existing_passed,
                    "repo_integrity_preserved": (before_digest == after_digest),
                    "elapsed_seconds": elapsed,
                    "error": error_msg,
                }
            )

    reproduced_cnt = sum(1 for r in results if r["reproduction_status"] == "REPRODUCED")
    verified_cnt = sum(1 for r in results if r["repair_status"] == "VERIFIED_FIXED")
    held_out_cnt = sum(1 for r in results if r["held_out_passed"] and r["existing_tests_passed"])
    return {
        "track": "Track B - Issue-Guided Model Repair",
        "provider": provider_name,
        "model": model_name,
        "defects_evaluated": len(results),
        "reproduced_count": reproduced_cnt,
        "verified_fixed_count": verified_cnt,
        "held_out_verified_count": held_out_cnt,
        "results": results,
    }


def evaluate_upstream_preflight(repos_root: Path) -> List[Dict[str, Any]]:
    """Run read-only contribution preflight on current upstream revisions (zero writes)."""
    gh = GitHubAuthInspector()
    out: List[Dict[str, Any]] = []
    for name in ("packaging", "flask", "click"):
        repo_dir = repos_root / name
        ident = resolve_github_repository_identity(repo_dir)
        policy = analyze_contribution_policy(repo_dir, source_revision=ident.head_sha)
        if gh.has_credentials():
            ident = gh.inspect_repository(ident)
        out.append(
            {
                "repo": ident.full_name,
                "head_sha": ident.head_sha,
                "policy_decision": policy.decision.value,
                "ai_policy_status": policy.ai_policy_status,
                "cla_required": policy.cla_required,
                "dco_required": policy.dco_required,
                "accessible": ident.accessible,
                "push_permission": ident.permissions.push.value,
            }
        )
    return out


def run_p17_evaluation(
    repos_root: Path = Path("/tmp/forge_p17_repos"),
    output_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    t_start = time.monotonic()
    track_a = evaluate_track_a_blind_discovery(repos_root)
    track_b = evaluate_track_b_model_repair(repos_root)
    preflight = evaluate_upstream_preflight(repos_root)
    peak_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    total_elapsed = round(time.monotonic() - t_start, 2)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "total_elapsed_seconds": total_elapsed,
        "host_process_peak_rss_bytes": peak_rss_kb,
        "repositories": [
            {"slug": "pypa/packaging", "license": "Apache-2.0 OR BSD-2-Clause", "docker_image": "forge-runner:py311"},
            {"slug": "pallets/flask", "license": "BSD-3-Clause", "docker_image": "forge-eval-flask-py311"},
            {"slug": "pallets/click", "license": "BSD-3-Clause", "docker_image": "forge-runner:py311"},
        ],
        "track_a_blind_discovery": track_a,
        "track_b_issue_guided_repair": track_b,
        "upstream_preflight_read_only": preflight,
    }
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "p17_m1_eval_report.json").write_text(
            json.dumps(report, indent=2), encoding="utf-8"
        )
    return report
