#!/usr/bin/env python3
"""Reproducible End-to-End Supervised Engineering Demonstration for FORGE.

Creates an isolated, original buggy Git repository in a temporary directory and
executes the full 10-step FORGE supervised repair lifecycle without mutating
the original target repository or publishing externally.

Usage:
    python3 scripts/demo_e2e.py
"""

from __future__ import annotations

import getpass
import hashlib
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Allow running directly from repository root without requiring editable install
REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from forge.orchestration.adapters import (
    FakeDiagnosisAdapter,
    FakeExecutionAdapter,
    FakePlanningAdapter,
    FakeQualityAdapter,
    FakeRootCauseAdapter,
    FakeVerificationAdapter,
)
from forge.orchestration.approval import OrchestrationApprovalManager
from forge.orchestration.orchestrator import EngineeringOrchestrator
from forge.orchestration.report import EngineeringReportGenerator
from forge.orchestration.schemas import WorkflowContext
from forge.repair_execution.approval import compute_plan_digest
from forge.repair_execution.ledger import ApprovalLedger
from forge.repair_execution.schemas import ApprovalStatus, RepairApproval
from forge.repository.acquisition import acquire_repository, cleanup_repository
from forge.repository.call_graph import build_call_graph
from forge.repository.detector import detect_repository
from forge.repository.indexer import build_symbol_index
from forge.repository.module_graph import build_module_dependency_graph


def _init_buggy_demo_repo(base_dir: Path) -> tuple[Path, str]:
    """Create a small, original buggy Python Git repository for demonstration."""
    repo = base_dir / "demo_pricing_service"
    (repo / "pricing").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "pricing" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pricing" / "discount.py").write_text(
        '"""Tiered discount calculator (contains intentional boundary defect)."""\n\n\n'
        "def calculate_discount(subtotal: float, tier: str) -> float:\n"
        '    """Return discounted total; VIP orders >= 100 receive 20% off."""\n'
        '    if tier == "vip" and subtotal > 100.0:  # BUG: should be >=\n'
        "        return round(subtotal * 0.80, 2)\n"
        "    return round(subtotal, 2)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_discount.py").write_text(
        "from pricing.discount import calculate_discount\n\n\n"
        "def test_vip_exact_threshold() -> None:\n"
        '    assert calculate_discount(100.0, "vip") == 80.0\n',
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "FORGE Demo"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "demo@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "Initial buggy pricing service"], cwd=repo, check=True, capture_output=True)

    head_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
    ).stdout.strip()
    return repo, head_sha


def run_demo() -> int:
    print("=" * 72)
    print("FORGE Orchestration State-Machine SIMULATION (NOT Real Repair/Docker)")
    print("Mode: Fake*Adapter Simulation (no LLM / no Docker / no real patch)")
    print("=" * 72)

    with tempfile.TemporaryDirectory(prefix="forge_demo_") as tmp:
        tmp_path = Path(tmp)
        repo_path, base_sha = _init_buggy_demo_repo(tmp_path)
        discount_sha_before = hashlib.sha256(
            (repo_path / "pricing" / "discount.py").read_bytes()
        ).hexdigest()

        print(f"\n[1/10] Target Repository Created: {repo_path.name} (HEAD: {base_sha[:12]})")
        acquired = acquire_repository(
            str(repo_path),
            custom_workspace=tmp_path / "workspaces" / "mirror",
        )
        try:
            print(f"[2/10] Acquired Isolated Read-Only Mirror: {acquired.workspace_path}")
            intel = detect_repository(acquired.workspace_path)
            sym_idx = build_symbol_index(acquired.workspace_path)
            call_graph = build_call_graph(acquired.workspace_path)
            mod_graph = build_module_dependency_graph(acquired.workspace_path)
            print(
                f"       Architecture Mapped: {intel.total_python_files} Python files, "
                f"{len(sym_idx.symbols)} symbols, {len(call_graph.edges)} call edges, "
                f"{len(mod_graph.edges)} module edges"
            )
        finally:
            cleanup_repository(acquired)

        # Configure supervised orchestration with explicit operator allowlist
        approver_id = getpass.getuser()
        ledger = ApprovalLedger(db_path=tmp_path / "demo_approvals.sqlite3")
        approval_mgr = OrchestrationApprovalManager(
            ledger=ledger,
            trusted_approvers={approver_id},
        )
        ctx = WorkflowContext(
            repository_path=str(repo_path),
            commit_sha=base_sha,
            trusted_approvers={approver_id},
        )
        orch = EngineeringOrchestrator(
            context=ctx,
            diagnosis_adapter=FakeDiagnosisAdapter(),
            root_cause_adapter=FakeRootCauseAdapter(),
            planning_adapter=FakePlanningAdapter(),
            execution_adapter=FakeExecutionAdapter(),
            verification_adapter=FakeVerificationAdapter(),
            quality_adapter=FakeQualityAdapter(),
            approval_manager=approval_mgr,
        )

        print("\n[3/10] Running Diagnosis -> [4/10] Causal Root-Cause -> [5/10] Repair Planning...")
        pre_result = orch.run_until_approval_or_completion()
        plan = orch.stage_outputs.repair_plan
        assert plan is not None, "Expected repair plan before human approval gate"
        plan_digest = compute_plan_digest(plan)
        strategy_id = plan.selected_strategy_id or plan.candidate_strategies[0].strategy_id
        allowed_files = list(plan.affected_files)

        print(f"       Workflow State: {pre_result.value}")
        print("[6/10] Simulated Human Review Gate Reached (FakePlanningAdapter):")
        print(f"       Plan ID:     {plan.plan_id}")
        print(f"       Plan Digest: {plan_digest}")
        print(f"       Strategy:    {strategy_id}")
        print(f"       Scope:       {allowed_files}")

        # Explicit human approval bound to plan digest and file scope
        now = datetime.now(timezone.utc)
        approval = RepairApproval(
            approval_id=f"apr_{plan.plan_id}",
            repair_plan_id=plan.plan_id,
            plan_digest=plan_digest,
            approved_strategy_id=strategy_id,
            approved_file_paths=allowed_files,
            approval_timestamp=now.isoformat(),
            approval_expiry=(now + timedelta(hours=1)).isoformat(),
            approver_reference=approver_id,
            approval_status=ApprovalStatus.APPROVED,
            auth_channel="interactive_cli",
            operator_principal=getpass.getuser(),
        )
        outcome = orch.submit_approval(approval)
        if not outcome.is_valid:
            print(f"[ERROR] Simulated approval rejected: {outcome.errors}", file=sys.stderr)
            return 1
        print(f"[7/10] Simulated Scripted Approval Recorded for {approver_id} (digest-bound)")

        print("\n[8/10] Simulated Repair Execution -> [9/10] Simulated Verification...")
        post_state = orch.run_until_approval_or_completion()
        final_result = orch.get_result()
        print(f"       Final Workflow State: {post_state.value}")
        print(f"       Stages Executed:      {len(final_result.stages)}")

        # Step 10: Tamper-evident audit report & target immutability check
        chain_valid = orch.verify_audit_trail()
        report_md = EngineeringReportGenerator().generate_markdown(final_result)
        discount_sha_after = hashlib.sha256(
            (repo_path / "pricing" / "discount.py").read_bytes()
        ).hexdigest()
        git_status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=repo_path, check=True, capture_output=True, text=True
        ).stdout.strip()

        repo_clean = (git_status == "")
        file_unchanged = (discount_sha_before == discount_sha_after)
        completed_ok = (post_state.value == "COMPLETED")

        print(f"[10/10] Simulation Audit Report Generated ({len(report_md)} chars)")
        print(f"        SHA-256 Event Chain Valid: {chain_valid}")
        print(f"        Original Repo Clean:       {repo_clean}")
        print(f"        Target File Unchanged:     {file_unchanged}")
        print("        External Publication:      NOT PERFORMED (human gate preserved)")

        if not (chain_valid and repo_clean and file_unchanged and completed_ok):
            print("\n[FAIL] One or more simulation invariants failed.", file=sys.stderr)
            return 1

        print("\nOrchestration simulation completed successfully.")

    return 0


if __name__ == "__main__":
    raise SystemExit(run_demo())
