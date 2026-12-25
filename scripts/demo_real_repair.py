#!/usr/bin/env python3
"""Genuine Supervised Repair Demonstration using Production FORGE Components.

Executes real Docker reproduction, real local Ollama RepairPlanner synthesis,
canonical digest-bound interactive human approval via ApprovalLedger,
authoritative RepairVerifier isolated workspace patching & Docker regression
verification, and genuine audit store/ledger verification.

Note on Diagnosis Mode:
    This demonstration uses an explicitly supplied Finding grounded in the
    observed Docker reproduction output (PROVIDED_FINDING mode), rather than
    autonomous multi-file diagnosis discovery.

Refuses execution fail-closed (exit code 2) if Docker or local Ollama is
unavailable, and never automatically authorizes a real repair.

Usage:
    python3 scripts/demo_real_repair.py --model qwen2.5:3b
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
APP_DIR = REPO_ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from forge.analysis.evidence import create_evidence
from forge.config import ForgeSettings
from forge.diagnostics import DiagnosticCheck, check_docker_environment, check_llm_provider
from forge.llm.factory import get_provider
from forge.repair.contracts import RepairOutcome
from forge.repair.models import RepairPlan, RepairPlanStatus
from forge.repair.planner import RepairPlanner
from forge.repair.verifier import RepairVerifier
from forge.repair_execution.ledger import ApprovalLedger
from forge.sandbox.contracts import ReproductionOutcome
from forge.sandbox.docker import DockerSandbox
from forge.sandbox.models import ExecutionStatus, NetworkPolicy, SandboxRequest, SandboxResult
from forge.schemas import EvidenceType, Finding, FindingLifecycleState, FindingSeverity
from forge.storage.store import ForgeStore


def _init_buggy_repo(base_dir: Path) -> tuple[Path, str]:
    """Create a small, original buggy Python Git repository for genuine repair."""
    repo = base_dir / "demo_pricing_real"
    (repo / "pricing").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "pricing" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "pricing" / "discount.py").write_text(
        '"""Tiered discount calculator (contains intentional boundary defect)."""\n\n\n'
        "def calculate_discount(subtotal: float, tier: str) -> float:\n"
        '    """Return discounted total; VIP orders >= 100 receive 20% off."""\n'
        '    if tier == "vip" and subtotal > 100.0:\n'
        "        return round(subtotal * 0.80, 2)\n"
        "    return round(subtotal, 2)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_discount.py").write_text(
        "from pricing.discount import calculate_discount\n\n\n"
        "def test_vip_exact_threshold() -> None:\n"
        '    assert calculate_discount(100.0, "vip") == 80.0\n\n\n'
        "def test_standard_tier_no_discount() -> None:\n"
        '    assert calculate_discount(100.0, "standard") == 100.0\n',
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


def compute_canonical_repair_approval_digest(
    *,
    plan: RepairPlan,
    target_repo: Path,
    base_commit_sha: str,
    strategy_id: str,
    allowed_files: list[str],
    approver: str,
    expiry_iso: str,
) -> str:
    """Compute canonical SHA-256 digest binding plan, repo, revision, patch, scope, approver, and expiry."""
    payload = {
        "plan_id": plan.plan_id,
        "target_repo": str(target_repo.resolve()),
        "base_commit_sha": base_commit_sha,
        "target_file": plan.target_file,
        "patch_sha256": plan.patch_candidate.sha256_digest if plan.patch_candidate else "",
        "strategy_id": strategy_id,
        "allowed_files": sorted(allowed_files),
        "approver": approver,
        "expiry": expiry_iso,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def classify_reproduction_result(
    sandbox_res: SandboxResult,
    expected_test_name: str = "test_vip_exact_threshold",
) -> Tuple[str, str]:
    """Classify sandbox reproduction output, distinguishing real assertion failures from infra errors.

    Returns:
        Tuple of (classification, diagnostic_message) where classification is one of:
        ``reproduced``, ``not_reproduced``, ``timeout``, ``policy_rejected``, ``infrastructure_error``.
    """
    combined = f"{sandbox_res.stdout or ''}\n{sandbox_res.stderr or ''}".lower()

    if sandbox_res.timed_out or sandbox_res.status == ExecutionStatus.TIMED_OUT:
        return "timeout", "Reproduction timed out inside sandbox"

    if sandbox_res.status == ExecutionStatus.REJECTED:
        return "policy_rejected", "Sandbox policy rejected reproduction command"

    if sandbox_res.status in (ExecutionStatus.UNAVAILABLE, ExecutionStatus.RUNTIME_ERROR):
        return "infrastructure_error", f"Sandbox infrastructure error ({sandbox_res.status.value})"

    if sandbox_res.exit_code == 0 and sandbox_res.status == ExecutionStatus.SUCCEEDED:
        return "not_reproduced", "Baseline tests unexpectedly passed (exit_code=0)"

    if (
        "no module named pytest" in combined
        or "pytest: not found" in combined
        or "command not found" in combined
        or sandbox_res.exit_code == 127
    ):
        return "infrastructure_error", "Test runner (pytest) missing inside container environment"

    if "modulenotfounderror" in combined or "importerror" in combined or "syntaxerror" in combined:
        return "infrastructure_error", "Import or syntax error prevented target test execution"

    if "docker" in combined and ("permission denied" in combined or "cannot connect" in combined):
        return "infrastructure_error", "Docker daemon/container failure during reproduction"

    if expected_test_name.lower() in combined and ("assertionerror" in combined or "failed" in combined):
        return "reproduced", f"Observed expected test assertion failure in {expected_test_name}"

    return "infrastructure_error", f"Non-target failure (status={sandbox_res.status.value}, exit_code={sandbox_res.exit_code})"


def verify_persisted_authorization(
    *,
    ledger: ApprovalLedger,
    approval_id: str,
    workflow_id: str,
    expected_digest: str,
    expected_files: list[str],
    approver: str,
) -> Tuple[bool, str]:
    """Re-verify persisted approval binding, scope, revocation, consumption, and expiry before execution."""
    rec = ledger.get_approval(approval_id)
    if not rec:
        return False, f"Approval record '{approval_id}' not found in ledger"

    if ledger.get_workflow_for_approval(approval_id) != workflow_id:
        return False, "Approval workflow binding mismatch"

    if rec.get("plan_digest") != expected_digest:
        return False, "Approval canonical plan digest mismatch"

    if rec.get("status") != "approved":
        return False, f"Approval status is '{rec.get('status')}', expected 'approved'"

    if sorted(rec.get("approved_file_paths", [])) != sorted(expected_files):
        return False, "Approved file scope mismatch"

    if rec.get("operator_principal") != approver or rec.get("approver_reference") != approver:
        return False, "Approver operator principal mismatch"

    if ledger.is_revoked(approval_id):
        return False, "Approval has been revoked"

    if ledger.is_consumed(approval_id):
        return False, "Approval has already been consumed (replay blocked)"

    expiry_dt = datetime.fromisoformat(rec["approval_expiry"])
    if expiry_dt <= datetime.now(timezone.utc):
        return False, "Approval has expired"

    return True, "Authorization verified"


def execute_real_repair_workflow(
    *,
    model: str = "qwen2.5:3b",
    docker_image: Optional[str] = None,
    docker_checker: Callable[[str], DiagnosticCheck] = check_docker_environment,
    llm_checker: Callable[[ForgeSettings, float], DiagnosticCheck] = check_llm_provider,
    sandbox_factory: Optional[Callable[[], Any]] = None,
    provider_factory: Callable[..., Any] = get_provider,
    approval_prompt_fn: Optional[Callable[[str], str]] = None,
    interactive_override: Optional[bool] = None,
    approver_override: Optional[str] = None,
) -> int:
    """Run the end-to-end production-adapter supervised repair demonstration."""
    settings = ForgeSettings(
        llm_provider="ollama",
        llm_model=model,
        allow_cloud_fallback=False,
        **({"docker_image": docker_image} if docker_image else {}),
    )
    print("=" * 72)
    print("FORGE Genuine Supervised Repair Demonstration (Production Adapters)")
    print(f"Diagnosis Mode: PROVIDED_FINDING | Local Ollama: {model} | Image: {settings.docker_image}")
    print("=" * 72)

    docker_check = docker_checker(settings.docker_image)
    if not docker_check.is_healthy:
        print(f"\n[BLOCKED] Docker sandbox unavailable: {docker_check.message}", file=sys.stderr)
        print("Host execution of untrusted repository tests is strictly refused.", file=sys.stderr)
        if docker_check.actionable_remediation:
            print(f"Remediation: {docker_check.actionable_remediation}", file=sys.stderr)
        return 2

    ollama_check = llm_checker(settings, 5.0)
    if not ollama_check.is_healthy:
        print(f"\n[BLOCKED] Local Ollama unavailable: {ollama_check.message}", file=sys.stderr)
        if ollama_check.actionable_remediation:
            print(f"Remediation: {ollama_check.actionable_remediation}", file=sys.stderr)
        return 2

    sandbox = sandbox_factory() if sandbox_factory is not None else DockerSandbox(docker_image=settings.docker_image)
    provider = provider_factory("ollama", model=model)

    with tempfile.TemporaryDirectory(prefix="forge_real_demo_") as tmp:
        tmp_path = Path(tmp)
        repo_path, base_sha = _init_buggy_repo(tmp_path)
        discount_sha_before = hashlib.sha256((repo_path / "pricing" / "discount.py").read_bytes()).hexdigest()
        print(f"\n[1/9] Created Original Buggy Repository: {repo_path} (HEAD: {base_sha[:12]})")

        # Preflight check: verify configured Docker image contains pytest when using real DockerSandbox
        if isinstance(sandbox, DockerSandbox):
            dep_req = SandboxRequest(
                request_id=f"req_dep_{uuid.uuid4().hex[:8]}",
                run_id="run_real_demo",
                workspace_path=repo_path,
                command=["python3", "-m", "pytest", "--version"],
                network_policy=NetworkPolicy.DISABLED,
            )
            dep_res = sandbox.run(dep_req)
            if dep_res.exit_code != 0:
                print(
                    f"[BLOCKED] Configured sandbox image '{settings.docker_image}' lacks pytest: "
                    f"{(dep_res.stderr or dep_res.stdout).strip()}",
                    file=sys.stderr,
                )
                return 2

        # 2. Reproduce defect inside Docker and classify output rigorously
        repro_req = SandboxRequest(
            request_id=f"req_repro_{uuid.uuid4().hex[:8]}",
            run_id="run_real_demo",
            workspace_path=repo_path,
            command=["pytest", "-q"],
            network_policy=NetworkPolicy.DISABLED,
            env_vars={"PYTHONPATH": "/workspace"},
        )
        repro_res = sandbox.run(repro_req)
        repro_class, repro_diag = classify_reproduction_result(repro_res)
        if repro_class != "reproduced":
            print(f"[FAIL] Defect reproduction did not observe target failure ({repro_class}): {repro_diag}", file=sys.stderr)
            return 1
        print(f"[2/9] Defect Reproduced Inside Docker: {repro_diag}")

        # 3. Grounded RepairPlan synthesis via local Ollama (PROVIDED_FINDING)
        store = ForgeStore(db_path=tmp_path / "real_demo.sqlite3")
        store.create_run(str(repo_path), run_id="run_real_demo")
        finding = Finding(
            finding_id="find_real_demo_01",
            run_id="run_real_demo",
            title="VIP discount boundary condition uses > instead of >=",
            description="calculate_discount(100.0, 'vip') returns 100.0 instead of 80.0 because subtotal > 100.0 excludes 100.0.",
            severity=FindingSeverity.HIGH,
            lifecycle_state=FindingLifecycleState.REPRODUCED,
            affected_files=["pricing/discount.py"],
            supporting_evidence_ids=["evi_real_demo_01"],
        )
        store.create_finding(
            run_id="run_real_demo",
            finding_id=finding.finding_id,
            title=finding.title,
            description=finding.description,
        )
        evidence = create_evidence(
            run_id="run_real_demo",
            evidence_type=EvidenceType.REPRODUCTION_RESULT,
            description="Docker pytest reproduction failure",
            content=(repro_res.stdout or "") + "\n" + (repro_res.stderr or ""),
            file_path="pricing/discount.py",
            finding_id=finding.finding_id,
            evidence_id="evi_real_demo_01",
        )
        store.attach_evidence(evidence)

        planner = RepairPlanner(llm_provider=provider, model_name=model)
        plan = planner.plan_repair(
            finding_id=finding.finding_id,
            target_repo=repo_path,
            base_commit_sha=base_sha,
            finding=finding,
            store=store,
        )
        if not plan or plan.status != RepairPlanStatus.VALIDATED or not plan.patch_candidate:
            print(f"[FAIL] RepairPlanner did not produce a valid grounded patch (status={getattr(plan, 'status', None)}).", file=sys.stderr)
            return 1

        workflow_id = f"wf_real_demo_{uuid.uuid4().hex[:8]}"
        strategy_id = "minimal_ast_repair"
        allowed_files = [plan.target_file]
        approver = approver_override or getpass.getuser()
        now = datetime.now(timezone.utc)
        expiry_iso = (now + timedelta(hours=1)).isoformat()
        canonical_digest = compute_canonical_repair_approval_digest(
            plan=plan,
            target_repo=repo_path,
            base_commit_sha=base_sha,
            strategy_id=strategy_id,
            allowed_files=allowed_files,
            approver=approver,
            expiry_iso=expiry_iso,
        )

        print(f"[3/9] Grounded RepairPlan Generated: {plan.plan_id} (canonical_digest={canonical_digest[:16]}...)")
        print("\n--- Proposed Unified Diff ---")
        print(plan.patch_candidate.unified_diff)
        print("-----------------------------")

        # 4. Mandatory interactive human approval (never auto-authorized)
        is_interactive = sys.stdin.isatty() if interactive_override is None else interactive_override
        if not is_interactive:
            print("[4/9] Human Approval Gate: non-interactive stdin detected; refusing automatic authorization.", file=sys.stderr)
            return 2

        prompt_fn = approval_prompt_fn or input
        answer = prompt_fn("[4/9] Approve applying this patch in an isolated workspace? Type 'yes' to approve: ").strip().lower()
        if answer != "yes":
            print("[ABORTED] Human operator declined approval.")
            return 1

        ledger = ApprovalLedger(db_path=tmp_path / "real_approvals.sqlite3")
        approval_id = f"apr_{plan.plan_id}"
        recorded = ledger.record_approval(
            approval_id=approval_id,
            workflow_id=workflow_id,
            repair_plan_id=plan.plan_id,
            plan_digest=canonical_digest,
            approved_strategy_id=strategy_id,
            approved_file_paths=allowed_files,
            approval_timestamp=now.isoformat(),
            approval_expiry=expiry_iso,
            approver_reference=approver,
            auth_channel="interactive_cli",
            status="approved",
            operator_principal=approver,
        )
        if not recorded:
            print("[FAIL] Failed to persist approval record in ApprovalLedger.", file=sys.stderr)
            return 1

        # Re-verify authorization immediately before consequential execution
        auth_ok, auth_msg = verify_persisted_authorization(
            ledger=ledger,
            approval_id=approval_id,
            workflow_id=workflow_id,
            expected_digest=canonical_digest,
            expected_files=allowed_files,
            approver=approver,
        )
        if not auth_ok:
            print(f"[FAIL] Pre-execution authorization re-verification failed: {auth_msg}", file=sys.stderr)
            return 1
        print(f"[5/9] Persisted Approval Re-Verified for {approver} (canonical digest bound)")

        # 6. Single authoritative execution & Docker regression verification via RepairVerifier
        verifier = RepairVerifier(sandbox=sandbox)
        ver_res = verifier.verify_plan(
            plan=plan,
            target_repo=repo_path,
            store=store,
            verification_command=["pytest", "-q"],
            pre_patch_outcome=ReproductionOutcome.REPRODUCED,
            oracle_verified=True,
        )
        print(f"[6/9] Docker Regression Verification Outcome: {ver_res.outcome.value}")
        if ver_res.outcome != RepairOutcome.REPAIR_VERIFIED or not ver_res.patch_applied:
            print(f"[FAIL] Verification did not pass: {ver_res.diagnostic}", file=sys.stderr)
            return 1

        ledger.record_consumed(approval_id, f"exec_{plan.plan_id}")

        # 7-9. Genuine audit & target immutability verification
        discount_sha_after = hashlib.sha256((repo_path / "pricing" / "discount.py").read_bytes()).hexdigest()
        git_status = subprocess.run(
            ["git", "status", "--porcelain"], cwd=repo_path, check=True, capture_output=True, text=True
        ).stdout.strip()
        if git_status != "" or discount_sha_before != discount_sha_after:
            print("[FAIL] Original target repository was mutated!", file=sys.stderr)
            return 1

        persisted_apr = ledger.get_approval(approval_id)
        attempts = store.list_repair_attempts(plan.plan_id)
        audit_ok = (
            persisted_apr is not None
            and ledger.get_workflow_for_approval(approval_id) == workflow_id
            and ledger.is_consumed(approval_id)
            and any(a.outcome == RepairOutcome.REPAIR_VERIFIED for a in attempts)
        )
        if not audit_ok:
            print("[FAIL] Audit ledger or repair attempt verification failed!", file=sys.stderr)
            return 1

        print("[7/9] Original Repository Clean: True (SHA-256 unchanged)")
        print("[8/9] Approval Ledger & Audit Store Verified (consumed binding & repair attempt persisted)")
        print("[9/9] Genuine Supervised Repair Demonstration Succeeded.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="FORGE Genuine Production Supervised Repair Demo")
    parser.add_argument("--model", default="qwen2.5:3b", help="Local Ollama model name (default: qwen2.5:3b)")
    parser.add_argument("--docker-image", default=None, help="Docker sandbox image override (e.g. forge-runner:py311)")
    args = parser.parse_args()
    return execute_real_repair_workflow(model=args.model, docker_image=args.docker_image)


if __name__ == "__main__":
    raise SystemExit(main())
