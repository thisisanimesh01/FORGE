"""Unit and installed-CLI acceptance tests for FORGE P17-M1."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from forge.workflow.p14_selection import compute_content_manifest_digest


def _forge_bin() -> str:
    candidate = Path(__file__).resolve().parents[2] / ".venv" / "bin" / "forge"
    return str(candidate) if candidate.exists() else "forge"


def _init_git_repo(repo: Path, *, remote_url: str = "https://github.com/octocat/demo.git") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    (repo / "CONTRIBUTING.md").write_text("AI contributions are allowed.\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@forge.local"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", remote_url], cwd=repo, check=True, capture_output=True)
    return subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()


def test_installed_cli_paths_detached_offline_and_invalid_model(tmp_path: Path) -> None:
    forge = _forge_bin()
    env = dict(os.environ)
    env["FORGE_DB_PATH"] = str(tmp_path / "forge.sqlite3")

    # 1. Path with spaces + absolute path + static-only JSON
    spaced = tmp_path / "repo with spaces"
    head = _init_git_repo(spaced)
    before_dig = compute_content_manifest_digest(spaced)
    p1 = subprocess.run(
        [forge, str(spaced), "--no-llm", "--json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p1.returncode == 0, p1.stderr
    data1 = json.loads(p1.stdout)
    assert data1.get("status") in {"completed", "ok", "no_findings"} or "repository" in data1 or "findings" in data1
    assert compute_content_manifest_digest(spaced) == before_dig

    # 2. Relative path + local-only
    p2 = subprocess.run(
        [forge, spaced.name, "--no-llm", "--local-only", "--json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p2.returncode == 0, p2.stderr

    # 3. Detached historical commit
    (spaced / "app.py").write_text("def add(a, b):\n    return a + b + 0\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=spaced, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "second"], cwd=spaced, check=True, capture_output=True)
    subprocess.run(["git", "checkout", "--detach", head], cwd=spaced, check=True, capture_output=True)
    p3 = subprocess.run(
        [forge, "contribution-preflight", str(spaced), "--local-only", "--format", "json"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p3.returncode == 0, p3.stderr
    pre = json.loads(p3.stdout)
    assert pre["repository_identity"]["is_detached_head"] is True

    # 4. Unavailable local model fails closed
    p4 = subprocess.run(
        [forge, str(spaced), "--provider", "ollama", "--model", "nonexistent-model-xyz", "--local-only"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert (
        p4.returncode != 0
        or "Model-backed analysis failed" in p4.stderr
        or "no usable model output" in p4.stdout
    )

    # 5. Invalid run_id on contribution-monitor fails closed
    p5 = subprocess.run(
        [forge, "contribution-monitor", str(spaced), "--run-id", "run_does_not_exist", "--static-only"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert p5.returncode != 0
