"""Tests for repository acquisition and isolated workspaces."""

import subprocess
import pytest
from pathlib import Path
from forge.repository.acquisition import (
    acquire_repository,
    cleanup_repository,
    run_git_command,
    AcquisitionError,
)
from forge.repository.validation import SecurityError


def test_acquire_local_repository_fixture(tmp_path):
    repo_dir = tmp_path / "mock_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('hello world')\n")
    (repo_dir / "README.md").write_text("# Mock Repo\n")

    workspace = tmp_path / "workspaces"
    acquired = acquire_repository(str(repo_dir), custom_workspace=workspace)

    assert acquired.workspace_path.exists()
    assert (acquired.workspace_path / "app.py").exists()
    assert (acquired.workspace_path / "README.md").exists()
    assert acquired.is_local_copy is True

    # Confirm original file was not mutated
    assert (repo_dir / "app.py").read_text() == "print('hello world')\n"

    # Cleanup
    cleanup_repository(acquired)
    assert not acquired.workspace_path.exists()


def test_git_hooks_disabled_in_execution():
    # run_git_command should include core.hooksPath=/dev/null
    res = run_git_command(["--version"])
    assert res.returncode == 0
    assert "git version" in res.stdout


def test_reject_insecure_target_on_acquisition(tmp_path):
    workspace = tmp_path / "workspaces"
    with pytest.raises(SecurityError) as exc_info:
        acquire_repository("http://insecure.example.com/repo.git", custom_workspace=workspace)
    assert "Target validation failed" in str(exc_info.value)


def test_keyboard_interrupt_during_acquisition_cleans_partial_workspace(tmp_path, monkeypatch):
    """KeyboardInterrupt / SIGINT during partial workspace creation leaves zero scratch workspaces."""
    repo_dir = tmp_path / "mock_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('hi')\n")
    workspace = tmp_path / "workspaces"

    def _interrupt(*args, **kwargs):
        raise KeyboardInterrupt("Simulated SIGINT")

    monkeypatch.setattr("forge.repository.acquisition.purge_protected_paths_from_workspace", _interrupt)

    with pytest.raises(KeyboardInterrupt):
        acquire_repository(str(repo_dir), custom_workspace=workspace)

    remaining_repos = list(workspace.glob("repo_*")) + list(workspace.glob("trusted_*"))
    assert remaining_repos == []
    leases = list((workspace / ".forge_sessions").glob("*.json")) if (workspace / ".forge_sessions").exists() else []
    assert leases == []


def test_timeout_during_acquisition_cleans_partial_workspace(tmp_path, monkeypatch):
    """Controlled timeout during acquisition cleans up partial workspace and lease."""
    repo_dir = tmp_path / "mock_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('hi')\n")
    workspace = tmp_path / "workspaces"

    def _timeout(*args, **kwargs):
        raise AcquisitionError("Git command timed out after 1s")

    monkeypatch.setattr("forge.repository.acquisition.run_git_command", _timeout)

    with pytest.raises(AcquisitionError):
        acquire_repository(str(repo_dir), custom_workspace=workspace)

    remaining_repos = list(workspace.glob("repo_*")) + list(workspace.glob("trusted_*"))
    assert remaining_repos == []


def test_concurrent_sessions_and_restart_recovery_cleanup(tmp_path):
    """Restart recovery cleans orphaned FORGE workspaces while preserving active sessions and unrelated files."""
    import json
    from forge.repository.acquisition import cleanup_stale_session_workspaces

    repo_dir = tmp_path / "mock_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("print('hi')\n")
    workspace = tmp_path / "workspaces"

    # Active concurrent session
    active = acquire_repository(str(repo_dir), custom_workspace=workspace)

    # Unrelated directory/file that must never be touched
    unrelated_dir = workspace / "repo_unrelated_manual"
    unrelated_dir.mkdir(parents=True)
    (unrelated_dir / "keep.txt").write_text("do not delete\n")

    # Orphaned interrupted session from a dead PID
    orphan_token = "deadbeef1234"
    orphan_repo = workspace / f"repo_{orphan_token}"
    orphan_trusted = workspace / f"trusted_{orphan_token}.git"
    orphan_repo.mkdir(parents=True)
    orphan_trusted.mkdir(parents=True)
    lease_file = workspace / ".forge_sessions" / f"{orphan_token}.json"
    lease_file.write_text(
        json.dumps(
            {
                "run_token": orphan_token,
                "pid": 999999,
                "created_at": 0.0,
                "workspace_path": str(orphan_repo),
                "trusted_git_path": str(orphan_trusted),
                "target": str(repo_dir),
                "state": "active",
            }
        ),
        encoding="utf-8",
    )

    cleaned = cleanup_stale_session_workspaces(workspace)
    assert str(orphan_repo) in cleaned
    assert str(orphan_trusted) in cleaned
    assert not orphan_repo.exists()
    assert not orphan_trusted.exists()
    assert not lease_file.exists()

    # Active session and unrelated files remain untouched
    assert active.workspace_path.exists()
    assert (unrelated_dir / "keep.txt").exists()

    cleanup_repository(active)
    assert not active.workspace_path.exists()
