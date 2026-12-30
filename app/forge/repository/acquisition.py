"""Safe acquisition of remote and local repositories into isolated workspaces."""

import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, List, Optional, Set
from pydantic import BaseModel, ConfigDict, Field

from forge.config import get_settings, redact_secrets
from forge.repository.git_mediator import GitMediator
from forge.repository.protection import (
    create_copytree_ignore,
    purge_protected_paths_from_workspace,
    GitMetadataProtectionError,
)
from forge.repository.validation import (
    TargetType,
    TargetValidationResult,
    assert_contained_path,
    validate_target,
    SecurityError,
)


class AcquiredRepository(BaseModel):
    """Metadata describing a safely acquired repository."""
    model_config = ConfigDict(arbitrary_types_allowed=True)

    target: str
    workspace_path: Path
    base_workspace: Path
    run_token: Optional[str] = None
    is_temporary: bool = True
    resolved_commit_sha: Optional[str] = None
    target_branch: Optional[str] = None
    is_local_copy: bool = False
    trusted_git_path: Optional[Path] = None
    upstream_commit_sha: Optional[str] = None
    analysis_commit_sha: Optional[str] = None
    mediator: Optional[Any] = None


class AcquisitionError(Exception):
    """Raised when repository cloning or acquisition fails."""
    pass


_VALID_GIT_REF_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._/\-]{0,254}$")


def _validate_git_ref(ref_value: str, label: str = "ref") -> str:
    """Validate git branch/tag/commit reference against flag injection and traversal."""
    cleaned = ref_value.strip()
    if (
        not cleaned
        or cleaned.startswith("-")
        or ".." in cleaned
        or "//" in cleaned
        or not _VALID_GIT_REF_RE.match(cleaned)
    ):
        raise SecurityError(f"Unsafe or invalid git {label}: '{ref_value}'")
    return cleaned


def _sanitized_git_env(allowed_protocols: Optional[str] = None) -> dict[str, str]:
    """Build a minimal subprocess environment stripping dangerous GIT_* redirection/hook variables."""
    safe_keys = {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR"}
    env = {k: os.environ[k] for k in safe_keys if k in os.environ}
    if "PATH" not in env:
        env["PATH"] = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    env["GIT_CONFIG_SYSTEM"] = "/dev/null"
    env["GIT_CONFIG_PARAMETERS"] = ""
    env["GIT_CONFIG_COUNT"] = "0"
    env["GIT_HOOKS_PATH"] = "/dev/null"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_DISCOVERY_ACROSS_FILESYSTEM"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = allowed_protocols or "https:file"
    return env


def run_git_command(
    args: list[str],
    cwd: Optional[Path] = None,
    timeout_seconds: int = 60,
    allowed_protocols: Optional[str] = None,
) -> subprocess.CompletedProcess:
    """Run git command securely without shell interpolation and with hooks/filters/symlinks disabled."""
    base_cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "-c", "protocol.ext.allow=never",
        "-c", "core.fsmonitor=false",
        "-c", "core.symlinks=false",
        "-c", "submodule.recurse=false",
        "-c", "diff.external=",
    ]
    if cwd:
        base_cmd.extend(["-c", f"safe.directory={cwd.resolve()}"])
    base_cmd += args
    try:
        result = subprocess.run(
            base_cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
            env=_sanitized_git_env(allowed_protocols=allowed_protocols),
        )
        return result
    except subprocess.TimeoutExpired as e:
        raise AcquisitionError(f"Git command timed out after {timeout_seconds}s: {e}")
    except Exception as e:
        raise AcquisitionError(f"Failed to execute git command: {redact_secrets(str(e))}")


_ACTIVE_RUN_TOKENS: Set[str] = set()
_ACTIVE_TOKENS_LOCK = threading.Lock()
_SESSIONS_DIR_NAME = ".forge_sessions"


def _register_session_lease(
    base_dir: Path,
    run_token: str,
    dest_dir: Path,
    trusted_dir: Optional[Path],
    target: str,
) -> Path:
    """Persist a session-ownership lease for a newly created scratch workspace."""
    sessions_dir = base_dir / _SESSIONS_DIR_NAME
    sessions_dir.mkdir(parents=True, exist_ok=True)
    lease_path = sessions_dir / f"{run_token}.json"
    payload = {
        "run_token": run_token,
        "pid": os.getpid(),
        "created_at": time.time(),
        "workspace_path": str(dest_dir),
        "trusted_git_path": str(trusted_dir) if trusted_dir is not None else None,
        "target": target,
        "state": "active",
    }
    lease_path.write_text(json.dumps(payload), encoding="utf-8")
    with _ACTIVE_TOKENS_LOCK:
        _ACTIVE_RUN_TOKENS.add(run_token)
    return lease_path


def _release_session_lease(base_dir: Path, run_token: Optional[str]) -> None:
    """Remove session-ownership lease after workspace cleanup."""
    if not run_token:
        return
    with _ACTIVE_TOKENS_LOCK:
        _ACTIVE_RUN_TOKENS.discard(run_token)
    lease_path = base_dir / _SESSIONS_DIR_NAME / f"{run_token}.json"
    try:
        if lease_path.exists() or lease_path.is_symlink():
            lease_path.unlink()
    except OSError:
        pass


def _is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` currently exists."""
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def cleanup_stale_session_workspaces(base_dir: Path) -> List[str]:
    """Clean up orphaned scratch workspaces positively owned by dead FORGE sessions.

    Never touches active concurrent sessions or unrelated files/directories.
    """
    resolved_base = base_dir.resolve()
    sessions_dir = resolved_base / _SESSIONS_DIR_NAME
    if not sessions_dir.is_dir():
        return []

    cleaned: List[str] = []
    current_pid = os.getpid()
    for lease_file in sorted(sessions_dir.glob("*.json")):
        try:
            data = json.loads(lease_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        run_token = data.get("run_token")
        pid = data.get("pid")
        if not isinstance(run_token, str) or not run_token:
            continue
        with _ACTIVE_TOKENS_LOCK:
            if run_token in _ACTIVE_RUN_TOKENS:
                continue
        if isinstance(pid, int) and pid != current_pid and _is_pid_alive(pid):
            continue

        ws_raw = data.get("workspace_path")
        trusted_raw = data.get("trusted_git_path")
        ws_path = Path(ws_raw) if isinstance(ws_raw, str) and ws_raw else None
        trusted_path = Path(trusted_raw) if isinstance(trusted_raw, str) and trusted_raw else None

        # Only delete paths contained within resolved_base with expected prefixes
        safe_targets: List[Path] = []
        for candidate in (ws_path, trusted_path):
            if candidate is None:
                continue
            try:
                resolved_cand = candidate.resolve() if not candidate.is_symlink() else candidate
                rel = resolved_cand.parent.resolve().relative_to(resolved_base) if candidate.is_symlink() else resolved_cand.relative_to(resolved_base)
                if str(rel) in {".", ""}:
                    continue
            except Exception:
                continue
            if candidate.name.startswith("repo_") or candidate.name.startswith("trusted_"):
                safe_targets.append(candidate)

        errors = _cleanup_acquisition_paths(
            safe_targets[0] if len(safe_targets) > 0 else None,
            safe_targets[1] if len(safe_targets) > 1 else None,
        )
        if not errors:
            for p in safe_targets:
                cleaned.append(str(p))
            _release_session_lease(resolved_base, run_token)

    return cleaned


def _cleanup_acquisition_paths(
    dest_dir: Optional[Path] = None,
    trusted_dir: Optional[Path] = None,
) -> List[str]:
    """Attempt cleanup of acquisition directories without silently swallowing errors.

    Returns:
        List of error descriptions encountered during cleanup (empty if all succeeded).
    """
    cleanup_errors: List[str] = []
    for path in (dest_dir, trusted_dir):
        if path is None:
            continue
        try:
            if path.exists() or path.is_symlink():
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    path.unlink()
                if path.exists() or path.is_symlink():
                    cleanup_errors.append(f"Directory remains on disk after attempted deletion: {path}")
        except Exception as err:
            cleanup_errors.append(f"Failed to delete {path}: {err}")
    return cleanup_errors


def acquire_repository(
    target: str,
    branch: Optional[str] = None,
    commit_sha: Optional[str] = None,
    custom_workspace: Optional[Path] = None,
    allow_local: bool = True,
) -> AcquiredRepository:
    """Validate and acquire a repository into an isolated workspace."""
    validation: TargetValidationResult = validate_target(target, allow_local=allow_local)
    if not validation.is_valid:
        raise SecurityError(f"Target validation failed: {validation.error}")

    safe_branch = _validate_git_ref(branch, "branch") if branch and branch.strip() else None
    safe_commit = _validate_git_ref(commit_sha, "commit_sha") if commit_sha and commit_sha.strip() else None

    settings = get_settings()
    base_dir = (custom_workspace or settings.workspace_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    # Unique isolated directory name
    run_token = uuid.uuid4().hex[:12]
    dest_dir = base_dir / f"repo_{run_token}"
    dest_dir.mkdir(parents=True, exist_ok=False)
    trusted_dir = base_dir / f"trusted_{run_token}.git"
    _register_session_lease(base_dir, run_token, dest_dir, trusted_dir, target)

    try:
        return _acquire_repository_impl(
            target=target,
            validation=validation,
            safe_branch=safe_branch,
            safe_commit=safe_commit,
            branch=branch,
            settings=settings,
            base_dir=base_dir,
            run_token=run_token,
            dest_dir=dest_dir,
            trusted_dir=trusted_dir,
        )
    except BaseException:
        _cleanup_acquisition_paths(dest_dir, trusted_dir)
        _release_session_lease(base_dir, run_token)
        raise


def _acquire_repository_impl(
    *,
    target: str,
    validation: TargetValidationResult,
    safe_branch: Optional[str],
    safe_commit: Optional[str],
    branch: Optional[str],
    settings: Any,
    base_dir: Path,
    run_token: str,
    dest_dir: Path,
    trusted_dir: Path,
) -> AcquiredRepository:

    target_commit = safe_commit
    if not target_commit and safe_branch and re.match(r"^[0-9a-fA-F]{40}$", safe_branch):
        target_commit = safe_branch

    if validation.target_type == TargetType.REMOTE_GIT:
        # Clone into isolated trusted repository mirror outside analysis workspace
        clone_args = [
            "clone",
            "--config", "core.hooksPath=/dev/null",
            "--config", "core.symlinks=false",
        ]
        if safe_branch and not target_commit:
            clone_args.extend(["--branch", safe_branch])
        clone_args.extend(["--", validation.sanitized_target, str(trusted_dir)])

        remote_proto = "https" if validation.sanitized_target.startswith("https://") else "file"
        result = run_git_command(
            clone_args,
            timeout_seconds=settings.step_timeout_seconds,
            allowed_protocols=remote_proto,
        )
        if result.returncode != 0:
            err_msg = redact_secrets(result.stderr or result.stdout)
            cleanup_errors = _cleanup_acquisition_paths(dest_dir, trusted_dir)
            if cleanup_errors:
                err_details = "; ".join(cleanup_errors)
                raise AcquisitionError(
                    f"Failed to clone repository: {err_msg}. Additionally, workspace cleanup failed: {err_details}"
                )
            raise AcquisitionError(f"Failed to clone repository: {err_msg}")

        # Secure permissions on trusted repository (user-only, mode 0700)
        try:
            os.chmod(trusted_dir, 0o700)
        except OSError:
            pass

        # Explicitly configure cloned repository to disable hooks in local config
        run_git_command(["config", "core.hooksPath", "/dev/null"], cwd=trusted_dir)

        if target_commit:
            run_git_command(["checkout", "--detach", target_commit], cwd=trusted_dir)

        # Extract authentic upstream commit SHA and branch from trusted mirror
        commit_res = run_git_command(["rev-parse", "HEAD"], cwd=trusted_dir)
        upstream_commit_sha = commit_res.stdout.strip() if commit_res.returncode == 0 else target_commit

        branch_res = run_git_command(["rev-parse", "--abbrev-ref", "HEAD"], cwd=trusted_dir)
        resolved_branch = branch_res.stdout.strip() if branch_res.returncode == 0 else branch

        # Instantiate mediator between trusted repository and analysis workspace
        mediator = GitMediator(trusted_git_path=trusted_dir, workspace_path=dest_dir)

        try:
            # Export sanitized working tree into dest_dir (excluding all protected paths)
            mediator.export_sanitized_workspace(dest_dir)
            purge_protected_paths_from_workspace(dest_dir)

            # Initialize clean local Git repository in analysis workspace containing only sanitized files
            run_git_command(["init"], cwd=dest_dir)
            run_git_command(["config", "user.name", "FORGE Analysis Agent"], cwd=dest_dir)
            run_git_command(["config", "user.email", "agent@forge.local"], cwd=dest_dir)
            run_git_command(["config", "core.hooksPath", "/dev/null"], cwd=dest_dir)
            run_git_command(["add", "."], cwd=dest_dir)
            run_git_command(["commit", "-m", "Sanitized analysis workspace snapshot"], cwd=dest_dir)
            analysis_commit_res = run_git_command(["rev-parse", "HEAD"], cwd=dest_dir)
            analysis_commit_sha = analysis_commit_res.stdout.strip() if analysis_commit_res.returncode == 0 else None
        except Exception as e:
            cleanup_errors = _cleanup_acquisition_paths(dest_dir, trusted_dir)
            if cleanup_errors:
                err_details = "; ".join(cleanup_errors)
                raise AcquisitionError(
                    f"Failed to export sanitized repository workspace: {e}. Additionally, workspace cleanup failed: {err_details}"
                ) from e
            raise AcquisitionError(f"Failed to export sanitized repository workspace: {e}") from e

        return AcquiredRepository(
            target=target,
            workspace_path=dest_dir,
            base_workspace=base_dir,
            run_token=run_token,
            is_temporary=True,
            resolved_commit_sha=upstream_commit_sha,
            target_branch=resolved_branch,
            is_local_copy=False,
            trusted_git_path=trusted_dir,
            upstream_commit_sha=upstream_commit_sha,
            analysis_commit_sha=analysis_commit_sha,
            mediator=mediator,
        )

    elif validation.target_type == TargetType.LOCAL_DIRECTORY:
        local_src = Path(validation.sanitized_target).resolve()
        has_git = (local_src / ".git").is_dir()
        has_commits = False
        if has_git:
            commit_chk = run_git_command(["rev-parse", "HEAD"], cwd=local_src)
            has_commits = (commit_chk.returncode == 0)

        if has_git and has_commits:
            # Clone from local source into isolated trusted repository mirror outside analysis workspace
            clone_args = [
                "clone",
                "--no-hardlinks",
                "--config", "core.hooksPath=/dev/null",
                "--config", "core.symlinks=false",
                "--",
                str(local_src),
                str(trusted_dir),
            ]
            res_clone = run_git_command(
                clone_args,
                timeout_seconds=settings.step_timeout_seconds,
                allowed_protocols="file",
            )
            if res_clone.returncode != 0:
                err_msg = redact_secrets(res_clone.stderr or res_clone.stdout)
                cleanup_errors = _cleanup_acquisition_paths(dest_dir, trusted_dir)
                if cleanup_errors:
                    err_details = "; ".join(cleanup_errors)
                    raise AcquisitionError(
                        f"Failed to clone local repository: {err_msg}. Additionally, workspace cleanup failed: {err_details}"
                    )
                raise AcquisitionError(f"Failed to clone local repository: {err_msg}")

            try:
                os.chmod(trusted_dir, 0o700)
            except OSError:
                pass

            run_git_command(["config", "core.hooksPath", "/dev/null"], cwd=trusted_dir)

            if target_commit:
                run_git_command(["checkout", "--detach", target_commit], cwd=trusted_dir)
            elif safe_branch:
                run_git_command(["checkout", "--detach", safe_branch], cwd=trusted_dir)

            commit_res = run_git_command(["rev-parse", "HEAD"], cwd=trusted_dir)
            upstream_commit_sha = commit_res.stdout.strip() if commit_res.returncode == 0 else target_commit

            branch_res = run_git_command(["rev-parse", "--abbrev-ref", "HEAD"], cwd=trusted_dir)
            resolved_branch = branch_res.stdout.strip() if branch_res.returncode == 0 else safe_branch

            mediator = GitMediator(trusted_git_path=trusted_dir, workspace_path=dest_dir)

            try:
                mediator.export_sanitized_workspace(dest_dir)
                purge_protected_paths_from_workspace(dest_dir)

                # Initialize clean local Git repository in analysis workspace containing only sanitized files
                run_git_command(["init"], cwd=dest_dir)
                run_git_command(["config", "user.name", "FORGE Analysis Agent"], cwd=dest_dir)
                run_git_command(["config", "user.email", "agent@forge.local"], cwd=dest_dir)
                run_git_command(["config", "core.hooksPath", "/dev/null"], cwd=dest_dir)
                run_git_command(["add", "."], cwd=dest_dir)
                run_git_command(["commit", "-m", "Sanitized analysis workspace snapshot"], cwd=dest_dir)
                analysis_commit_res = run_git_command(["rev-parse", "HEAD"], cwd=dest_dir)
                analysis_commit_sha = analysis_commit_res.stdout.strip() if analysis_commit_res.returncode == 0 else None
            except Exception as e:
                cleanup_errors = _cleanup_acquisition_paths(dest_dir, trusted_dir)
                if cleanup_errors:
                    err_details = "; ".join(cleanup_errors)
                    raise AcquisitionError(
                        f"Failed to export sanitized repository workspace: {e}. Additionally, workspace cleanup failed: {err_details}"
                    ) from e
                raise AcquisitionError(f"Failed to export sanitized repository workspace: {e}") from e

            return AcquiredRepository(
                target=target,
                workspace_path=dest_dir,
                base_workspace=base_dir,
                run_token=run_token,
                is_temporary=True,
                resolved_commit_sha=upstream_commit_sha,
                target_branch=resolved_branch,
                is_local_copy=True,
                trusted_git_path=trusted_dir,
                upstream_commit_sha=upstream_commit_sha,
                analysis_commit_sha=analysis_commit_sha,
                mediator=mediator,
            )
        else:
            try:
                # Non-git directory or uncommitted git repo: copy unprotected files
                ignore_patterns = create_copytree_ignore(local_src)
                shutil.copytree(local_src, dest_dir, dirs_exist_ok=True, ignore=ignore_patterns, symlinks=False)

                # Strip any uncommitted .git directory or gitfile copied from source to eliminate hooks/metadata
                ws_git = dest_dir / ".git"
                if ws_git.exists() or ws_git.is_symlink():
                    try:
                        if ws_git.is_dir() and not ws_git.is_symlink():
                            shutil.rmtree(ws_git)
                        else:
                            ws_git.unlink()
                    except Exception as err:
                        raise GitMetadataProtectionError(
                            f"Failed to remove uncommitted source .git metadata from workspace: {err}"
                        ) from err

                    # Verify the copied source .git is strictly absent before proceeding
                    if ws_git.exists() or ws_git.is_symlink():
                        raise GitMetadataProtectionError(
                            f"Uncommitted source .git metadata remains present after attempted removal: {ws_git}"
                        )

                purge_protected_paths_from_workspace(dest_dir)

                # Initialize clean git repository in analysis workspace
                run_git_command(["init"], cwd=dest_dir)
                run_git_command(["config", "user.name", "FORGE Analysis Agent"], cwd=dest_dir)
                run_git_command(["config", "user.email", "agent@forge.local"], cwd=dest_dir)
                run_git_command(["config", "core.hooksPath", "/dev/null"], cwd=dest_dir)
                run_git_command(["add", "."], cwd=dest_dir)
                run_git_command(["commit", "-m", "Sanitized analysis workspace snapshot"], cwd=dest_dir)
                analysis_commit_res = run_git_command(["rev-parse", "HEAD"], cwd=dest_dir)
                analysis_commit_sha = analysis_commit_res.stdout.strip() if analysis_commit_res.returncode == 0 else None
            except Exception as e:
                cleanup_errors = _cleanup_acquisition_paths(dest_dir, trusted_dir)
                if cleanup_errors:
                    err_details = "; ".join(cleanup_errors)
                    raise AcquisitionError(
                        f"Failed to acquire uncommitted or non-git directory: {e}. Additionally, workspace cleanup failed: {err_details}"
                    ) from e
                raise AcquisitionError(f"Failed to acquire uncommitted or non-git directory: {e}") from e

            return AcquiredRepository(
                target=target,
                workspace_path=dest_dir,
                base_workspace=base_dir,
                run_token=run_token,
                is_temporary=True,
                resolved_commit_sha=None,
                target_branch=branch,
                is_local_copy=True,
                trusted_git_path=None,
                upstream_commit_sha=None,
                analysis_commit_sha=analysis_commit_sha,
                mediator=None,
            )

    raise SecurityError(f"Unsupported target type: {validation.target_type}")


def cleanup_repository(repo: AcquiredRepository, allowed_base: Optional[Path] = None) -> None:
    """Clean up acquired temporary workspace and trusted mirror safely, verifying containment."""
    if not repo.is_temporary:
        return

    base_dir = (allowed_base or repo.base_workspace).resolve()

    paths_to_clean = []
    if repo.workspace_path and (repo.workspace_path.exists() or repo.workspace_path.is_symlink()):
        paths_to_clean.append(repo.workspace_path)
    if repo.trusted_git_path and (repo.trusted_git_path.exists() or repo.trusted_git_path.is_symlink()):
        paths_to_clean.append(repo.trusted_git_path)

    cleanup_errors: List[str] = []
    for p in paths_to_clean:
        candidate = p if p.is_absolute() else (base_dir / p)

        if candidate.is_symlink():
            if candidate == base_dir:
                raise SecurityError(f"Refusing to delete base workspace directory: {candidate}")
            try:
                candidate.parent.resolve().relative_to(base_dir)
            except ValueError:
                raise SecurityError(
                    f"Refusing to delete path outside permitted workspace root: {candidate} (root: {base_dir})"
                )

            # Never follow symlinks to delete targets; directly unlink symlink to protect external targets
            if candidate.name.startswith("repo_") or candidate.name.startswith("trusted_"):
                try:
                    candidate.unlink()
                    if candidate.exists() or candidate.is_symlink():
                        cleanup_errors.append(f"Symlink remains on disk after attempted deletion: {candidate}")
                except Exception as err:
                    cleanup_errors.append(f"Failed to delete symlink {candidate}: {err}")
        else:
            target_path = candidate.resolve()
            try:
                rel = target_path.relative_to(base_dir)
                if str(rel) in [".", ""]:
                    raise SecurityError(f"Refusing to delete base workspace directory: {target_path}")
            except ValueError:
                raise SecurityError(
                    f"Refusing to delete path outside permitted workspace root: {target_path} (root: {base_dir})"
                )
            if target_path.is_dir() and (target_path.name.startswith("repo_") or target_path.name.startswith("trusted_")):
                try:
                    shutil.rmtree(target_path)
                    if target_path.exists() or target_path.is_symlink():
                        cleanup_errors.append(f"Directory remains on disk after attempted deletion: {target_path}")
                except Exception as err:
                    cleanup_errors.append(f"Failed to delete {target_path}: {err}")
            elif target_path.is_file() and (target_path.name.startswith("repo_") or target_path.name.startswith("trusted_")):
                try:
                    target_path.unlink()
                    if target_path.exists() or target_path.is_symlink():
                        cleanup_errors.append(f"File remains on disk after attempted deletion: {target_path}")
                except Exception as err:
                    cleanup_errors.append(f"Failed to delete {target_path}: {err}")

    if cleanup_errors:
        err_details = "; ".join(cleanup_errors)
        raise AcquisitionError(f"Failed to clean up repository workspace: {err_details}")
    _release_session_lease(base_dir, repo.run_token)
