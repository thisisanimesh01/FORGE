"""Unit tests for bounded Docker health-check retry and fail-closed semantics."""

import subprocess
from types import SimpleNamespace

from forge.sandbox.docker import DockerSandbox, _HEALTH_CACHE, _HEALTH_CACHE_LOCK


def _clear_cache():
    with _HEALTH_CACHE_LOCK:
        _HEALTH_CACHE.clear()


def test_docker_health_retries_transient_timeout_then_succeeds(monkeypatch):
    _clear_cache()
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "info":
            if len(calls) == 1:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=15.0)
            return SimpleNamespace(returncode=0, stdout="29.9.2\n", stderr="")
        if cmd[1] == "image":
            return SimpleNamespace(returncode=0, stdout="sha256:abc123\n", stderr="")
        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setattr("forge.sandbox.docker.subprocess.run", fake_run)
    sandbox = DockerSandbox(docker_image="forge-runner:py311", docker_binary="/usr/local/bin/docker")
    ok, msg = sandbox.check_health(use_cache=False, max_attempts=3, backoff_seconds=0.0)
    assert ok is True
    assert "29.9.2" in msg
    assert len(calls) == 3  # 1st info timeout, 2nd info ok, 3rd image inspect ok


def test_docker_health_does_not_retry_permission_denied(monkeypatch):
    _clear_cache()
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return SimpleNamespace(
            returncode=1,
            stdout="",
            stderr="permission denied while trying to connect to the docker API",
        )

    monkeypatch.setattr("forge.sandbox.docker.subprocess.run", fake_run)
    sandbox = DockerSandbox(docker_image="forge-runner:py311", docker_binary="/usr/local/bin/docker")
    ok, msg = sandbox.check_health(use_cache=False, max_attempts=3, backoff_seconds=0.0)
    assert ok is False
    assert "permission denied" in msg.lower()
    assert len(calls) == 1
