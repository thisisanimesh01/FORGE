"""Regression tests for unified CLI repository analysis corrections."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from forge.cli import app

runner = CliRunner()


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def test_inspect_path_json_loads_instruction_files(tmp_path, monkeypatch):
    """load_instruction_files returns a list; RepositoryMap receives it directly."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "pkg" / "__init__.py", "def f():\n    pass\n")
    _write(repo / "README.md", "# Minimal\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    instructions = data["repository_map"]["instructions"]
    assert any(i["file_path"] == "README.md" for i in instructions)


def test_files_analyzed_is_actual_file_count(tmp_path, monkeypatch):
    """files_analyzed must count analyzed files, not functions+classes+methods."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n\n\ndef b():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["files_analyzed"] == 1
    symbol_index = data["repository_map"]["symbol_index"]
    assert symbol_index["total_functions"] >= 2
    assert data["files_discovered"] >= 1


def test_file_counts_derived_from_traversal(tmp_path, monkeypatch):
    """Excluded directory contents are counted as excluded, not analyzed."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    _write(repo / "venv" / "junk.py", "x = 1\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["files_excluded"] >= 1
    assert data["files_analyzed"] == 1
    assert data["files_discovered"] >= 2


def test_evidence_flags_derived_from_evidence(tmp_path, monkeypatch):
    """available_architecture / dependency_evidence reflect actual evidence."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["available_architecture"] is True
    assert data["dependency_evidence"] is False


def test_model_backed_invocation_recorded(tmp_path, monkeypatch):
    """Without --no-llm, a genuine provider invocation is recorded."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["analysis_mode"] == "model-backed"
    assert data["model_invocation"] is not None
    assert data["model_invocation"]["invoked"] is True
    assert data["model_invocation"]["success"] is True


def test_no_llm_never_contacts_provider(tmp_path, monkeypatch):
    """--no-llm must not construct or contact the model provider."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--no-llm", "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["analysis_mode"] == "static-only"
    assert data["model_invocation"] is None


def test_unavailable_model_fails_closed(tmp_path, monkeypatch):
    """Model-backed mode fails closed when the configured model is unavailable."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code != 0
    assert "LLM model unavailable" in (res.stdout + res.stderr)


def test_invalid_target_fails_closed(tmp_path):
    res = runner.invoke(app, ["inspect-path", str(tmp_path / "does-not-exist")])
    assert res.exit_code != 0
    assert "Invalid target" in (res.stdout + res.stderr)


def test_explicit_unavailable_ollama_model_exits_nonzero(tmp_path, monkeypatch):
    """Explicit --provider ollama with an unavailable model must exit nonzero even if default is fake."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(
        app,
        ["inspect-path", str(repo), "--provider", "ollama", "--model", "nonexistent:latest", "--local-only"],
    )
    assert res.exit_code != 0
    assert "unavailable" in (res.stdout + res.stderr).lower()


def test_provider_http_404_exits_nonzero_and_preserves_valid_json(tmp_path, monkeypatch):
    """Runtime HTTP 404 from provider exits nonzero, marks completed=False, and keeps valid JSON."""
    from forge.llm.openai import OpenAICompatibleProvider

    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def broken(:\n    pass\n")

    class _Failing404Provider(OpenAICompatibleProvider):
        def __init__(self):
            super().__init__(api_base="http://127.0.0.1:11434/v1", model="missing:latest")

        def is_available(self) -> bool:
            return True

        def generate(self, request):
            raise RuntimeError("Unexpected HTTP status 404 from LLM provider: model not found")

    monkeypatch.setattr("forge.cli._verify_provider_model_available", lambda *a, **kw: None)
    monkeypatch.setattr("forge.llm.factory.get_provider", lambda provider_name=None, model=None: _Failing404Provider())

    res = runner.invoke(app, ["inspect-path", str(repo), "--provider", "ollama", "--model", "missing:latest", "--json"])
    assert res.exit_code != 0
    data = json.loads(res.stdout)
    assert data["completed"] is False
    assert data["files_analyzed"] == 1
    assert len(data["findings"]) == 1  # Static syntax finding preserved
    assert data["model_invocation"]["success"] is False
    assert "404" in data["model_invocation"]["error"]


def test_provider_timeout_exits_nonzero_with_partial_static_json(tmp_path, monkeypatch):
    """Provider timeout exits nonzero, marks completed=False, and preserves static results."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    return 1\n")

    class _TimeoutProvider:
        model_name = "slow-model"

        def is_available(self) -> bool:
            return True

        def generate(self, request):
            raise TimeoutError("Provider request timed out after 60s")

    monkeypatch.setattr("forge.llm.factory.get_provider", lambda provider_name=None, model=None: _TimeoutProvider())
    res = runner.invoke(app, ["inspect-path", str(repo), "--json"])
    assert res.exit_code != 0
    data = json.loads(res.stdout)
    assert data["completed"] is False
    assert data["files_analyzed"] == 1
    assert data["model_invocation"]["success"] is False
    assert "timed out" in data["model_invocation"]["error"].lower()


def test_static_only_operation_exits_zero(tmp_path, monkeypatch):
    """Explicit --static-only exits 0 and does not invoke a model."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(repo), "--static-only", "--json"])
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["completed"] is True
    assert data["analysis_mode"] == "static-only"
    assert data["model_invocation"] is None


def test_authorized_fallback_reports_provider_used_and_degradation(tmp_path, monkeypatch):
    """When primary local provider is unavailable, authorized fallback succeeds and reports degradation."""
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    monkeypatch.setenv("FORGE_LLM_MODEL", "")
    monkeypatch.setenv("FORGE_PROVIDER_MODELS", "{}")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("FORGE_OLLAMA_BASE_URL", "http://127.0.0.1:9")
    repo = tmp_path / "repo"
    _write(repo / "mod.py", "def a():\n    pass\n")
    res = runner.invoke(
        app,
        ["inspect-path", str(repo), "--fallback-order", "ollama,fake", "--local-only", "--json"],
    )
    assert res.exit_code == 0, f"STDOUT: {res.stdout}\nSTDERR: {res.stderr}"
    data = json.loads(res.stdout)
    assert data["completed"] is True
    assert data["model_provider"] == "forge-fake-model"
    assert data["model_invocation"]["degraded"] is True
    assert data["model_invocation"]["fallback_from"] == "ollama"
    assert data["model_invocation"]["provider_used"] == "fake"
    assert any("degraded" in w["message"].lower() and "fake" in w["message"].lower() for w in data["warnings"])
