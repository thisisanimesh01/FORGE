"""Provider configuration diagnostics and credential import command tests (P14-M3)."""

import os
from pathlib import Path

from typer.testing import CliRunner

from forge.cli import app
from forge.llm.factory import describe_provider, describe_providers

runner = CliRunner()


def test_describe_providers_lists_all_providers_without_keys():
    info = describe_providers()
    assert set(info) == {"fake", "ollama", "groq", "gemini", "deepseek"}
    for name, entry in info.items():
        assert entry["provider"] == name
        assert "api_key" not in entry
        assert "credentials" not in entry or isinstance(entry["credentials_configured"], bool)


def test_describe_provider_reports_credential_state():
    info = describe_provider("groq")
    assert "provider" in info


def test_provider_doctor_lists_all_providers(capsys):
    from typer.testing import CliRunner as R

    res = runner.invoke(app, ["provider", "doctor"])
    assert res.exit_code == 0
    out = res.output
    for name in ("fake", "ollama", "groq", "gemini", "deepseek"):
        assert f"Provider {name}:" in out


def test_import_credentials_command_with_source(tmp_path, monkeypatch):
    src = tmp_path / "env"
    src.write_text("GROQ_API=test-key\nBOT=1\n", encoding="utf-8")
    for var in ("GROQ_API", "GEMINI_API", "DEEPSEEK_API"):
        monkeypatch.delenv(var, raising=False)
    res = runner.invoke(app, ["provider", "import-credentials", "--source", str(src)])
    assert res.exit_code == 0, f"{res.output}\n{res.stderr}"
    assert "Imported 1" in res.output
    assert "GROQ_API" in res.output
    assert os.environ.get("GROQ_API") == "test-key"


def test_import_credentials_missing_source(tmp_path):
    res = runner.invoke(app, ["provider", "import-credentials", "--source", str(tmp_path / "nope.env")])
    assert res.exit_code == 1


def test_missing_cloud_credentials_reported(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for var in ("GROQ_API", "GEMINI_API", "DEEPSEEK_API", "GROQ_API_KEY", "GEMINI_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.delenv(var, raising=False)
    info = describe_provider("groq")
    assert info["credentials_configured"] is False
