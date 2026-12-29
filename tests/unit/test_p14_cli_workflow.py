"""CLI workflow tests for Phase 14 (P14-M3)."""

import json

import pytest

from typer.testing import CliRunner

from forge.cli import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _fake_provider_env(monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _parse_json_output(stdout_text):
    idx = stdout_text.find("{")
    assert idx != -1, stdout_text
    return json.loads(stdout_text[idx:])


def test_clean_repo_has_zero_findings(tmp_path):
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["findings"] == []
    assert data["completed"] is True


def test_syntax_error_repo_produces_confirmed_finding(tmp_path):
    _write(tmp_path / "broken.py", "def broken(:\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert len(data["findings"]) == 1
    finding = data["findings"][0]
    assert finding["evidence_classification"] == "confirmed"
    assert finding["defect_category"] == "syntax_error"


def test_invalid_target_fails_closed(tmp_path):
    res = runner.invoke(app, ["inspect-path", str(tmp_path / "missing")])
    assert res.exit_code != 0
    assert "Invalid target" in (res.stdout + res.stderr)


def test_no_llm_never_contacts_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--no-llm", "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["analysis_mode"] == "static-only"
    assert data["model_invocation"] is None


def test_unavailable_configured_model_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code != 0
    assert "LLM model unavailable" in (res.stdout + res.stderr)


def test_interactive_selection_persists_finding(tmp_path):
    _write(tmp_path / "broken.py", "def broken(:\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path)], input="1\n")
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    assert "Selected finding" in res.output
    assert "SyntaxError in broken.py" in res.output


def test_json_output_does_not_prompt(tmp_path):
    _write(tmp_path / "broken.py", "def broken(:\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"], input="1\n")
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["selected_finding"] is None
    assert data["selection_index"] is None


def test_invalid_selection_then_valid(tmp_path):
    _write(tmp_path / "broken.py", "def broken(:\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path)], input="abc\n99\n1\n")
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    assert "Invalid selection" in res.output
    assert "Selected finding" in res.output


def test_cancellation_on_empty_input(tmp_path):
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path)], input="\n")
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    assert "Selected finding" not in res.output


def test_model_invocation_reports_mock_execution(tmp_path):
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["model_invocation"] is not None
    assert data["model_invocation"]["execution"] == "mock"
    assert data["model_invocation"]["invoked"] is True


def _scripted_model_provider(payload):
    from forge.llm.fake import FakeLLMProvider
    from forge.llm.models import LLMResponse

    provider = FakeLLMProvider(
        response_generator=lambda request: LLMResponse(
            content=payload,
            finish_reason="stop",
            prompt_tokens=1,
            completion_tokens=1,
            total_tokens=2,
            model="forge-fake-model",
        )
    )
    return provider


def test_model_output_findings_become_suspected_candidates(tmp_path, monkeypatch):
    import json as _json

    _write(tmp_path / "mod.py", "x = 1\ny = 2\n")
    payload = _json.dumps(
        {
            "execution": "mock",
            "findings": [
                {
                    "title": "Unused variable x",
                    "description": "x is assigned but never used",
                    "affected_file": "mod.py",
                    "start_line": 1,
                    "end_line": 1,
                    "severity": "low",
                    "confidence": "low",
                    "defect_category": "unused_variable",
                }
            ],
        }
    )
    monkeypatch.setattr(
        "forge.llm.factory.get_provider",
        lambda provider_name=None, model=None: _scripted_model_provider(payload),
    )
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["model_invocation"]["execution"] == "mock"
    assert data["model_invocation"]["contract_valid"] is True
    assert len(data["findings"]) == 1
    assert data["findings"][0]["evidence_classification"] == "suspected"
    assert data["findings"][0]["defect_category"] == "unused_variable"


def test_fabricated_model_finding_is_rejected(tmp_path, monkeypatch):
    import json as _json

    _write(tmp_path / "mod.py", "x = 1\n")
    payload = _json.dumps(
        {
            "execution": "genuine",
            "findings": [
                {
                    "title": "Ghost finding",
                    "description": "file does not exist",
                    "affected_file": "ghost.py",
                    "start_line": 1,
                    "end_line": 1,
                    "severity": "low",
                    "confidence": "low",
                    "defect_category": "logic_error",
                }
            ],
        }
    )
    monkeypatch.setattr(
        "forge.llm.factory.get_provider",
        lambda provider_name=None, model=None: _scripted_model_provider(payload),
    )
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["findings"] == []
    assert data["model_invocation"]["rejected"] != []


def test_explicit_cloud_provider_without_authorization_stays_static(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--provider", "groq", "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["analysis_mode"] == "static-only"
    assert data["model_invocation"] is None
    assert any("not authorized" in w["message"] for w in data["warnings"])


def test_static_only_mode_ignores_explicit_cloud_provider(tmp_path, monkeypatch):
    monkeypatch.setenv("FORGE_LLM_PROVIDER", "fake")
    _write(tmp_path / "ok.py", "def f():\n    pass\n")
    res = runner.invoke(app, ["inspect-path", str(tmp_path), "--static-only", "--provider", "groq", "--json"])
    assert res.exit_code == 0, f"{res.stdout}\n{res.stderr}"
    data = _parse_json_output(res.stdout)
    assert data["analysis_mode"] == "static-only"
    assert data["model_invocation"] is None
