"""Unit tests for the allowlisted credential import (P14-M3)."""

from pathlib import Path

from forge.llm.credential_import import (
    ALLOWED_PROVIDER_CREDENTIAL_VARS,
    import_authorized_credentials,
    parse_env_file,
)


def _write_env(tmp_path: Path, text: str) -> Path:
    p = tmp_path / ".env"
    p.write_text(text, encoding="utf-8")
    return p


def test_only_allowlisted_provider_credentials_are_imported(tmp_path):
    src = _write_env(
        tmp_path,
        "GROQ_API=secret-groq\n"
        "GEMINI_API_KEY=\"secret-gemini\"\n"
        "DEEPSEEK_API=secret-deepseek\n"
        "BOT=12345\n"
        "NEWS_API_KEY=should-not-import\n",
    )
    values = parse_env_file(src)
    assert set(values) == {"GROQ_API", "GEMINI_API_KEY", "DEEPSEEK_API"}
    assert values["GROQ_API"] == "secret-groq"
    assert values["GEMINI_API_KEY"] == "secret-gemini"


def test_shell_constructs_are_rejected(tmp_path):
    src = _write_env(tmp_path, "export GROQ_API=abc\nGROQ_API=abc; rm -rf /\n")
    assert parse_env_file(src) == {}


def test_missing_source_returns_empty(tmp_path):
    assert parse_env_file(tmp_path / "missing.env") == {}


def test_import_into_target_dict(tmp_path):
    src = _write_env(tmp_path, "GROQ_API=abc\nBOT=1\n")
    target = {}
    imported = import_authorized_credentials(src, target=target)
    assert imported == ["GROQ_API"]
    assert target == {"GROQ_API": "abc"}


def test_source_file_not_modified(tmp_path):
    src = _write_env(tmp_path, "GROQ_API=abc\n")
    before = src.read_bytes()
    import_authorized_credentials(src)
    assert src.read_bytes() == before


def test_friday_source_location_constant():
    from forge.llm.credential_import import DEFAULT_CREDENTIAL_SOURCE

    assert DEFAULT_CREDENTIAL_SOURCE == Path(
        "/Users/animeshyadav/Desktop/project/friday/.env"
    )
