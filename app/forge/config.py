"""Configuration management for FORGE using Pydantic Settings."""

import os
import re
import sqlite3
from pathlib import Path
from typing import List, Optional, Tuple
from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|secret|token|password|auth|bearer)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]{8,})['\"]?"),
    re.compile(r"(?i)(authorization\s*[:=]\s*['\"]?(?:bearer|basic)\s+)([a-zA-Z0-9_\-\.=+/]{8,})['\"]?"),
    re.compile(r"(?i)(bearer\s+)([a-zA-Z0-9_\-\.]{12,})"),
    re.compile(r"gh[pous]_[a-zA-Z0-9_]{20,255}"),
    re.compile(r"github_pat_[a-zA-Z0-9_]{40,255}"),
    re.compile(r"sk-[a-zA-Z0-9_\-]{20,256}"),
    re.compile(r"xox[baprs]-[a-zA-Z0-9\-]{10,128}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"gsk_[a-zA-Z0-9]{20,256}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
]


def redact_secrets(text: str) -> str:
    """Scrub sensitive keys and tokens from logs and reports."""
    if not text:
        return text
    sanitized = text
    for pattern in SECRET_PATTERNS:
        sanitized = pattern.sub(r"[REDACTED_SECRET]", sanitized)
    return sanitized


def get_forge_state_dir() -> Path:
    """Return the CWD-independent FORGE state/configuration directory.

    Honors ``FORGE_STATE_DIR`` or ``FORGE_HOME`` when set; otherwise defaults
    to ``~/.forge``.
    """
    override = (os.environ.get("FORGE_STATE_DIR") or os.environ.get("FORGE_HOME") or "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".forge").resolve()


def get_default_db_path() -> Path:
    """Return the default CWD-independent SQLite database path."""
    return get_forge_state_dir() / "forge.sqlite3"


def resolve_env_files() -> Tuple[Path, ...]:
    """Return ordered env files: user-level state dir ``.env``, then CWD ``.env``.

    Explicit process environment variables always take precedence over env files.
    """
    explicit = (os.environ.get("FORGE_ENV_FILE") or "").strip()
    if explicit:
        return (Path(explicit).expanduser(),)
    return (get_forge_state_dir() / ".env", Path(".env"))


def migrate_legacy_database(source: Path, destination: Optional[Path] = None) -> Path:
    """Safely copy a legacy SQLite database to the state directory without overwriting or deleting.

    Uses SQLite's online backup API. Refuses if ``source`` does not exist or if
    ``destination`` already exists. Never deletes or modifies ``source``.
    """
    src = Path(source).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"Source database does not exist: {src}")
    dst = (
        Path(destination).expanduser().resolve()
        if destination is not None
        else get_default_db_path().resolve()
    )
    if src == dst:
        raise ValueError(f"Source and destination database paths are identical: {dst}")
    if dst.exists():
        raise FileExistsError(
            f"Destination database already exists and will not be overwritten: {dst}"
        )
    dst.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(src) as src_conn, sqlite3.connect(dst) as dst_conn:
        src_conn.backup(dst_conn)
    return dst


class ForgeSettings(BaseSettings):
    """Central configuration for FORGE runtime."""

    model_config = SettingsConfigDict(
        env_prefix="FORGE_",
        env_file=(".env",),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    env: str = Field(default="development", description="Environment: development, test, or production")
    log_level: str = Field(default="INFO", description="Logging verbosity")

    # Storage paths
    db_path: Path = Field(
        default_factory=get_default_db_path,
        description="Path to SQLite run/event database (defaults to ~/.forge/forge.sqlite3)",
    )
    workspace_dir: Path = Field(
        default=Path("/tmp/forge_workspaces"),
        description="Base temporary directory for acquired repositories",
    )

    # Model & Agent configuration
    llm_provider: str = Field(
        default="fake",
        description="LLM provider: fake, ollama, groq, gemini, or deepseek",
    )
    llm_model: str = Field(default="", description="Model identifier (provider default used when empty)")
    provider_models: dict[str, str] = Field(
        default_factory=dict, description="Model overrides keyed by provider",
    )
    verified_free_cloud_models: list[str] = Field(
        default_factory=list, description="Operator-verified free-only provider=model alternatives",
    )
    llm_api_base: Optional[str] = Field(default=None, description="Custom API endpoint base URL override (for proxy/vLLM)")

    # Per-provider credentials and configuration (supports *_API_KEY and *_API conventions)
    groq_api_key: str = Field(
        default="",
        description="API key for Groq Cloud",
        validation_alias=AliasChoices("GROQ_API_KEY", "GROQ_API", "FORGE_GROQ_API_KEY"),
    )
    gemini_api_key: str = Field(
        default="",
        description="API key for Google Gemini",
        validation_alias=AliasChoices("GEMINI_API_KEY", "GEMINI_API", "FORGE_GEMINI_API_KEY"),
    )
    deepseek_api_key: str = Field(
        default="",
        description="API key for DeepSeek",
        validation_alias=AliasChoices("DEEPSEEK_API_KEY", "DEEPSEEK_API", "FORGE_DEEPSEEK_API_KEY"),
    )
    ollama_base_url: str = Field(
        default="http://localhost:11434",
        description="Base URL for local Ollama server",
        validation_alias=AliasChoices("OLLAMA_BASE_URL", "FORGE_OLLAMA_BASE_URL"),
    )

    # Safety & Resource Limits
    max_steps: int = Field(default=10, description="Maximum agent execution turns per investigation")
    step_timeout_seconds: int = Field(default=60, description="Timeout in seconds per tool execution")
    llm_timeout_seconds: float = Field(
        default=120.0, gt=0, allow_inf_nan=False,
        description="Total timeout in seconds for LLM completion requests and retries",
        validation_alias=AliasChoices("LLM_TIMEOUT_SECONDS", "FORGE_LLM_TIMEOUT_SECONDS"),
    )
    max_output_bytes: int = Field(default=50_000, description="Maximum allowed output bytes per tool execution")
    max_context_tokens: int = Field(default=8_000, description="Token budget cap for prompt context")
    rejection_budget: int = Field(
        default=3,
        description="Maximum rejected finding submissions before blocking further submissions in an investigation run",
        validation_alias=AliasChoices("REJECTION_BUDGET", "FORGE_REJECTION_BUDGET"),
    )

    # Docker sandbox options
    docker_image: str = Field(default="python:3.11-slim", description="Base container image for sandbox execution")
    docker_network_disabled: bool = Field(default=True, description="Enforce no-network execution in containers")

    # Cloud-fallback guard — MUST remain False; no automatic provider switching allowed
    allow_cloud_fallback: bool = Field(
        default=False,
        description="Automatic cloud provider fallback is forbidden by security policy. Must remain False.",
    )

    # Explicit operator authorization for cloud provider usage (opt-in).
    # Distinct from allow_cloud_fallback: cloud usage may only run when the
    # operator explicitly authorizes it for a selected provider.
    allow_cloud_usage: bool = Field(
        default=False,
        description="Explicit operator authorization to use cloud providers for a selected provider",
    )

    # Bounded retry / backoff controls for provider invocations
    llm_max_retries: int = Field(
        default=1, ge=0, le=5,
        description="Maximum retry attempts for provider invocations (bounded)",
    )
    llm_retry_backoff_seconds: float = Field(
        default=0.5, ge=0, allow_inf_nan=False,
        description="Base backoff seconds for bounded provider retries (exponential)",
    )

    # Request budget control for provider invocations
    llm_max_requests: Optional[int] = Field(
        default=None, ge=0,
        description="Optional maximum number of provider requests per analysis run (None = unlimited)",
    )

    def get_sanitized_dict(self) -> dict:
        """Return configuration as dictionary with all credentials redacted."""
        raw = self.model_dump()
        for k in ("groq_api_key", "gemini_api_key", "deepseek_api_key"):
            if raw.get(k):
                raw[k] = "[REDACTED]"
            else:
                raw[k] = "(not set)"
        raw["ollama_base_url"] = self.ollama_base_url
        return raw



def get_settings() -> ForgeSettings:
    """Factory to retrieve loaded settings instance."""
    return ForgeSettings(_env_file=resolve_env_files())
