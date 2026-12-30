"""LLM provider factory for FORGE.

Resolves ``FORGE_LLM_PROVIDER`` to a configured provider instance without
requiring provider-specific SDKs.  All supported providers expose an
OpenAI-compatible ``/v1/chat/completions`` endpoint, so they are served by the
existing ``OpenAICompatibleProvider`` with provider-specific base-URLs and auth.

Supported providers
-------------------
* ``fake``         — deterministic offline mock (no credentials, no network).
* ``ollama``       — local Ollama inference server (no API key required).
* ``groq``         — Groq Cloud API (OpenAI-compatible; requires ``GROQ_API_KEY``).
* ``gemini``       — Google Gemini via the OpenAI-compatibility shim
                     (requires ``GEMINI_API_KEY``).
* ``deepseek``     — DeepSeek API (OpenAI-compatible; requires ``DEEPSEEK_API_KEY``).

Environment variable reference
-------------------------------
``FORGE_LLM_PROVIDER``  — provider selector (default: ``fake``).
``FORGE_LLM_MODEL``     — model ID override (provider-specific default used when absent).
``FORGE_LLM_API_BASE``  — base-URL override (overrides per-provider default).
``OLLAMA_BASE_URL``     — Ollama base URL (default: http://localhost:11434).
``GROQ_API_KEY``        — Groq API key.
``GEMINI_API_KEY``      — Gemini API key.
``DEEPSEEK_API_KEY``    — DeepSeek API key.

Security invariants
-------------------
* Automatic cloud fallback is forbidden.  If the configured provider is
  unavailable, an ``LLMUnavailableError`` is raised immediately.
* API keys are never logged or included in exception messages.
* Tests always use the ``fake`` provider; no network or credential access is
  required for the normal test suite.
"""

import os
from typing import Dict, Optional

from forge.llm.fake import FakeLLMProvider
from forge.llm.openai import OpenAICompatibleProvider
from forge.llm.provider import LLMProvider, LLMUnavailableError


# ---------------------------------------------------------------------------
# Per-provider defaults
# ---------------------------------------------------------------------------

#: Default model IDs used when ``FORGE_LLM_MODEL`` is not set.
_DEFAULT_MODELS: dict[str, str] = {
    "fake": "forge-fake-model",
    "ollama": "qwen3:1.7b",
    "groq": "openai/gpt-oss-20b",
    "gemini": "gemini-2.5-flash",
    "deepseek": "deepseek-flash",
}

#: Base URL for each cloud provider's OpenAI-compatible endpoint.
_DEFAULT_BASE_URLS: dict[str, str] = {
    "groq": "https://api.groq.com/openai/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai",
    "deepseek": "https://api.deepseek.com/v1",
}


def configured_model(provider: str, settings: object, *, explicit_model: Optional[str] = None) -> str:
    """Resolve a model without inheriting another provider's legacy override."""
    provider = provider.strip().lower().replace("-", "_")
    primary = (getattr(settings, "llm_provider", None) or "fake").strip().lower().replace("-", "_")
    models = getattr(settings, "provider_models", {}) or {}
    legacy = getattr(settings, "llm_model", "") if provider == primary else ""
    return (
        (explicit_model or "").strip()
        or (models.get(provider) or "").strip()
        or (legacy or "").strip()
        or _DEFAULT_MODELS.get(provider, "")
    )


def get_provider(
    provider_name: Optional[str] = None,
    model: Optional[str] = None,
    *,
    use_default_cloud_endpoint: bool = False,
) -> LLMProvider:
    """Return a configured LLM provider instance.

    Provider selection order:
    1. ``provider_name`` argument (from CLI ``--provider`` flag).
    2. ``FORGE_LLM_PROVIDER`` environment variable.
    3. Default: ``fake`` (offline, no credentials needed).

    Model selection order:
    1. ``model`` argument (from CLI ``--model`` flag).
    2. Provider-specific override in ``FORGE_PROVIDER_MODELS``.
    3. ``FORGE_LLM_MODEL`` for the configured primary provider.
    4. Provider default.

    Args:
        provider_name: Override provider key (case-insensitive).
        model: Override model identifier.

    Returns:
        A configured ``LLMProvider`` instance.

    Raises:
        LLMUnavailableError: If provider is unknown or required credentials are
            missing.  **No automatic fallback to other providers.**
    """
    from forge.config import get_settings

    settings = get_settings()
    resolved_provider = (provider_name or settings.llm_provider or "fake").lower().strip().replace("-", "_")

    if use_default_cloud_endpoint and resolved_provider in _DEFAULT_BASE_URLS:
        settings = settings.model_copy(update={"llm_api_base": None})
    model = configured_model(resolved_provider, settings, explicit_model=model)

    if resolved_provider == "fake":
        resolved_model = model
        return FakeLLMProvider(model_name=resolved_model)

    if resolved_provider == "ollama":
        return _build_ollama_provider(model=model, settings=settings)

    if resolved_provider in ("ollama_cloud", "ollama-cloud"):
        raise LLMUnavailableError(
            "Ollama Cloud provider has been removed; Ollama is local-only at http://localhost:11434/v1. "
            "Use 'ollama' with a locally hosted model."
        )

    if resolved_provider == "groq":
        return _build_groq_provider(model=model, settings=settings)

    if resolved_provider == "gemini":
        return _build_gemini_provider(model=model, settings=settings)

    if resolved_provider == "deepseek":
        return _build_deepseek_provider(model=model, settings=settings)

    raise LLMUnavailableError(
        f"Unknown LLM provider '{resolved_provider}'. "
        "Supported providers: fake, ollama, groq, gemini, deepseek. "
        "Set FORGE_LLM_PROVIDER to one of these values."
    )



# ---------------------------------------------------------------------------
# Per-provider builder helpers
# ---------------------------------------------------------------------------


def _build_ollama_provider(model, settings) -> OpenAICompatibleProvider:
    """Build an Ollama provider (local, no API key required)."""
    ollama_base = (
        getattr(settings, "ollama_base_url", None)
        or os.environ.get("OLLAMA_BASE_URL")
        or settings.llm_api_base
        or "http://localhost:11434"
    ).rstrip("/")
    # Ollama's OpenAI-compat path is /v1
    if not ollama_base.endswith("/v1"):
        api_base = f"{ollama_base}/v1"
    else:
        api_base = ollama_base

    resolved_model = model
    # Ollama requires no API key; pass None so the Authorization header is omitted.
    provider = OpenAICompatibleProvider(
        api_key=None,
        model=resolved_model,
        api_base=api_base,
        max_retries=settings.llm_max_retries,
    )
    return provider


def _build_groq_provider(model, settings) -> OpenAICompatibleProvider:
    """Build a Groq Cloud provider."""
    api_key = (
        getattr(settings, "groq_api_key", None)
        or os.environ.get("GROQ_API_KEY")
        or os.environ.get("GROQ_API")
        or ""
    ).strip()
    if not api_key:
        raise LLMUnavailableError(
            "Groq provider requires GROQ_API_KEY to be set. "
            "Add it to your .env file or environment. "
            "No automatic fallback is performed."
        )
    api_base = settings.llm_api_base or _DEFAULT_BASE_URLS["groq"]
    resolved_model = model
    return OpenAICompatibleProvider(
        api_key=api_key,
        model=resolved_model,
        api_base=api_base,
        max_retries=settings.llm_max_retries,
    )


def _build_gemini_provider(model, settings) -> OpenAICompatibleProvider:
    """Build a Gemini provider using Google's OpenAI-compatible shim."""
    api_key = (
        getattr(settings, "gemini_api_key", None)
        or os.environ.get("GEMINI_API_KEY")
        or os.environ.get("GEMINI_API")
        or ""
    ).strip()
    if not api_key:
        raise LLMUnavailableError(
            "Gemini provider requires GEMINI_API_KEY to be set. "
            "Add it to your .env file or environment. "
            "No automatic fallback is performed."
        )
    api_base = settings.llm_api_base or _DEFAULT_BASE_URLS["gemini"]
    resolved_model = model
    return OpenAICompatibleProvider(
        api_key=api_key,
        model=resolved_model,
        api_base=api_base,
        max_retries=settings.llm_max_retries,
    )


def _build_deepseek_provider(model, settings) -> OpenAICompatibleProvider:
    """Build a DeepSeek provider."""
    api_key = (
        getattr(settings, "deepseek_api_key", None)
        or os.environ.get("DEEPSEEK_API_KEY")
        or os.environ.get("DEEPSEEK_API")
        or ""
    ).strip()
    if not api_key:
        raise LLMUnavailableError(
            "DeepSeek provider requires DEEPSEEK_API_KEY to be set. "
            "Add it to your .env file or environment. "
            "No automatic fallback is performed."
        )
    api_base = settings.llm_api_base or _DEFAULT_BASE_URLS["deepseek"]
    resolved_model = model
    return OpenAICompatibleProvider(
        api_key=api_key,
        model=resolved_model,
        api_base=api_base,
        max_retries=settings.llm_max_retries,
    )


def describe_providers() -> Dict[str, dict]:
    """Return sanitized descriptions for every supported provider.

    Credentials are never included in the output.
    """
    from typing import Dict

    result: Dict[str, dict] = {}
    for name in ("fake", "ollama", "groq", "gemini", "deepseek"):
        result[name] = describe_provider(name)
    return result


def describe_provider(provider_name: Optional[str] = None, *, model: Optional[str] = None) -> dict:
    """Return a sanitized description of the current provider configuration.

    Credentials are never included in the output.

    Args:
        provider_name: Override provider key (defaults to ``FORGE_LLM_PROVIDER``).

    Returns:
        Dictionary with keys ``provider``, ``model``, ``api_base``,
        ``credentials_configured``, and ``requires_network``.
    """
    from forge.config import get_settings

    settings = get_settings()
    resolved = (provider_name or settings.llm_provider or "fake").lower().strip().replace("-", "_")

    if resolved == "fake":
        return {
            "provider": "fake",
            "model": configured_model(resolved, settings, explicit_model=model),
            "api_base": "N/A (offline mock)",
            "credentials_configured": True,
            "requires_network": False,
        }

    if resolved == "ollama":
        base = getattr(settings, "ollama_base_url", None) or os.environ.get("OLLAMA_BASE_URL") or settings.llm_api_base or "http://localhost:11434"
        return {
            "provider": "ollama",
            "model": configured_model(resolved, settings, explicit_model=model),
            "api_base": base,
            "credentials_configured": True,  # No key required for local Ollama
            "requires_network": False,        # Local by default
        }

    key_checks = {
        "groq": bool(getattr(settings, "groq_api_key", None) or os.environ.get("GROQ_API_KEY") or os.environ.get("GROQ_API")),
        "gemini": bool(getattr(settings, "gemini_api_key", None) or os.environ.get("GEMINI_API_KEY") or os.environ.get("GEMINI_API")),
        "deepseek": bool(getattr(settings, "deepseek_api_key", None) or os.environ.get("DEEPSEEK_API_KEY") or os.environ.get("DEEPSEEK_API")),
    }
    key_set = key_checks.get(resolved, False)
    base = settings.llm_api_base or _DEFAULT_BASE_URLS.get(resolved, "unknown")

    return {
        "provider": resolved,
        "model": configured_model(resolved, settings, explicit_model=model),
        "api_base": base,
        "credentials_configured": key_set,
        "requires_network": True,
    }
