"""Unit tests for the bounded provider routing policy (P14-M3)."""

from types import SimpleNamespace

from forge.llm.routing import resolve_provider_route


def _settings(provider="fake", retries=1, max_requests=None):
    return SimpleNamespace(
        llm_provider=provider,
        llm_max_retries=retries,
        llm_max_requests=max_requests,
        allow_cloud_usage=False,
    )


def test_static_only_never_allows_providers():
    route = resolve_provider_route(static_only=True, settings=_settings())
    assert route.mode == "static-only"
    assert route.allowed is False


def test_local_only_restricts_to_local_providers():
    route = resolve_provider_route(local_only=True, settings=_settings())
    assert route.mode == "local-only"
    assert route.allowed is True
    assert route.provider in ("ollama", "fake")


def test_default_uses_configured_provider():
    route = resolve_provider_route(settings=_settings(provider="fake"))
    assert route.allowed is True
    assert route.provider == "fake"


def test_default_never_selects_cloud_without_authorization():
    route = resolve_provider_route(settings=_settings(provider="groq"))
    assert route.allowed is True
    assert route.provider in ("ollama", "fake")


def test_explicit_cloud_provider_blocked_without_cloud_flag():
    route = resolve_provider_route(explicit_provider="groq", settings=_settings())
    assert route.allowed is False
    assert "cloud" in (route.reason or "")


def test_explicit_cloud_provider_allowed_with_cloud_flag():
    route = resolve_provider_route(explicit_provider="groq", cloud=True, settings=_settings())
    assert route.allowed is True
    assert route.provider == "groq"


def test_explicit_unknown_provider_blocked():
    route = resolve_provider_route(explicit_provider="nope", settings=_settings())
    assert route.allowed is False
    assert route.reason is not None


def test_operator_fallback_order_respected_and_cloud_skipped_when_unauthorized():
    route = resolve_provider_route(fallback_order=["groq", "ollama"], settings=_settings())
    assert route.allowed is True
    assert route.provider == "ollama"


def test_explicit_model_resolution():
    route = resolve_provider_route(explicit_provider="fake", explicit_model="custom-model", settings=_settings())
    assert route.model == "custom-model"
