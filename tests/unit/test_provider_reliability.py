import json
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from forge.cli import app
from forge.config import ForgeSettings
from forge.llm.factory import get_provider
from forge.llm.model_output_contract import extract_json_payload
from forge.llm.models import ChatMessage, LLMRequest, LLMResponse, MessageRole
from forge.llm.openai import OpenAICompatibleProvider
from forge.llm.provider import LLMProviderError, LLMRateLimitError
from forge.llm.routing import resolve_provider_route


def _request(**kwargs) -> LLMRequest:
    return LLMRequest(messages=[ChatMessage(role=MessageRole.USER, content="Calculate 2 + 3.")], **kwargs)


def _completion() -> httpx.Response:
    return httpx.Response(200, json={
        "choices": [{"message": {"content": '{"answer":5}'}, "finish_reason": "stop"}],
        "model": "fixture-model",
        "usage": {"prompt_tokens": 14, "completion_tokens": 5, "total_tokens": 19},
    })


def test_retry_after_is_honored_within_transport_budget() -> None:
    calls = 0

    def respond(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            return httpx.Response(429, headers={"Retry-After": "0"}, text="rate limited")
        return _completion()

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        provider = OpenAICompatibleProvider(
            api_base="http://localhost:11434/v1", http_client=client,
            max_retries=1, retry_backoff_seconds=0,
        )
        result = provider.generate(_request(timeout_seconds=2, max_transport_attempts=2))
    assert calls == result.transport_attempts == 2
    assert result.elapsed_seconds is not None
    assert (result.prompt_tokens, result.completion_tokens, result.total_tokens) == (14, 5, 19)


def test_long_rate_limit_delay_fails_without_replay_or_key_disclosure() -> None:
    calls = 0
    key = "non-production-test-credential"

    def respond(_: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"Retry-After": "60"}, text=f"rejected key {key}")

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        provider = OpenAICompatibleProvider(
            api_base="https://example.com/v1", api_key=key, http_client=client,
        )
        with pytest.raises(LLMRateLimitError) as caught:
            provider.generate(_request(timeout_seconds=2, max_transport_attempts=2))
    assert calls == caught.value.transport_attempts == 1
    assert caught.value.retry_after_seconds == 60
    assert key not in str(caught.value)


@pytest.mark.parametrize("budget", [1, 2])
def test_json_format_negotiation_shares_http_budget(budget: int) -> None:
    formats = []

    def respond(request: httpx.Request) -> httpx.Response:
        formats.append(json.loads(request.content).get("response_format"))
        if formats[-1]:
            return httpx.Response(400, text="response_format is unsupported")
        return _completion()

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        provider = OpenAICompatibleProvider(api_base="http://localhost:11434/v1", http_client=client)
        request = _request(max_transport_attempts=budget, response_format={"type": "json_object"})
        if budget == 1:
            with pytest.raises(LLMProviderError) as caught:
                provider.generate(request)
            assert caught.value.transport_attempts == 1
        else:
            response = provider.generate(request)
            assert response.transport_attempts == 2
            assert response.response_format_used is None
    assert len(formats) == budget


def test_model_mapping_is_consistent_without_leaking_primary_override(monkeypatch) -> None:
    settings = ForgeSettings(
        _env_file=None, llm_provider="ollama", llm_model="legacy",
        ollama_base_url="http://localhost:11434",
        provider_models={"ollama": "local-tuned", "groq": "groq-tuned"},
        llm_max_retries=0,
    )
    monkeypatch.setattr("forge.config.get_settings", lambda: settings)
    selected = resolve_provider_route(explicit_provider="ollama", settings=settings)
    assert selected.model == "local-tuned"
    assert selected.max_retries == 0
    provider = get_provider("ollama")
    assert provider.model == selected.model
    assert provider.max_retries == 0
    assert get_provider("ollama", model="explicit").model == "explicit"
    route = resolve_provider_route(
        explicit_provider="groq", fallback_order=["ollama"], local_only=True, cloud=True, settings=settings,
    )
    assert not route.allowed


def test_json_parser_rejects_duplicate_keys_and_preserves_array_type() -> None:
    assert extract_json_payload('{"answer": 2, "answer": 3}') is None
    assert extract_json_payload('{"answer": NaN}') is None
    assert extract_json_payload('Comment\n```json\n[{"answer":5}]\n```') == [{"answer": 5}]


@pytest.mark.parametrize("limit, exit_code", [(1, 1), (2, 0)])
def test_invalid_model_json_fallback_obeys_request_limit(
    tmp_path: Path, monkeypatch, limit: int, exit_code: int,
) -> None:
    class MalformedProvider:
        model_name = "broken-json"
        calls = 0

        def generate(self, request: LLMRequest) -> LLMResponse:
            self.calls += 1
            assert '{"execution":"genuine","findings":[]}' in request.messages[0].content
            return LLMResponse(content='{"findings": ', transport_attempts=1)

    primary = MalformedProvider()

    def build(provider_name=None, model=None, **kwargs):
        return primary if provider_name == "ollama" else get_provider(provider_name, model)

    monkeypatch.setenv("FORGE_LLM_MAX_REQUESTS", str(limit))
    monkeypatch.setattr("forge.llm.factory.get_provider", build)
    monkeypatch.setattr("forge.cli._verify_provider_model_available", lambda *args, **kwargs: None)
    (tmp_path / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    result = CliRunner().invoke(
        app, ["inspect-path", str(tmp_path), "--provider", "ollama", "--fallback-order", "fake", "--json"],
    )
    assert result.exit_code == exit_code, result.output
    model = json.loads(result.stdout)["model_invocation"]
    assert primary.calls == model["request_count"] == 1
    assert model["attempts"][0]["status"] == "failed"
    if limit == 2:
        assert model["degraded"] is True
        assert model["provider_used"] == "fake"
        assert model["execution"] == "mock"
        assert model["simulated"] is True
        assert model["genuine_inference_succeeded"] is False
        assert model["attempts"][1]["status"] == "simulated"
        assert "Simulated provider response" in result.stdout
        assert model["attempts"][1]["request_count"] == 0


def test_deadline_is_shared_with_structured_format_fallback(monkeypatch) -> None:
    from types import SimpleNamespace

    times = iter([10.0, 10.1, 10.9, 11.1])
    monkeypatch.setattr("forge.llm.openai.time", SimpleNamespace(monotonic=lambda: next(times)))
    sent = []

    def respond(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(400, text="response_format not supported")

    from forge.llm.provider import LLMTimeoutError

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        provider = OpenAICompatibleProvider(api_base="http://localhost:11434/v1", http_client=client)
        with pytest.raises(LLMTimeoutError) as caught:
            provider.generate(_request(timeout_seconds=1, response_format={"type": "json_object"}))
    assert len(sent) == caught.value.transport_attempts == 1
    assert sent[0].extensions["timeout"]["read"] == pytest.approx(0.9)


def test_cloud_fallback_does_not_reuse_primary_endpoint(monkeypatch) -> None:
    settings = ForgeSettings(
        _env_file=None, llm_provider="groq", llm_api_base="https://proxy.example.net/v1",
        gemini_api_key="local-test-key",
    )
    monkeypatch.setattr("forge.config.get_settings", lambda: settings)
    provider = get_provider("gemini", model="fixture", use_default_cloud_endpoint=True)
    assert provider.api_base == "https://generativelanguage.googleapis.com/v1beta/openai"


@pytest.mark.parametrize(
    "primary, overrides, explicit, expected",
    [
        ("groq", {"groq": "specific-id"}, "explicit-id", "explicit-id"),
        ("groq", {"groq": "specific-id"}, None, "specific-id"),
        (" GROQ ", {}, None, "legacy-id"),
        ("ollama", {}, None, "openai/gpt-oss-20b"),
    ],
)
def test_model_resolution_precedence_across_entry_points(
    monkeypatch, primary, overrides, explicit, expected,
) -> None:
    from forge.diagnostics import check_llm_provider
    from forge.llm.factory import describe_provider

    settings = ForgeSettings(
        _env_file=None, llm_provider=primary, llm_model="legacy-id",
        provider_models=overrides, groq_api_key="fixture-credential",
    )
    monkeypatch.setattr("forge.config.get_settings", lambda: settings)
    monkeypatch.setattr("forge.llm.openai.get_settings", lambda: settings)
    route = resolve_provider_route(
        explicit_provider="groq", explicit_model=explicit, cloud=True, settings=settings,
    )
    assert route.model == expected
    assert get_provider("groq", model=explicit).model == expected
    assert describe_provider("groq", model=explicit)["model"] == expected
    assert check_llm_provider(settings, provider_name="groq", model=explicit).details["model"] == expected
    assert OpenAICompatibleProvider(
        api_base="https://api.groq.com/openai/v1", model=explicit
    ).model == expected
