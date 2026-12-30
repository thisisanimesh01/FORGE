"""OpenAI-compatible LLM provider implementation using standard httpx."""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import json
import math
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse
import httpx

from forge.config import redact_secrets, get_settings
from forge.llm.url_safety import URLSecurityError, is_canonical_loopback_url, validate_url_target
from forge.llm.models import (
    ChatMessage,
    LLMRequest,
    LLMResponse,
    MessageRole,
    ToolCallRequest,
    ToolDefinition,
)
from forge.llm.provider import (
    LLMAuthenticationError,
    LLMContextLengthError,
    LLMProviderError,
    LLMRateLimitError,
    LLMTimeoutError,
    LLMUnavailableError,
)


def _server_retry_delay(header: Optional[str]) -> Optional[float]:
    """Parse Retry-After delta seconds or an HTTP date."""
    if not isinstance(header, str) or not header.strip():
        return None
    try:
        seconds = float(header)
    except ValueError:
        try:
            when = parsedate_to_datetime(header)
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            seconds = max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, OverflowError):
            return None
    return seconds if math.isfinite(seconds) and seconds >= 0 else None


def validate_tool_arguments(tool_def: ToolDefinition, args: Any) -> Tuple[bool, Optional[str]]:
    """Validate parsed tool arguments against the tool's JSON schema parameters.

    Returns:
        (is_valid, error_message_if_invalid)
    """
    if not isinstance(args, dict):
        return False, f"Tool arguments for '{tool_def.name}' must be a JSON object, got {type(args).__name__}"

    params = tool_def.parameters or {}
    required = params.get("required", [])
    for req in required:
        if req not in args or args[req] is None:
            return False, f"Missing required parameter '{req}' for tool '{tool_def.name}'"

    props = params.get("properties", {})
    for key, val in list(args.items()):
        if key in props and isinstance(props[key], dict):
            prop_spec = props[key]
            expected_type = prop_spec.get("type")
            if expected_type == "string":
                if not isinstance(val, str):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be a string, got {type(val).__name__}"
            elif expected_type == "integer":
                if isinstance(val, bool):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be an integer, got bool"
                if isinstance(val, str) and val.strip().lstrip("-").isdigit():
                    args[key] = int(val.strip())
                elif not isinstance(val, int):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be an integer, got {type(val).__name__}"
            elif expected_type == "boolean":
                if not isinstance(val, bool):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be a boolean, got {type(val).__name__}"
            elif expected_type == "array":
                if not isinstance(val, list):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be an array, got {type(val).__name__}"
            elif expected_type == "object":
                if not isinstance(val, dict):
                    return False, f"Parameter '{key}' for tool '{tool_def.name}' must be an object, got {type(val).__name__}"

            if "enum" in prop_spec and args[key] not in prop_spec["enum"]:
                return False, f"Parameter '{key}' value {args[key]!r} is not an allowed enum value for '{tool_def.name}' (allowed: {prop_spec['enum']})"

    return True, None


def extract_content_tool_calls(
    content: Optional[str],
    authorized_tools: List[ToolDefinition],
) -> Tuple[List[ToolCallRequest], Optional[str]]:
    """Attempt safe extraction of tool calls from message text content when structured tool calls are absent.

    Supports:
    - JSON inside <tool_call>...</tool_call> tags
    - JSON inside Markdown code fences (```json ... ```)
    - Direct JSON objects or outer matching { ... }

    Only accepts tool names present in authorized_tools.
    Validates arguments against the tool's parameter schema.
    Rejects malformed JSON, unknown tool names, and malformed arguments.
    Does not interpret arbitrary JSON or ordinary explanatory prose as tool calls.

    Returns:
        (tool_calls, extraction_error)
    """
    if not content or not content.strip() or not authorized_tools:
        return [], None

    tool_map = {t.name: t for t in authorized_tools}
    cleaned = content.strip()
    extracted_calls: List[ToolCallRequest] = []
    extraction_errors: List[str] = []

    def _try_parse_candidate(raw_candidate: str, source_label: str) -> bool:
        """Attempt to parse and validate a raw JSON string as a tool call candidate."""
        nonlocal extracted_calls, extraction_errors
        try:
            parsed = json.loads(raw_candidate)
        except json.JSONDecodeError as exc:
            if source_label == "tag":
                extraction_errors.append(f"Malformed JSON in <tool_call> tag: {exc}")
            return False

        candidates = parsed if isinstance(parsed, list) else [parsed]
        found_any = False

        for item in candidates:
            if not isinstance(item, dict):
                continue

            tool_name = None
            tool_args = None

            if "name" in item and isinstance(item["name"], str):
                tool_name = item["name"]
                tool_args = item.get("arguments", item.get("parameters", {}))
            elif "tool" in item and isinstance(item["tool"], str):
                tool_name = item["tool"]
                tool_args = item.get("arguments", item.get("parameters", {}))
            elif "function" in item and isinstance(item["function"], dict):
                fn = item["function"]
                if "name" in fn and isinstance(fn["name"], str):
                    tool_name = fn["name"]
                    tool_args = fn.get("arguments", fn.get("parameters", {}))
            elif "type" in item and item.get("type") == "function" and isinstance(item.get("function"), dict):
                fn = item["function"]
                if "name" in fn and isinstance(fn["name"], str):
                    tool_name = fn["name"]
                    tool_args = fn.get("arguments", fn.get("parameters", {}))

            if not tool_name:
                continue

            if isinstance(tool_args, str):
                try:
                    tool_args = json.loads(tool_args)
                except json.JSONDecodeError as exc:
                    extraction_errors.append(f"Malformed arguments JSON for tool '{tool_name}': {exc}")
                    continue
            elif tool_args is None:
                tool_args = {}

            if tool_name not in tool_map:
                extraction_errors.append(
                    f"Tool '{tool_name}' is not in authorized tools: {sorted(list(tool_map.keys()))}"
                )
                continue

            tool_def = tool_map[tool_name]
            is_valid, arg_err = validate_tool_arguments(tool_def, tool_args)
            if not is_valid:
                extraction_errors.append(arg_err or f"Invalid arguments for tool '{tool_name}'")
                continue

            extracted_calls.append(
                ToolCallRequest(
                    call_id=f"call_text_{len(extracted_calls) + 1}",
                    name=tool_name,
                    arguments=tool_args,
                )
            )
            found_any = True

        return found_any

    # 1. Check for <tool_call> tags
    tag_pattern = re.compile(r"<tool_call>([\s\S]*?)</tool_call>", re.IGNORECASE)
    tag_matches = tag_pattern.findall(cleaned)
    if tag_matches:
        for block in tag_matches:
            _try_parse_candidate(block.strip(), source_label="tag")
        if extracted_calls:
            return extracted_calls, None
        if extraction_errors:
            return [], extraction_errors[0]

    # 2. Check for markdown code fences
    fence_pattern = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```", re.IGNORECASE)
    fence_matches = fence_pattern.findall(cleaned)
    if fence_matches:
        for block in fence_matches:
            _try_parse_candidate(block.strip(), source_label="fence")
        if extracted_calls:
            return extracted_calls, None

    # 3. Check for direct JSON or outermost { ... } / [ ... ]
    if cleaned.startswith("{") or cleaned.startswith("["):
        _try_parse_candidate(cleaned, source_label="direct")
        if extracted_calls:
            return extracted_calls, None

    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate_slice = cleaned[first_brace : last_brace + 1]
        _try_parse_candidate(candidate_slice, source_label="braces")
        if extracted_calls:
            return extracted_calls, None

    first_bracket = cleaned.find("[")
    last_bracket = cleaned.rfind("]")
    if first_bracket != -1 and last_bracket != -1 and last_bracket > first_bracket:
        candidate_slice = cleaned[first_bracket : last_bracket + 1]
        _try_parse_candidate(candidate_slice, source_label="brackets")
        if extracted_calls:
            return extracted_calls, None

    err = extraction_errors[0] if extraction_errors else None
    return [], err


class OpenAICompatibleProvider:
    """HTTP-based provider implementing OpenAI Chat Completions API with tool calling."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        api_base: Optional[str] = None,
        timeout_seconds: Optional[float] = None,
        max_retries: int = 1,
        http_client: Optional[httpx.Client] = None,
        retry_backoff_seconds: Optional[float] = None,
    ):
        import threading
        settings = get_settings()
        self.api_key = api_key if api_key is not None else ""
        raw_base = api_base or settings.llm_api_base or ""
        self.api_base = raw_base.rstrip("/")
        if model and model.strip():
            self.model = model.strip()
        else:
            from forge.llm.factory import _DEFAULT_BASE_URLS, configured_model

            primary = settings.llm_provider or "fake"
            provider_name = next(
                (name for name, url in _DEFAULT_BASE_URLS.items() if url == self.api_base), None
            )
            ollama_base = (getattr(settings, "ollama_base_url", None) or "http://localhost:11434").rstrip("/").removesuffix("/v1")
            if self.api_base in (ollama_base, f"{ollama_base}/v1"):
                provider_name = "ollama"
            if provider_name is None and (
                not api_base or self.api_base == (settings.llm_api_base or "").rstrip("/")
            ):
                provider_name = primary
            self.model = configured_model(provider_name, settings) if provider_name else ""
        self.timeout_seconds = timeout_seconds if timeout_seconds is not None else getattr(settings, "llm_timeout_seconds", 60.0)
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = (
            retry_backoff_seconds
            if retry_backoff_seconds is not None
            else getattr(settings, "llm_retry_backoff_seconds", 0.5)
        )
        self._custom_client = http_client
        self._shared_client: Optional[httpx.Client] = None
        self._client_lock = threading.Lock()

    def is_available(self) -> bool:
        """Return True if API key (on a safe URL) or canonical local loopback endpoint is configured."""
        if not self.api_base:
            return False
        if self.api_key and self.api_key.strip():
            try:
                validate_url_target(self.api_base, allow_loopback=True, resolve_dns=False)
                return True
            except URLSecurityError:
                return False
        return is_canonical_loopback_url(self.api_base)

    def _get_client(self) -> httpx.Client:
        if self._custom_client:
            return self._custom_client
        with self._client_lock:
            if self._shared_client is None or self._shared_client.is_closed:
                self._shared_client = httpx.Client(timeout=self.timeout_seconds, follow_redirects=False)
            return self._shared_client

    def close(self) -> None:
        """Close the pooled HTTP client if initialized."""
        with self._client_lock:
            if self._shared_client is not None and not self._shared_client.is_closed:
                self._shared_client.close()
                self._shared_client = None

    def _format_message(self, msg: ChatMessage) -> Dict[str, Any]:
        """Convert ChatMessage into OpenAI wire format."""
        formatted: Dict[str, Any] = {"role": msg.role.value}

        if msg.content is not None:
            formatted["content"] = msg.content
        else:
            formatted["content"] = ""

        if msg.name:
            formatted["name"] = msg.name

        if msg.tool_call_id:
            formatted["tool_call_id"] = msg.tool_call_id

        if msg.tool_calls:
            formatted["tool_calls"] = [
                {
                    "id": tc.call_id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": json.dumps(tc.arguments),
                    },
                }
                for tc in msg.tool_calls
            ]

        return formatted

    def _build_payload(self, request: LLMRequest) -> Dict[str, Any]:
        """Construct JSON payload for /v1/chat/completions."""
        payload: Dict[str, Any] = {
            "model": request.model or self.model,
            "messages": [self._format_message(m) for m in request.messages],
            "temperature": request.temperature,
        }

        if request.max_tokens:
            payload["max_tokens"] = request.max_tokens

        if request.response_format:
            payload["response_format"] = request.response_format

        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t.name,
                        "description": t.description,
                        "parameters": t.parameters,
                    },
                }
                for t in request.tools
            ]

        return payload

    def _post_completion(
        self,
        client: httpx.Client,
        url: str,
        headers: Dict[str, str],
        payload: Dict[str, Any],
        post_kwargs: Dict[str, Any],
        *,
        deadline: float,
        max_attempts: Optional[int],
    ) -> Tuple[httpx.Response, Optional[str], int]:
        """Share the deadline and HTTP attempt budget across all retry paths."""
        attempts = 0
        retries = 0

        def failure(error: LLMProviderError) -> LLMProviderError:
            error.transport_attempts = attempts
            return error

        def safe_detail(value: str, length: int) -> str:
            if self.api_key:
                value = value.replace(self.api_key, "[REDACTED_SECRET]")
            return redact_secrets(value)[:length]

        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise failure(LLMTimeoutError("LLM request deadline exceeded."))
            attempts += 1
            can_send_again = max_attempts is None or attempts < max_attempts
            can_retry = can_send_again and retries < self.max_retries
            delay = self.retry_backoff_seconds * (2 ** retries)
            try:
                response = client.post(
                    url, json=payload, headers=headers, timeout=remaining, **post_kwargs
                )
            except httpx.RequestError as exc:
                if can_retry and delay < deadline - time.monotonic():
                    retries += 1
                    time.sleep(delay)
                    continue
                detail = safe_detail(str(exc), 200)
                if isinstance(exc, httpx.TimeoutException):
                    raise failure(LLMTimeoutError(f"LLM request timed out: {detail}")) from None
                raise failure(LLMUnavailableError(
                    f"Network error connecting to LLM provider: {detail}"
                )) from None

            if time.monotonic() >= deadline:
                raise failure(LLMTimeoutError("LLM request deadline exceeded."))
            status = response.status_code
            if 300 <= status < 400:
                raise failure(LLMUnavailableError(
                    f"HTTP redirect (status {status}) from LLM endpoint rejected by SSRF policy."
                ))
            if status == 200:
                response_format = payload.get("response_format") or {}
                return response, response_format.get("type"), attempts
            if status in (401, 403):
                raise failure(LLMAuthenticationError(
                    f"LLM authentication failed (HTTP {status}). Check provider credentials."
                ))
            if status == 429:
                retry_after = _server_retry_delay(response.headers.get("Retry-After"))
                if can_retry and retry_after is not None:
                    delay = max(delay, retry_after)
                    if delay <= 30 and delay < deadline - time.monotonic():
                        retries += 1
                        time.sleep(delay)
                        continue
                error = LLMRateLimitError(
                    f"LLM rate limit or quota exceeded (HTTP 429): {safe_detail(response.text, 200)}"
                )
                error.retry_after_seconds = retry_after
                raise failure(error)
            if status >= 500:
                if can_retry and delay < deadline - time.monotonic():
                    retries += 1
                    time.sleep(delay)
                    continue
                raise failure(LLMUnavailableError(
                    f"LLM provider service error (HTTP {status}): {safe_detail(response.text, 200)}"
                ))
            if status == 400:
                detail = response.text.lower()
                if "context_length" in detail or "token" in detail or "maximum context" in detail:
                    raise failure(LLMContextLengthError(
                        f"LLM context length exceeded: {safe_detail(response.text, 200)}"
                    ))
                if can_send_again and "response_format" in payload and (
                    "response_format" in detail or "json_schema" in detail
                ):
                    payload = payload.copy()
                    if (payload["response_format"] or {}).get("type") == "json_schema":
                        payload["response_format"] = {"type": "json_object"}
                    else:
                        del payload["response_format"]
                    continue
                raise failure(LLMProviderError(
                    f"LLM API bad request (HTTP 400): {safe_detail(response.text, 300)}"
                ))
            raise failure(LLMProviderError(
                f"Unexpected HTTP status {status} from LLM provider: {safe_detail(response.text, 200)}"
            ))

    def generate(self, request: LLMRequest) -> LLMResponse:
        """Send chat completion request to endpoint and parse response."""
        started = time.monotonic()
        timeout = min(self.timeout_seconds, request.timeout_seconds or self.timeout_seconds)
        deadline = started + timeout
        if not self.is_available():
            raise LLMAuthenticationError(
                "LLM provider is not configured. Please set provider credentials or configure a local provider."
            )

        if not self.api_base:
            raise LLMUnavailableError(
                "LLM endpoint base URL is not configured. Set api_base or configure a valid provider."
            )

        endpoint = f"{self.api_base}/chat/completions"
        client = self._get_client()
        resolve_live_dns = (
            isinstance(client, httpx.Client)
            and type(getattr(client, "_transport", None)) is httpx.HTTPTransport
        )
        try:
            pinned = validate_url_target(
                endpoint,
                allow_loopback=True,
                resolve_dns=resolve_live_dns,
            )
        except URLSecurityError as exc:
            raise LLMUnavailableError(f"LLM endpoint blocked by SSRF policy: {exc}") from exc

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "FORGE-Security-Auditor/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        target_url = endpoint
        post_kwargs: Dict[str, Any] = {}
        if resolve_live_dns:
            target_url = pinned.build_pinned_url()
            headers["Host"] = pinned.host_header
            if pinned.scheme == "https":
                post_kwargs["extensions"] = {"sni_hostname": pinned.host}

        resp, actual_format, attempts = self._post_completion(
            client, target_url, headers, self._build_payload(request), post_kwargs,
            deadline=deadline, max_attempts=request.max_transport_attempts,
        )

        def malformed(message: str) -> LLMProviderError:
            error = LLMProviderError(message)
            error.transport_attempts = attempts
            return error

        try:
            data = resp.json()
        except ValueError:
            raise malformed("Malformed JSON returned by LLM provider.") from None
        if not isinstance(data, dict):
            raise malformed("LLM response root must be a JSON object.")
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise malformed("LLM response contained no choices.")
        first_choice = choices[0]
        if not isinstance(first_choice, dict) or not isinstance(first_choice.get("message"), dict):
            raise malformed("LLM response choice did not contain a message.")
        msg_data = first_choice["message"]
        finish_reason = first_choice.get("finish_reason") or "stop"
        content = msg_data.get("content")
        if content is not None and not isinstance(content, str):
            raise malformed("LLM response message content must be text or null.")

        # Parse tool calls
        tool_calls: List[ToolCallRequest] = []
        raw_tool_calls = msg_data.get("tool_calls", [])
        extraction_error: Optional[str] = None

        if raw_tool_calls:
            if not isinstance(raw_tool_calls, list):
                raise malformed("LLM response tool_calls must be an array.")
            for idx, tc in enumerate(raw_tool_calls):
                if not isinstance(tc, dict) or not isinstance(tc.get("function"), dict):
                    raise malformed("LLM response contained an invalid tool call.")
                fn = tc["function"]
                call_id = tc.get("id") or f"call_{idx}"
                name = fn.get("name", "")
                raw_args = fn.get("arguments", "{}")

                if isinstance(raw_args, str):
                    try:
                        args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        args = {"raw_arguments": raw_args}
                elif isinstance(raw_args, dict):
                    args = raw_args
                else:
                    args = {}

                tool_calls.append(
                    ToolCallRequest(
                        call_id=call_id,
                        name=name,
                        arguments=args,
                    )
                )
        elif content and request.tools:
            # Fallback: attempt safe content-based tool extraction
            extracted, extraction_error = extract_content_tool_calls(content, request.tools)
            if extracted:
                tool_calls = extracted
                finish_reason = "tool_calls"

        def token_count(value: Any, default: int = 0) -> int:
            return value if type(value) is int and value >= 0 else default

        usage = data.get("usage")
        usage = usage if isinstance(usage, dict) else {}
        p_tokens = token_count(usage.get("prompt_tokens"))
        c_tokens = token_count(usage.get("completion_tokens"))
        t_tokens = token_count(usage.get("total_tokens"), p_tokens + c_tokens)
        resp_model = data.get("model") or request.model or self.model

        return LLMResponse(
            content=content,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
            prompt_tokens=p_tokens,
            completion_tokens=c_tokens,
            total_tokens=t_tokens,
            model=resp_model,
            transport_attempts=attempts,
            elapsed_seconds=round(time.monotonic() - started, 6),
            response_format_used=actual_format,
            extraction_error=extraction_error,
        )
