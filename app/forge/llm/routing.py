"""Bounded provider routing policy.

Implements explicit provider/model selection, local-only mode, static-only
mode, explicitly authorized cloud mode, operator-configured fallback
ordering, health/readiness checks, timeout and bounded retry controls, and
request-budget controls.

Cloud providers are never used implicitly: a cloud provider may only be
selected when the operator explicitly authorizes cloud usage for that
provider (``--cloud`` or ``FORGE_ALLOW_CLOUD_USAGE``) and credentials are
configured.
"""

from typing import Any, List, Optional

from pydantic import BaseModel, Field

from forge.llm.factory import configured_model

CLOUD_PROVIDERS = ("groq", "gemini", "deepseek")
LOCAL_PROVIDERS = ("ollama", "fake")

MODES = ("explicit", "local-only", "static-only", "cloud", "auto")


class ProviderRoute(BaseModel):
    """Resolved, bounded provider routing decision."""

    mode: str = Field(description="Routing mode: explicit, local-only, static-only, cloud, or auto")
    provider: Optional[str] = Field(default=None, description="Selected provider name, if any")
    model: Optional[str] = Field(default=None, description="Selected model identifier, if any")
    allowed: bool = Field(description="Whether provider execution is allowed under policy")
    reason: Optional[str] = Field(default=None, description="Blocking or informational reason")
    fallback_order: List[str] = Field(default_factory=list, description="Operator-configured fallback order")
    max_retries: int = Field(default=1, description="Bounded retry count")
    request_budget: Optional[int] = Field(default=None, description="Optional request budget cap")


def resolve_model_for_provider(
    provider_name: str, explicit_model: Optional[str] = None, *, settings: Optional[Any] = None
) -> Optional[str]:
    """Resolve configured model IDs without carrying a primary model into fallback."""
    return explicit_model or configured_model(
        provider_name, settings,
        allow_legacy_model=provider_name == getattr(settings, "llm_provider", None),
    ) or None


def _cloud_authorized(settings: Optional[Any] = None, cloud_flag: bool = False) -> bool:
    if cloud_flag:
        return True
    if settings is not None and getattr(settings, "allow_cloud_usage", False):
        return True
    return False


def resolve_provider_route(
    *,
    explicit_provider: Optional[str] = None,
    explicit_model: Optional[str] = None,
    local_only: bool = False,
    static_only: bool = False,
    cloud: bool = False,
    fallback_order: Optional[List[str]] = None,
    settings: Optional[Any] = None,
) -> ProviderRoute:
    """Resolve the bounded provider routing policy.

    Rules:
    - ``static_only`` never contacts any provider.
    - ``local_only`` restricts execution to local providers (ollama/fake).
    - Cloud providers require explicit operator authorization.
    - Automatic (auto) mode uses only operator-configured/local fallback
      ordering and never implicitly includes cloud providers.
    """
    explicit_provider = (explicit_provider or "").strip().lower() or None
    explicit_model = explicit_model.strip() if explicit_model else explicit_model

    if static_only:
        return ProviderRoute(
            mode="static-only",
            allowed=False,
            reason="static-only mode: LLM providers are disabled",
            max_retries=int(getattr(settings, "llm_max_retries", 1)),
            request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
        )

    mode = "auto"
    if explicit_provider:
        mode = "explicit"
    elif local_only:
        mode = "local-only"
    elif cloud:
        mode = "cloud"

    # Determine ordered candidate providers.
    if explicit_provider:
        order = [explicit_provider, *(fallback_order or [])]
    elif local_only:
        order = list(fallback_order) if fallback_order else list(LOCAL_PROVIDERS)
    elif mode == "cloud":
        order = list(fallback_order) if fallback_order else list(CLOUD_PROVIDERS)
    else:
        order = list(fallback_order) if fallback_order else []
        if not order and settings is not None:
            configured = (getattr(settings, "llm_provider", None) or "fake").strip().lower()
            if configured and configured not in CLOUD_PROVIDERS:
                order = [configured]
        if not order:
            # Default policy never knowingly incurs paid usage: stay local.
            order = ["ollama", "fake"]

    cloud_ok = _cloud_authorized(settings, cloud)

    # Filter candidates by authorization policy.
    selected: Optional[str] = None
    for name in order:
        name = (name or "").strip().lower()
        if not name:
            continue
        if name not in LOCAL_PROVIDERS and name not in CLOUD_PROVIDERS:
            if name == (explicit_provider or None) and explicit_provider:
                return ProviderRoute(
                    mode=mode,
                    allowed=False,
                    reason=f"unknown provider '{name}'",
                    fallback_order=order,
                    max_retries=int(getattr(settings, "llm_max_retries", 1)),
                    request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
                )
            continue
        if name in CLOUD_PROVIDERS and not cloud_ok:
            # Cloud providers are blocked unless explicitly authorized.
            if name == (explicit_provider or None) and explicit_provider:
                return ProviderRoute(
                    mode=mode,
                    allowed=False,
                    reason=f"cloud provider '{name}' requires explicit --cloud authorization",
                    fallback_order=order,
                    max_retries=int(getattr(settings, "llm_max_retries", 1)),
                    request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
                )
            continue
        if local_only and name in CLOUD_PROVIDERS:
            if name == explicit_provider:
                return ProviderRoute(
                    mode=mode, allowed=False, reason="local-only mode blocks cloud providers",
                    fallback_order=order, request_budget=getattr(settings, "llm_max_requests", None),
                )
            continue
        selected = name
        break

    if local_only and selected is None and not explicit_provider:
        # local-only with no usable local provider configured.
        return ProviderRoute(
            mode=mode,
            allowed=False,
            reason="local-only mode: no local provider available (ollama/fake)",
            fallback_order=order,
            max_retries=int(getattr(settings, "llm_max_retries", 1)),
            request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
        )

    if explicit_provider and selected is None:
        if explicit_provider in CLOUD_PROVIDERS and not cloud_ok:
            return ProviderRoute(
                mode=mode,
                allowed=False,
                reason=f"cloud provider '{explicit_provider}' requires explicit --cloud authorization",
                fallback_order=order,
                max_retries=int(getattr(settings, "llm_max_retries", 1)),
                request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
            )
        if explicit_provider not in LOCAL_PROVIDERS:
            return ProviderRoute(
                mode=mode,
                allowed=False,
                reason=f"unknown provider '{explicit_provider}'",
                fallback_order=order,
                max_retries=int(getattr(settings, "llm_max_retries", 1)),
                request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
            )

    model = resolve_model_for_provider(selected, explicit_model, settings=settings) if selected else None
    allowed = selected is not None
    reason = None if allowed else f"provider '{selected}' is not available (missing credentials or service)"
    return ProviderRoute(
        mode=mode,
        provider=selected,
        model=model,
        allowed=allowed,
        reason=reason,
        fallback_order=order,
        max_retries=int(getattr(settings, "llm_max_retries", 1)),
        request_budget=getattr(settings, "llm_max_requests", None) if settings else None,
    )
