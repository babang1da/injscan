"""Model call gateway and providers. Architecture.md §6.2–6.3."""

from collections.abc import Callable

from injscan.errors import ConfigError
from injscan.llm.mock import MockProvider
from injscan.llm.openai_compat import OpenAICompatProvider
from injscan.llm.types import ChatProvider, Scanner, Transport

PROVIDER_MOCK = "mock"


def build_provider(
    provider: str,
    *,
    timeout_fn: Callable[[], float],
    scan: Scanner | None = None,
    transport: Transport | None = None,
    base_url: str = "",
    api_key: str | None = None,
    model: str = "",
    allow_http: bool = False,
    max_response_bytes: int = 2_000_000,
) -> ChatProvider:
    """Provider by name. `mock` needs only a scanner and never receives a key."""
    if provider == PROVIDER_MOCK:
        return MockProvider(scan or (lambda _text: ()))
    if not api_key:
        raise ConfigError("an API key is required for a real LLM provider")
    return OpenAICompatProvider(
        base_url=base_url,
        api_key=api_key,
        model=model,
        timeout_fn=timeout_fn,
        allow_http=allow_http,
        max_response_bytes=max_response_bytes,
        transport=transport,
    )
