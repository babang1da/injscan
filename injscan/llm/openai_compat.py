"""Provider of the OpenAI-compatible chat completions API (Z.ai GLM by default).

Sends `POST {base_url}/chat/completions`; the key goes only in the Authorization header.
Redirects are not followed (SEC-REQ-15): the network layer returns a 3xx status as is,
and here that is a fatal error — the key is never forwarded to another host.
"""

import json
from collections.abc import Callable
from typing import Any

from injscan.errors import FatalLLMError, HttpError, InvalidLLMOutput, TransientLLMError
from injscan.llm.types import (
    ChatRequest,
    ChatResponse,
    HttpResult,
    ToolCall,
    Transport,
    request_to_wire,
)
from injscan.net.http import send
from injscan.redact import scrub

_TRANSIENT_STATUS = frozenset({408, 409, 425, 429})
_ERROR_SNIPPET = 200


def _non_negative_int(value: object) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0


def _default_transport(method: str, url: str, **kwargs: Any) -> HttpResult:
    """The default transport — the package's only network module."""
    return send(method, url, **kwargs)


class OpenAICompatProvider:
    name = "openai_compat"

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        model: str,
        timeout_fn: Callable[[], float],
        allow_http: bool = False,
        max_response_bytes: int = 2_000_000,
        transport: Transport | None = None,
    ) -> None:
        self._url = f"{base_url}/chat/completions"
        self._api_key = api_key
        self._model = model
        self._timeout_fn = timeout_fn
        self._allow_http = allow_http
        self._max_response_bytes = max_response_bytes
        self._transport: Transport = transport if transport is not None else _default_transport

    def chat(self, request: ChatRequest) -> ChatResponse:
        payload = json.dumps(
            {**request_to_wire(request), "model": self._model}, ensure_ascii=False
        ).encode("utf-8")
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        try:
            response = self._transport(
                "POST",
                self._url,
                body=payload,
                headers=headers,
                timeout=max(0.1, self._timeout_fn()),
                max_bytes=self._max_response_bytes,
                allow_http=self._allow_http,
            )
        except HttpError as exc:
            raise TransientLLMError(
                f"LLM request failed: {scrub(str(exc), (self._api_key,))}",
                http_status=exc.http_status,
            ) from exc
        if 300 <= response.status < 400:
            raise FatalLLMError(
                f"LLM endpoint returned HTTP {response.status}; redirects are not followed",
                http_status=response.status,
            )
        detail = self._error_detail(response)
        if response.status in _TRANSIENT_STATUS or response.status >= 500:
            raise TransientLLMError(
                f"LLM API returned HTTP {response.status}: {detail}",
                http_status=response.status,
            )
        if response.status != 200:
            hint = (
                " (unsupported parameter? try INJSCAN_LLM_JSON_MODE=0)"
                if response.status == 400 and request.json_mode
                else ""
            )
            raise FatalLLMError(
                f"LLM API returned HTTP {response.status}: {detail}{hint}",
                http_status=response.status,
            )
        return parse_response(response.body)

    def _error_detail(self, response: HttpResult) -> str:
        text = response.body.decode("utf-8", errors="replace")
        try:
            data = json.loads(text)
            message = data["error"]["message"]
            if isinstance(message, str):
                text = message
        except (ValueError, KeyError, TypeError):
            pass
        return scrub(text, (self._api_key,))[:_ERROR_SNIPPET]


def parse_response(body: bytes) -> ChatResponse:
    """Parses the response into ChatResponse strictly; anything unexpected is InvalidLLMOutput."""
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise InvalidLLMOutput(f"response is not valid JSON ({type(exc).__name__})") from exc
    if not isinstance(data, dict):
        raise InvalidLLMOutput("response is not a JSON object")
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise InvalidLLMOutput("response has no choices")
    message = choices[0].get("message")
    if not isinstance(message, dict):
        raise InvalidLLMOutput("choice has no message")
    content = message.get("content")
    if content is not None and not isinstance(content, str):
        raise InvalidLLMOutput("message.content is not a string")
    finish_reason = choices[0].get("finish_reason")
    usage = data.get("usage")
    model = data.get("model")
    return ChatResponse(
        content=content or "",
        tool_calls=parse_tool_calls(message.get("tool_calls")),
        finish_reason=finish_reason if isinstance(finish_reason, str) else "unknown",
        prompt_tokens=_non_negative_int(
            usage.get("prompt_tokens") if isinstance(usage, dict) else None
        ),
        completion_tokens=_non_negative_int(
            usage.get("completion_tokens") if isinstance(usage, dict) else None
        ),
        model=model if isinstance(model, str) else "",
    )


def parse_tool_calls(raw: object) -> tuple[ToolCall, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise InvalidLLMOutput("tool_calls is not a list")
    calls: list[ToolCall] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict) or not isinstance(item.get("function"), dict):
            raise InvalidLLMOutput(f"tool_calls[{index}] is malformed")
        function = item["function"]
        name = function.get("name")
        arguments = function.get("arguments", "{}")
        call_id = item.get("id")
        if (
            not isinstance(name, str)
            or not name
            or not isinstance(arguments, str)
            or not isinstance(call_id, str)
            or not call_id
        ):
            raise InvalidLLMOutput(f"tool_calls[{index}] is malformed")
        calls.append(ToolCall(id=call_id, name=name, arguments=arguments))
    return tuple(calls)
