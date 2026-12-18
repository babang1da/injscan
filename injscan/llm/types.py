"""Model call contracts: messages, request, response, provider. Architecture.md §6.2."""

import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Protocol, Required, TypedDict


class FunctionCallWire(TypedDict):
    name: str
    arguments: str  # JSON string


class ToolCallWire(TypedDict):
    id: str
    type: str
    function: FunctionCallWire


class Message(TypedDict, total=False):
    role: Required[str]
    content: Required[str]
    tool_calls: list[ToolCallWire]
    tool_call_id: str


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    parameters: dict[str, object]

    def to_wire(self) -> dict[str, object]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: str  # JSON string from the model — untrusted


@dataclass(frozen=True)
class ChatRequest:
    messages: tuple[Message, ...]
    tools: tuple[ToolSpec, ...] = ()
    max_tokens: int = 2000
    temperature: float = 0.0
    json_mode: bool = False


@dataclass(frozen=True)
class ChatResponse:
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str = "stop"
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""


class ChatProvider(Protocol):
    name: str

    def chat(self, request: ChatRequest) -> ChatResponse: ...


class HttpResult(Protocol):
    """Minimal transport response contract; injscan.net.http.HttpResponse satisfies it."""

    @property
    def status(self) -> int: ...

    @property
    def body(self) -> bytes: ...


Transport = Callable[..., HttpResult]


def system_message(content: str) -> Message:
    return {"role": "system", "content": content}


def user_message(content: str) -> Message:
    return {"role": "user", "content": content}


def assistant_message(content: str, tool_calls: Sequence[ToolCall] = ()) -> Message:
    message: Message = {"role": "assistant", "content": content}
    if tool_calls:
        message["tool_calls"] = [
            {
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": call.arguments},
            }
            for call in tool_calls
        ]
    return message


def tool_message(tool_call_id: str, content: str) -> Message:
    return {"role": "tool", "tool_call_id": tool_call_id, "content": content}


def request_to_wire(request: ChatRequest) -> dict[str, object]:
    """Request body in the OpenAI chat completions format."""
    body: dict[str, object] = {
        "messages": [dict(message) for message in request.messages],
        "max_tokens": request.max_tokens,
        "temperature": request.temperature,
        "stream": False,
    }
    if request.tools:
        body["tools"] = [tool.to_wire() for tool in request.tools]
        body["tool_choice"] = "auto"
    if request.json_mode:
        body["response_format"] = {"type": "json_object"}
    return body


def request_to_json(request: ChatRequest) -> str:
    return json.dumps(request_to_wire(request), ensure_ascii=False)


# Detector result for the mock provider: (category, snippet, reason, severity).
ScanHit = tuple[str, str, str, str]
Scanner = Callable[[str], Sequence[ScanHit]]
