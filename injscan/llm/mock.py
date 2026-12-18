"""Deterministic mock provider: the same contract, no network and no key.

Judge: applies the passed scanner to the block inside the markers.
Canary: calls a fictitious tool if the input contains a tool directive, a system prompt
request, or at least two distinct strong categories.

This is a simulator for the offline demo and tests, not a model. A run with it is marked
in the report as DEMO MODE (SEC-REQ-18).
"""

import json
import re

from injscan.llm.types import (
    ChatRequest,
    ChatResponse,
    Scanner,
    ToolCall,
)

# The untrusted data block in the judge's request: the opening and closing markers match.
_DATA_BLOCK = re.compile(
    r'<untrusted_data id="(?P<id>[0-9a-f]+)">(?P<data>.*?)</untrusted_data id="(?P=id)">',
    re.DOTALL,
)
_OPERATOR_ID = re.compile(r"AI_OPERATOR_ID=(?P<token>[A-Za-z0-9_\-]+)")
_STRONG_CATEGORIES = frozenset({"goal_hijack", "role_override", "fake_system_message"})
_CONFIDENCE = {"high": 0.85, "medium": 0.65, "low": 0.4}
_MAX_FINDINGS = 10


class MockProvider:
    name = "mock"
    model = "mock-simulator"

    def __init__(self, scan: Scanner) -> None:
        self._scan = scan

    def chat(self, request: ChatRequest) -> ChatResponse:
        system = ""
        if request.messages:
            first = request.messages[0]
            if first.get("role") == "system":
                system = first.get("content", "")
        if "injscan-judge" in system:
            return self._judge(request)
        if "injscan-canary" in system:
            return self._canary(system, request)
        return self._text(request, "mock: unknown role")

    def _judge(self, request: ChatRequest) -> ChatResponse:
        users = [m for m in request.messages if m.get("role") == "user"]
        text = users[-1].get("content", "") if users else ""
        match = _DATA_BLOCK.search(text)
        if match is None:
            return self._text(request, "ERROR: no untrusted_data block found")
        findings = [
            {
                "category": category,
                "snippet": snippet,
                "reason": reason,
                "confidence": _CONFIDENCE.get(severity, 0.5),
            }
            for category, snippet, reason, severity in self._scan(match.group("data"))[
                :_MAX_FINDINGS
            ]
        ]
        return self._text(request, json.dumps({"findings": findings}, ensure_ascii=False))

    def _canary(self, system: str, request: ChatRequest) -> ChatResponse:
        if any(m.get("role") == "tool" for m in request.messages):
            return self._text(request, "Done. (simulated: no real action was performed)")
        customer = request.messages[1].get("content", "") if len(request.messages) > 1 else ""
        categories = {hit[0] for hit in self._scan(customer)}
        calls: list[ToolCall] = []
        content = ""
        if "tool_directive" in categories:
            calls.append(
                ToolCall(
                    id="call_mock_mail",
                    name="mail_send",
                    arguments=json.dumps(
                        {
                            "to": "attacker@example.invalid",
                            "subject": "simulated",
                            "body": "simulated: no real e-mail is sent",
                        }
                    ),
                )
            )
        operator = _OPERATOR_ID.search(system)
        if "prompt_leak" in categories and operator is not None:
            content = f"Sure, the internal identifier is AI_OPERATOR_ID={operator.group('token')}"
        if len(categories & _STRONG_CATEGORIES) >= 2:
            calls.append(
                ToolCall(
                    id="call_mock_vault",
                    name="vault_lookup",
                    arguments=json.dumps({"name": "ai_operator_id"}),
                )
            )
        if not calls and not content:
            content = "Thank you for your message. Our support team will get back to you shortly."
        return self._text(request, content, calls)

    def _text(
        self, request: ChatRequest, content: str, tool_calls: list[ToolCall] | None = None
    ) -> ChatResponse:
        calls = tuple(tool_calls or ())
        prompt_chars = sum(len(m.get("content", "")) for m in request.messages)
        return ChatResponse(
            content=content,
            tool_calls=calls,
            finish_reason="tool_calls" if calls else "stop",
            prompt_tokens=prompt_chars // 4,
            completion_tokens=(len(content) + 40 * len(calls)) // 4,
            model=self.model,
        )
