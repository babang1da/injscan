"""P0-7: model gateway - key control, content-free audit, budget, retries."""

import unittest
from pathlib import Path
from typing import Any

from injscan.audit import AuditLog
from injscan.budget import Budget
from injscan.errors import (
    BudgetExceeded,
    ConfigError,
    FatalLLMError,
    InvalidLLMOutput,
    PolicyDenied,
    TransientLLMError,
)
from injscan.llm import build_provider
from injscan.llm.gateway import LLMGateway
from injscan.llm.mock import MockProvider
from injscan.llm.openai_compat import OpenAICompatProvider
from injscan.llm.types import ChatRequest, ChatResponse, system_message, user_message
from tests.helpers import FAKE_KEY, ScriptedProvider, make_budget, read_events, temp_audit

PROMPT_MARKER = "PROMPT-CONTENT-MARKER"
RESPONSE_MARKER = "RESPONSE-CONTENT-MARKER"


def request(text: str = PROMPT_MARKER) -> ChatRequest:
    return ChatRequest(messages=(system_message("sys"), user_message(text)))


def ok(content: str = "ok") -> ChatResponse:
    return ChatResponse(content=content)


def make_gateway(
    audit: AuditLog, secrets: tuple[str, ...] = (), **budget_options: Any
) -> tuple[LLMGateway, ScriptedProvider, Budget]:
    budget, _ = make_budget(**budget_options)
    provider = ScriptedProvider()
    gateway = LLMGateway(provider, audit=audit, budget=budget, secrets=secrets)
    return gateway, provider, budget


def validate_content(response: ChatResponse) -> str:
    return response.content


class SecretGuardTest(unittest.TestCase):
    def test_key_in_request_body_is_refused_before_provider_call(self) -> None:
        with temp_audit() as audit:
            gateway, provider, budget = make_gateway(audit, secrets=(FAKE_KEY,))
            with self.assertRaises(PolicyDenied) as caught:
                gateway.chat(stage="judge", request=request(f"leak {FAKE_KEY} now"))
            self.assertEqual(caught.exception.check, "llm.secret_in_prompt")
            self.assertEqual(provider.requests, [])
            self.assertEqual(budget.llm_calls, 0)
            events = read_events(audit)
        self.assertEqual([e["event"] for e in events], ["policy.denied"])
        self.assertEqual(events[0]["check"], "llm.secret_in_prompt")

    def test_key_in_system_message_is_refused(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit, secrets=(FAKE_KEY,))
            chat = ChatRequest(messages=(system_message(f"use {FAKE_KEY}"), user_message("x")))
            with self.assertRaises(PolicyDenied):
                gateway.chat(stage="judge", request=chat)
            self.assertEqual(provider.requests, [])

    def test_without_configured_secrets_request_passes(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit)
            provider.responses.append(ok())
            gateway.chat(stage="judge", request=request(f"looks like a key {FAKE_KEY}"))
            self.assertEqual(len(provider.requests), 1)


class AuditTest(unittest.TestCase):
    def test_audit_never_contains_prompt_or_response_content(self) -> None:
        with temp_audit() as audit:
            budget, _ = make_budget()
            provider = ScriptedProvider(ChatResponse(content=RESPONSE_MARKER))
            gateway = LLMGateway(provider, audit=audit, budget=budget)
            gateway.chat(stage="judge", request=request(), segment=3)
            text = Path(audit.path).read_text(encoding="utf-8")
            events = read_events(audit)
        self.assertNotIn(PROMPT_MARKER, text)
        self.assertNotIn(RESPONSE_MARKER, text)
        self.assertEqual([e["event"] for e in events], ["llm.request", "llm.response"])
        self.assertEqual(events[0]["segment"], 3)
        self.assertEqual(events[0]["prompt_chars"], len("sys") + len(PROMPT_MARKER))
        self.assertEqual(events[0]["call_number"], 1)
        self.assertEqual(events[1]["status"], "ok")

    def test_provider_error_is_audited_without_content(self) -> None:
        with temp_audit() as audit:
            budget, _ = make_budget()
            provider = ScriptedProvider(
                TransientLLMError(f"boom {RESPONSE_MARKER}", http_status=503)
            )
            gateway = LLMGateway(provider, audit=audit, budget=budget)
            with self.assertRaises(TransientLLMError):
                gateway.chat(stage="judge", request=request())
            text = Path(audit.path).read_text(encoding="utf-8")
            responses = [e for e in read_events(audit) if e["event"] == "llm.response"]
        self.assertNotIn(PROMPT_MARKER, text)
        self.assertEqual(responses[0]["status"], "error")
        self.assertEqual(responses[0]["http_status"], 503)

    def test_budget_exceeded_is_audited(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit, max_llm_calls=1)
            provider.responses.extend([ok(), ok()])
            gateway.chat(stage="judge", request=request())
            with self.assertRaises(BudgetExceeded):
                gateway.chat(stage="judge", request=request())
            names = [e["event"] for e in read_events(audit)]
        self.assertEqual(names.count("budget.exceeded"), 1)


class BudgetTest(unittest.TestCase):
    def test_exhausted_budget_means_provider_is_not_called(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit, max_llm_calls=1)
            provider.responses.extend([ok(), ok()])
            gateway.chat(stage="judge", request=request())
            with self.assertRaises(BudgetExceeded):
                gateway.chat(stage="judge", request=request())
            self.assertEqual(len(provider.requests), 1)


class RetryTest(unittest.TestCase):
    def test_transient_error_is_retried_once(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit)
            provider.responses.extend([TransientLLMError("down"), ok()])
            result = gateway.chat_validated(
                stage="judge",
                build=lambda attempt: request(f"{PROMPT_MARKER} {attempt}"),
                validate=validate_content,
            )
            self.assertEqual(len(provider.requests), 2)
        self.assertEqual(result, "ok")

    def test_two_transient_errors_raise_the_last_one(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit)
            provider.responses.extend([TransientLLMError("a"), TransientLLMError("b")])
            with self.assertRaises(TransientLLMError) as caught:
                gateway.chat_validated(
                    stage="judge", build=lambda attempt: request(), validate=validate_content
                )
            self.assertEqual(len(provider.requests), 2)
        self.assertEqual(str(caught.exception), "b")

    def test_invalid_output_is_retried_once(self) -> None:
        def validate(response: ChatResponse) -> str:
            if response.content != "good":
                raise InvalidLLMOutput("not good")
            return response.content

        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit)
            provider.responses.extend([ok("bad"), ok("good")])
            result = gateway.chat_validated(
                stage="judge", build=lambda attempt: request(), validate=validate
            )
            self.assertEqual(len(provider.requests), 2)
        self.assertEqual(result, "good")

    def test_fatal_error_is_not_retried(self) -> None:
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit)
            provider.responses.extend([FatalLLMError("401"), ok("unused")])
            with self.assertRaises(FatalLLMError):
                gateway.chat_validated(
                    stage="judge", build=lambda attempt: request(), validate=validate_content
                )
            self.assertEqual(len(provider.requests), 1)

    def test_budget_exceeded_is_not_retried(self) -> None:
        def always_invalid(response: ChatResponse) -> str:
            raise InvalidLLMOutput("nope")

        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit, max_llm_calls=1)
            provider.responses.extend([ok(), ok()])
            with self.assertRaises(BudgetExceeded):
                gateway.chat_validated(
                    stage="judge", build=lambda attempt: request(), validate=always_invalid
                )
            self.assertEqual(len(provider.requests), 1)


class BuildProviderTest(unittest.TestCase):
    def test_mock_provider_needs_no_key(self) -> None:
        provider = build_provider("mock", timeout_fn=lambda: 1.0)
        self.assertIsInstance(provider, MockProvider)

    def test_real_provider_without_key_is_a_config_error(self) -> None:
        with self.assertRaises(ConfigError):
            build_provider("zai", timeout_fn=lambda: 1.0)

    def test_real_provider_is_built_from_primitives(self) -> None:
        provider = build_provider(
            "zai",
            timeout_fn=lambda: 1.0,
            base_url="https://a.invalid/v1",
            api_key=FAKE_KEY,
            model="m",
        )
        self.assertIsInstance(provider, OpenAICompatProvider)


class BudgetAuditTest(unittest.TestCase):
    def test_exhausted_budget_writes_no_llm_request(self) -> None:
        # P0-7: the budget reservation is checked before the llm.request event - the audit
        # has no record of a request that was never sent.
        with temp_audit() as audit:
            gateway, provider, _ = make_gateway(audit, max_llm_calls=1)
            provider.responses = [ok(), ok()]
            gateway.chat(stage="judge", request=request())
            with self.assertRaises(BudgetExceeded):
                gateway.chat(stage="canary", request=request())
            events = read_events(audit)
        self.assertEqual(
            [e["event"] for e in events],
            ["llm.request", "llm.response", "budget.exceeded", "llm.response"],
        )
        self.assertEqual(len(provider.requests), 1)


if __name__ == "__main__":
    unittest.main()
