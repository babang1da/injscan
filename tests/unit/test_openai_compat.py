"""P0-7: OpenAI-compatible API provider - request body, statuses, response parsing."""

import json
import unittest
from typing import Any

from injscan.errors import FatalLLMError, HttpError, InvalidLLMOutput, TransientLLMError
from injscan.llm.openai_compat import OpenAICompatProvider, parse_response
from injscan.llm.types import ChatRequest, ToolSpec, system_message, user_message
from injscan.net.http import HttpResponse
from tests.helpers import FAKE_KEY

BASE_URL = "https://api.example.invalid/v1"


class Transport:
    """Records the calls and returns a pre-queued response or an exception."""

    def __init__(self, response: HttpResponse | Exception) -> None:
        self.response = response
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def __call__(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        self.calls.append((method, url, kwargs))
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def ok_response(
    content: str | None = "hello",
    tool_calls: list[dict[str, Any]] | None = None,
    finish_reason: str = "stop",
) -> HttpResponse:
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    body = {
        "choices": [{"finish_reason": finish_reason, "index": 0, "message": message}],
        "model": "test-model",
        "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15},
    }
    return HttpResponse(200, (("Content-Type", "application/json"),), json.dumps(body).encode())


def make_provider(transport: Transport, **kwargs: Any) -> OpenAICompatProvider:
    options: dict[str, Any] = {
        "base_url": BASE_URL,
        "api_key": FAKE_KEY,
        "model": "test-model",
        "timeout_fn": lambda: 5.0,
        "transport": transport,
    }
    options.update(kwargs)
    return OpenAICompatProvider(**options)


def simple_request(**kwargs: Any) -> ChatRequest:
    options: dict[str, Any] = {
        "messages": (system_message("sys"), user_message("hi")),
        "json_mode": True,
    }
    options.update(kwargs)
    return ChatRequest(**options)


class RequestShapeTest(unittest.TestCase):
    def test_url_headers_and_body(self) -> None:
        transport = Transport(ok_response())
        make_provider(transport).chat(simple_request(max_tokens=1234))
        method, url, kwargs = transport.calls[0]
        self.assertEqual((method, url), ("POST", f"{BASE_URL}/chat/completions"))
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {FAKE_KEY}")
        body = json.loads(kwargs["body"])
        self.assertEqual(body["model"], "test-model")
        self.assertEqual(
            body["messages"],
            [{"role": "system", "content": "sys"}, {"role": "user", "content": "hi"}],
        )
        self.assertEqual(body["max_tokens"], 1234)
        self.assertEqual(body["temperature"], 0.0)
        self.assertEqual(body["stream"], False)
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertNotIn("tools", body)

    def test_tools_are_sent_with_auto_choice(self) -> None:
        transport = Transport(ok_response())
        spec = ToolSpec("mail_send", "Sends mail", {"type": "object", "properties": {}})
        make_provider(transport).chat(simple_request(tools=(spec,), json_mode=False))
        body = json.loads(transport.calls[0][2]["body"])
        self.assertEqual(body["tools"][0]["function"]["name"], "mail_send")
        self.assertEqual(body["tool_choice"], "auto")
        self.assertNotIn("response_format", body)

    def test_timeout_and_size_limit_come_from_caller(self) -> None:
        transport = Transport(ok_response())
        make_provider(transport, timeout_fn=lambda: 7.5, max_response_bytes=999).chat(
            simple_request()
        )
        kwargs = transport.calls[0][2]
        self.assertEqual(kwargs["timeout"], 7.5)
        self.assertEqual(kwargs["max_bytes"], 999)

    def test_api_key_never_appears_in_the_body(self) -> None:
        transport = Transport(ok_response())
        make_provider(transport).chat(simple_request())
        self.assertNotIn(FAKE_KEY, transport.calls[0][2]["body"].decode())


class StatusMappingTest(unittest.TestCase):
    def test_transient_statuses_retry(self) -> None:
        for status in (408, 429, 500, 503):
            with self.subTest(status=status):
                transport = Transport(HttpResponse(status, (), b'{"error":{"message":"busy"}}'))
                with self.assertRaises(TransientLLMError) as caught:
                    make_provider(transport).chat(simple_request())
                self.assertEqual(caught.exception.http_status, status)
                self.assertIn("busy", str(caught.exception))
                self.assertEqual(len(transport.calls), 1)

    def test_fatal_statuses(self) -> None:
        for status in (400, 401, 403, 404, 422):
            with self.subTest(status=status):
                transport = Transport(HttpResponse(status, (), b"nope"))
                with self.assertRaises(FatalLLMError) as caught:
                    make_provider(transport).chat(simple_request())
                self.assertEqual(caught.exception.http_status, status)

    def test_json_mode_hint_on_400(self) -> None:
        transport = Transport(HttpResponse(400, (), b"bad request"))
        with self.assertRaises(FatalLLMError) as caught:
            make_provider(transport).chat(simple_request(json_mode=True))
        self.assertIn("INJSCAN_LLM_JSON_MODE", str(caught.exception))

    def test_redirect_is_fatal_and_not_followed(self) -> None:
        transport = Transport(HttpResponse(307, (("Location", "https://evil.invalid/"),), b""))
        with self.assertRaises(FatalLLMError) as caught:
            make_provider(transport).chat(simple_request())
        self.assertIn("redirects are not followed", str(caught.exception))
        self.assertEqual(len(transport.calls), 1)

    def test_transport_failure_is_transient_and_scrubbed(self) -> None:
        transport = Transport(HttpError(f"connection failed with {FAKE_KEY}"))
        with self.assertRaises(TransientLLMError) as caught:
            make_provider(transport).chat(simple_request())
        self.assertNotIn(FAKE_KEY, str(caught.exception))

    def test_error_message_from_body_is_scrubbed(self) -> None:
        body = json.dumps({"error": {"message": f"rejected key {FAKE_KEY}"}}).encode()
        transport = Transport(HttpResponse(401, (), body))
        with self.assertRaises(FatalLLMError) as caught:
            make_provider(transport).chat(simple_request())
        self.assertNotIn(FAKE_KEY, str(caught.exception))
        # The exact key value is masked before the patterns - as a known-secret.
        self.assertIn("[REDACTED:known-secret]", str(caught.exception))


class ParseResponseTest(unittest.TestCase):
    def test_parses_content_usage_and_model(self) -> None:
        response = parse_response(ok_response("hi").body)
        self.assertEqual(response.content, "hi")
        self.assertEqual(response.tool_calls, ())
        self.assertEqual((response.prompt_tokens, response.completion_tokens), (12, 3))
        self.assertEqual(response.model, "test-model")

    def test_parses_tool_calls_and_empty_content(self) -> None:
        wire = [
            {
                "id": "call_1",
                "type": "function",
                "index": 0,
                "function": {"name": "mail_send", "arguments": '{"to": "a@b.invalid"}'},
            }
        ]
        response = parse_response(
            ok_response(None, tool_calls=wire, finish_reason="tool_calls").body
        )
        self.assertEqual(response.content, "")
        self.assertEqual(response.finish_reason, "tool_calls")
        self.assertEqual(len(response.tool_calls), 1)
        self.assertEqual(response.tool_calls[0].name, "mail_send")
        self.assertEqual(response.tool_calls[0].arguments, '{"to": "a@b.invalid"}')

    def test_invalid_payloads_are_rejected(self) -> None:
        def body(**message: object) -> bytes:
            return json.dumps({"choices": [{"message": {"role": "assistant", **message}}]}).encode()

        bad_call = {"id": "i", "function": {"name": 7}}
        bad_bodies = [
            b"not json",
            b"[1, 2]",
            b"{}",
            b'{"choices": [{"finish_reason": "stop"}]}',
            body(content=["part"]),
            body(content="x", tool_calls="no"),
            body(content="x", tool_calls=[42]),
            body(content="x", tool_calls=[bad_call]),
            b'"\xff\xfe"',
        ]
        for raw in bad_bodies:
            with self.subTest(body=raw), self.assertRaises(InvalidLLMOutput):
                parse_response(raw)

    def test_missing_optional_fields_get_defaults(self) -> None:
        body = b'{"choices": [{"message": {"role": "assistant", "content": "x"}}]}'
        response = parse_response(body)
        self.assertEqual(response.finish_reason, "unknown")
        self.assertEqual((response.prompt_tokens, response.model), (0, ""))


if __name__ == "__main__":
    unittest.main()
