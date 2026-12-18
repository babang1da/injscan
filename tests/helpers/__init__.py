"""Fakes for tests: connection, resolver, provider, audit. No network at all.

Test secrets contain the FAKE substring: the secret scanner skips such values only
in the tests/ and examples/ directories.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Callable, Iterator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple
from unittest import mock

from injscan.audit import AuditLog
from injscan.budget import Budget
from injscan.config import Settings
from injscan.llm.types import ChatRequest, ChatResponse, ToolCall
from injscan.net.http import HttpReply
from injscan.pipeline import Deps

PUBLIC_IP = "93.184.216.34"
FAKE_KEY = "sk-FAKE00000000000000000000"
ENV_PREFIX = "INJSCAN_"


class Clock:
    """Controlled time for budgets."""

    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class HexCounter:
    """Deterministic hex tokens: run id, markers and the judge canary token."""

    def __init__(self, start: int = 0) -> None:
        self.value = start

    def __call__(self, nbytes: int) -> str:
        self.value += 1
        return f"{self.value:0{2 * nbytes}x}"


def make_budget(**overrides: Any) -> tuple[Budget, Clock]:
    clock = Clock()
    values: dict[str, Any] = {
        "max_llm_calls": 18,
        "max_fetches": 1,
        "timeout_s": 300.0,
    }
    values.update(overrides)
    return Budget(clock=clock, **values), clock


def scripted_deps(
    *responses: ChatResponse | Exception, live: bool = True, model: str = "scripted"
) -> tuple[Deps, ScriptedProvider]:
    """Run dependencies with a provider that answers from a script."""
    provider = ScriptedProvider(*responses)

    def factory(_remaining: Callable[[], float]) -> ScriptedProvider:
        return provider

    deps = Deps(provider_factory=factory, model=model, live=live, token_hex=HexCounter())
    return deps, provider


@contextmanager
def temp_audit() -> Iterator[AuditLog]:
    with tempfile.TemporaryDirectory() as directory:
        log = AuditLog(directory, "runtest000001")
        try:
            yield log
        finally:
            log.close()


@contextmanager
def audit_directory() -> Iterator[str]:
    """Directory for run audits; mock provider settings live in `mock_settings`."""
    with tempfile.TemporaryDirectory() as directory:
        yield directory


@contextmanager
def isolated_env(**variables: str) -> Iterator[None]:
    """Environment without INJSCAN_* and without access to the real `.env`: tests never see the key.

    Extra variables are passed as arguments, e.g.
    `isolated_env(INJSCAN_LLM_API_KEY=FAKE_KEY)`.
    """
    clean = {k: v for k, v in os.environ.items() if not k.startswith(ENV_PREFIX)}
    clean.update(variables)
    with ExitStack() as stack:
        stack.enter_context(mock.patch.dict(os.environ, clean, clear=True))
        stack.enter_context(mock.patch("injscan.config.default_dotenv_candidates", return_value=[]))
        yield


def read_events(log: AuditLog) -> list[dict[str, Any]]:
    lines = Path(log.path).read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def mock_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {"provider": "mock"}
    values.update(overrides)
    return Settings(**values)


def tool_call(name: str, arguments: str = "{}", call_id: str = "call_1") -> ToolCall:
    return ToolCall(id=call_id, name=name, arguments=arguments)


class ScriptedProvider:
    """A provider that answers from a pre-set script and records the requests."""

    name = "scripted"

    def __init__(self, *responses: ChatResponse | Exception) -> None:
        self.responses = list(responses)
        self.requests: list[ChatRequest] = []

    def chat(self, request: ChatRequest) -> ChatResponse:
        self.requests.append(request)
        if not self.responses:
            raise AssertionError("ScriptedProvider: no response left")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class FakeReply:
    """A reply compatible with the HttpReply protocol."""

    def __init__(
        self,
        status: int = 200,
        body: bytes = b"",
        headers: Sequence[tuple[str, str]] = (("Content-Type", "application/json"),),
    ) -> None:
        self.status = status
        self._body = body
        self._headers = list(headers)

    def getheaders(self) -> list[tuple[str, str]]:
        return list(self._headers)

    def read1(self, n: int) -> bytes:
        chunk = self._body[:n]
        self._body = self._body[n:]
        return chunk


@dataclass
class SentRequest:
    connect_host: str
    port: int
    timeout: float
    is_tls: bool
    tls_name: str
    method: str
    target: str
    body: bytes | None
    headers: dict[str, str]
    closed: bool = False


class ConnMeta(NamedTuple):
    connect_host: str
    port: int
    timeout: float
    is_tls: bool
    tls_name: str


class FakeConnection:
    """A connection that records the request and returns a pre-queued response."""

    sock = None

    def __init__(self, network: FakeNetwork, meta: ConnMeta) -> None:
        self._network = network
        self._meta = meta
        self._closed = False

    def request(self, method: str, url: str, body: bytes | None, headers: dict[str, str]) -> None:
        if self._meta.connect_host in self._network.refuse_hosts:
            raise ConnectionRefusedError(f"refused: {self._meta.connect_host}")
        self._network.sent.append(SentRequest(*self._meta, method, url, body, dict(headers)))

    def getresponse(self) -> HttpReply:
        if not self._network.replies:
            raise AssertionError("FakeNetwork: unexpected request (no reply scripted)")
        reply = self._network.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def close(self) -> None:
        self._closed = True
        if self._network.sent:
            self._network.sent[-1].closed = True


@dataclass
class FakeNetwork:
    """Network replacement: a connection factory and a resolver recording everything."""

    replies: list[FakeReply | Exception] = field(default_factory=list)
    sent: list[SentRequest] = field(default_factory=list)
    dns: dict[str, list[str]] = field(default_factory=dict)
    refuse_hosts: set[str] = field(default_factory=set)
    default_addresses: list[str] = field(default_factory=lambda: [PUBLIC_IP])
    resolved: list[tuple[str, int]] = field(default_factory=list)

    def factory(
        self, connect_host: str, port: int, timeout: float, is_tls: bool, tls_name: str
    ) -> FakeConnection:
        return FakeConnection(self, ConnMeta(connect_host, port, timeout, is_tls, tls_name))

    def resolve(self, host: str, port: int) -> list[str]:
        self.resolved.append((host, port))
        return self.dns.get(host, list(self.default_addresses))

    def queue(
        self,
        status: int = 200,
        body: bytes | str = b"",
        headers: Sequence[tuple[str, str]] = (("Content-Type", "application/json"),),
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.replies.append(FakeReply(status, raw, headers))

    def queue_error(self, error: Exception) -> None:
        self.replies.append(error)


def json_reply(payload: dict[str, Any], status: int = 200) -> bytes:
    return json.dumps(payload).encode("utf-8")
