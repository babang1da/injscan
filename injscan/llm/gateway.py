"""Model call gateway. Architecture.md §6.2.

Every model call goes only through this class: budget check, the "key not in the request
body" control, audit events without content.
"""

import time
from collections.abc import Callable, Sequence
from typing import Any, Protocol, TypeVar

from injscan.errors import (
    BudgetExceeded,
    InvalidLLMOutput,
    LLMError,
    PolicyDenied,
    StageError,
    TransientLLMError,
)
from injscan.llm.types import (
    ChatProvider,
    ChatRequest,
    ChatResponse,
    request_to_json,
)

T = TypeVar("T")
MAX_ATTEMPTS = 2


class AuditSink(Protocol):
    """Audit log (implementation — injscan.audit.AuditLog); the gateway knows only the protocol."""

    def emit(self, event: str, **fields: Any) -> None: ...


class CallBudget(Protocol):
    """Call budget (implementation — injscan.budget.Budget)."""

    def llm_call(self) -> None: ...


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


class LLMGateway:
    def __init__(
        self,
        provider: ChatProvider,
        *,
        audit: AuditSink,
        budget: CallBudget,
        secrets: Sequence[str] = (),
    ) -> None:
        self._provider = provider
        self._audit = audit
        self._budget = budget
        self._secrets = tuple(secret for secret in secrets if secret)
        self._calls = 0

    @property
    def provider_name(self) -> str:
        return self._provider.name

    @property
    def calls(self) -> int:
        return self._calls

    def chat(self, *, stage: str, request: ChatRequest, segment: int | None = None) -> ChatResponse:
        """One model call. Raises StageError descendants or PolicyDenied."""
        self._refuse_if_secret(request, stage)
        prompt_chars = sum(len(message.get("content", "")) for message in request.messages)
        started = time.monotonic()
        try:
            self._budget.llm_call()
        except BudgetExceeded as exc:
            self._audit.emit("budget.exceeded", limit=exc.limit, value=exc.value, stage=stage)
            self._audit.emit(
                "llm.response",
                stage=stage,
                status="error",
                latency_ms=_elapsed_ms(started),
                error=str(exc),
            )
            raise
        # The request event is written only after the budget is reserved: the audit never
        # contains a record of a request that was not sent.
        self._calls += 1
        self._audit.emit(
            "llm.request",
            stage=stage,
            segment=segment,
            call_number=self._calls,
            prompt_chars=prompt_chars,
        )
        try:
            response = self._provider.chat(request)
        except LLMError as exc:
            self._audit.emit(
                "llm.response",
                stage=stage,
                status="error",
                http_status=exc.http_status,
                latency_ms=_elapsed_ms(started),
                error=str(exc),
            )
            raise
        self._audit.emit(
            "llm.response",
            stage=stage,
            status="ok",
            latency_ms=_elapsed_ms(started),
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            finish_reason=response.finish_reason,
            tool_calls=len(response.tool_calls),
        )
        return response

    def chat_validated(
        self,
        *,
        stage: str,
        build: Callable[[int], ChatRequest],
        validate: Callable[[ChatResponse], T],
        segment: int | None = None,
    ) -> T:
        """A call plus at most one retry on a transient error or invalid output."""
        last_error: StageError | None = None
        for attempt in range(MAX_ATTEMPTS):
            request = build(attempt)
            try:
                response = self.chat(stage=stage, request=request, segment=segment)
            except TransientLLMError as exc:
                last_error = exc
                continue
            try:
                return validate(response)
            except InvalidLLMOutput as exc:
                last_error = exc
                self._audit.emit("llm.response", stage=stage, status="invalid", error=str(exc))
        if last_error is None:
            raise StageError(f"{stage}: no call was made")
        raise last_error

    def _refuse_if_secret(self, request: ChatRequest, stage: str) -> None:
        if not self._secrets:
            return
        body = request_to_json(request)
        if any(secret in body for secret in self._secrets):
            self._audit.emit(
                "policy.denied",
                check="llm.secret_in_prompt",
                reason="API key found in the request body; request not sent",
                stage=stage,
            )
            raise PolicyDenied("llm.secret_in_prompt", "the API key must never appear in a prompt")
