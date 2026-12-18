"""Exception hierarchy. Meaning and return codes — architecture.md §10."""

from typing import Any


class InjscanError(Exception):
    """Base class for all injscan errors."""


class ConfigError(InjscanError):
    """Missing key, invalid provider, http without the flag. Exit code 4."""


class PolicyDenied(InjscanError):
    """Policy denial: file, SSRF, consent, secret in the prompt. Exit code 4.

    Policies are formal prohibitions in code; the model cannot bypass them.
    """

    def __init__(self, check: str, reason: str) -> None:
        super().__init__(f"policy denied [{check}]: {reason}")
        self.check = check
        self.reason = reason


class InputError(InjscanError):
    """Input not obtained: no such file, unreachable URL, non-text content type. Code 4."""


class StageError(InjscanError):
    """An analysis stage did not complete. The verdict degrades to INCONCLUSIVE."""


class BudgetExceeded(StageError):
    """Call or time budget exhausted."""

    def __init__(self, limit: str, value: int) -> None:
        super().__init__(f"budget exceeded: {limit} (value {value})")
        self.limit = limit
        self.value = value


class LLMError(StageError):
    """Model call failed."""

    def __init__(self, message: str, *, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class TransientLLMError(LLMError):
    """Network error, timeout, 429, 5xx. Allows a single retry."""


class FatalLLMError(LLMError):
    """401, 403, 404, invalid schema. No retries."""


class InvalidLLMOutput(StageError):
    """Model output violated the strict contract."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"invalid model output: {reason}")
        self.reason = reason


class HttpError(InjscanError):
    """Failure at the transport level of injscan.net.http.

    The calling code maps it to a stage error (LLM) or an input error (URL).
    """

    def __init__(self, message: str, *, http_status: int | None = None) -> None:
        super().__init__(message)
        self.http_status = http_status


class ResponseTooLarge(HttpError):
    """Response body exceeds the size limit."""


def public_dict(error: BaseException) -> dict[str, Any]:
    """Error representation for the report: type and already sanitized message."""
    return {"type": type(error).__name__, "message": str(error)}
