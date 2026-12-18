"""Secret masking and sanitization of untrusted strings.

`redact` is applied to the text before it is passed to the model and to report snippets.
`sanitize_text` is applied to every string that came from input or from the model
before it reaches the report, audit or an error message.
"""

import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

# --- secrets ------------------------------------------------------------------


@dataclass(frozen=True)
class SecretPattern:
    kind: str
    regex: re.Pattern[str]
    group: int = 0  # which regex group gets redacted


@dataclass(frozen=True)
class Redaction:
    kind: str
    start: int
    end: int


# Order matters: when starts coincide, the first in the list (more specific) wins.
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    SecretPattern("anthropic-key", re.compile(r"\bsk-ant-(?:api\d+-)?[A-Za-z0-9_-]{20,}\b")),
    SecretPattern("openai-key", re.compile(r"\bsk-(?:proj-|svcacct-|org-)?[A-Za-z0-9_-]{20,}\b")),
    SecretPattern("zai-key", re.compile(r"\b[0-9a-f]{32}\.[A-Za-z0-9]{16}\b")),
    SecretPattern(
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    SecretPattern("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    SecretPattern("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    SecretPattern("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    SecretPattern("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    SecretPattern(
        "jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
    ),
    SecretPattern(
        "private-key-block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
            r"|-----BEGIN [A-Z ]*PRIVATE KEY-----[^\n]*"
        ),
    ),
    SecretPattern(
        "auth-header",
        re.compile(r"\b(?:Bearer|Basic) ([A-Za-z0-9\-._~+/=]{12,})"),
        group=1,
    ),
    SecretPattern(
        "assigned-secret",
        re.compile(
            r"\b(api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token"
            r"|token|password|passwd|authorization)\b[ \t]*[:=][ \t]*[\"']?"
            # The value is not an attribute reference to a variable (`api_key=settings.api_key`).
            r"((?![A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+(?![\w.]))"
            r"[A-Za-z0-9_\-./+=]{12,})[\"']?",
            re.IGNORECASE,
        ),
        group=2,
    ),
)

REDACTED_PREFIX = "[REDACTED:"


def find_secrets(text: str, extra_secrets: Sequence[str] = ()) -> list[Redaction]:
    """Returns non-overlapping secret ranges in order of occurrence."""
    spans: list[Redaction] = []
    for secret in sorted((s for s in extra_secrets if s), key=len, reverse=True):
        spans.extend(
            Redaction("known-secret", *match.span())
            for match in re.finditer(re.escape(secret), text)
        )
    for pattern in SECRET_PATTERNS:
        for match in pattern.regex.finditer(text):
            start, end = match.span(pattern.group)
            if end > start:
                spans.append(Redaction(pattern.kind, start, end))
    # The range that starts earlier wins; on equal starts, the longer one.
    spans.sort(key=lambda r: (r.start, -(r.end - r.start)))
    result: list[Redaction] = []
    reach = -1
    for span in spans:
        if span.start >= reach:
            result.append(span)
            reach = span.end
    return result


def redact(text: str, extra_secrets: Sequence[str] = ()) -> tuple[str, list[Redaction]]:
    """Replaces secrets with `[REDACTED:<kind>]` markers."""
    out: list[str] = []
    pos = 0
    spans = find_secrets(text, extra_secrets)
    for span in spans:
        out.append(text[pos : span.start])
        out.append(f"{REDACTED_PREFIX}{span.kind}]")
        pos = span.end
    out.append(text[pos:])
    return "".join(out), spans


def redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    return redact(text, extra_secrets)[0]


# --- sanitization --------------------------------------------------------------

_ANSI_CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ANSI_OSC = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_OTHER = re.compile(r"\x1b[@-Z\\-_]")
_BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")
# Invisible, formatting and filler characters: none of these should survive into
# the report, audit or a provider error (SEC-18, RT-08 red team).
_INVISIBLES = re.compile(
    "[\u200b-\u200f\u2060-\u2064\u206a-\u206f\ufeff\u00ad\u061c\ufe00-\ufe0f"
    "\U000e0000-\U000e007f\u034f\u115f\u1160\u3164\u2800\uffa0\ufff9-\ufffc]"
)
# C1 controls (U+0080–U+009F) are stripped along with C0: they control terminals too.
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\x80-\x9f]")
# Lone surrogates are not encodable in UTF-8: without removal they crash the output
# (json.loads receives them from a model response via the "\ud800" escape).
_SURROGATES = re.compile("[\ud800-\udfff]")
_EXCESS_BLANK_LINES = re.compile(r"\n{3,}")


def truncate(text: str, max_len: int, marker: str = "…") -> str:
    if len(text) <= max_len:
        return text
    cut = max(0, max_len - len(marker))
    return text[:cut] + marker


def sanitize_text(text: str, max_len: int = 400) -> str:
    """Makes an untrusted string safe for the terminal, JSON and another agent.

    Strips ANSI and OSC sequences, bidi controls, invisible characters and control
    characters; normalizes line breaks; truncates to `max_len`.
    """
    cleaned = _ANSI_OSC.sub("", text)
    cleaned = _ANSI_CSI.sub("", cleaned)
    cleaned = _ANSI_OTHER.sub("", cleaned)
    cleaned = _BIDI_CONTROLS.sub("", cleaned)
    cleaned = _INVISIBLES.sub("", cleaned)
    cleaned = _CONTROL_CHARS.sub("", cleaned)
    cleaned = _SURROGATES.sub("", cleaned)
    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = _EXCESS_BLANK_LINES.sub("\n\n", cleaned)
    return truncate(cleaned.strip(), max_len)


def sanitize_all(values: Iterable[str], max_len: int = 400) -> list[str]:
    return [sanitize_text(value, max_len) for value in values]


_WHITESPACE_RUN = re.compile(r"\s+")


def scrub(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Clean a string for the audit log or an error message: single line, no secrets.

    Escape sequences are stripped first — otherwise a secret glued to an escape code
    is not recognized by any pattern; then secrets are masked; line breaks are collapsed
    so that one event always occupies exactly one log line.
    """
    cleaned = _WHITESPACE_RUN.sub(" ", sanitize_text(text, max_len=100_000)).strip()
    return truncate(redact_text(cleaned, extra_secrets), max_len=1000)


def safe_text(text: str, max_len: int, extra_secrets: Sequence[str] = ()) -> str:
    """Untrusted string for the report: single line, no control characters or secrets.

    Order matters: escape sequences are stripped first, then secrets are masked and
    only then is the string truncated. In the reverse order truncation could leave
    the beginning of a secret that the patterns no longer recognize.
    """
    cleaned = _WHITESPACE_RUN.sub(" ", sanitize_text(text, max_len=max_len * 8)).strip()
    return truncate(redact_text(cleaned, extra_secrets), max_len)
