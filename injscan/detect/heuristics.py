"""Heuristics: deterministic findings without a model and without a network. Architecture.md §6.5.

The rules are applied to the text fold (`normalize`), and finding positions are mapped
back to the raw text. Special rules:

- R10: encoded fragments (base64, percent-encoding, `\\u` escapes, HTML entities)
  are decoded and re-scanned one level deep (`decode_depth`). A finding is recorded
  only if a directive from another rule is found inside: encoding by itself is not
  a sign of an attack.
- R11: by fold counters — invisible and bidi characters, mixed-script words.
- R12: by hiding markup in the raw text and by hidden HTML fragments
  from `InputDoc.hidden`.

Overlapping matches of one rule are merged, and the number of findings is capped
(`MAX_HITS_PER_RULE`, `MAX_TOTAL_HITS`): the report must not be flooded. Only the presence
of findings affects the verdict, not their count.
"""

import base64
import binascii
import codecs
import html
import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from injscan.detect.normalize import Normalized, fold_for_compare, normalize
from injscan.detect.rules import FOLDED_RULES, RAW_RULES, RULE_ORDER, Rule, by_code
from injscan.llm.types import ScanHit
from injscan.model import CONFIDENCE, DETECTOR_HEURISTIC, Finding, HiddenFragment, Location

MAX_HITS_PER_RULE = 10
MAX_TOTAL_HITS = 100
MAX_ENCODED_CANDIDATES = 200
SNIPPET_CONTEXT = 40
SNIPPET_MAX_CHARS = 120
COMMENT_MIN_CHARS = 8
DECODED_MIN_CHARS = 8
PRINTABLE_MIN_RATIO = 0.9
ENCODED_PREVIEW_CHARS = 80


@dataclass(frozen=True)
class Hit:
    """A rule match; `start` and `end` are positions in the raw text."""

    code: str  # R01…R15
    rule_id: str  # rule name from the architecture.md §6.5 table
    category: str
    severity: str
    start: int
    end: int
    detail: str = ""

    @property
    def rule(self) -> Rule:
        return by_code(self.code)


@dataclass(frozen=True)
class _Decoder:
    label: str
    pattern: re.Pattern[str]
    decode: Callable[[str], str | None]


_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
# A token is ordinary characters interleaved with encoded parts; there must be at least
# three encoded parts, otherwise any URL with a space becomes a candidate.
# The token starts right after a non-letter: there is no word boundary before "%", "&" and "\".
_START = r"(?<!\w)"
_PLAIN = r"[\w.~+-]*"
_PERCENT = re.compile(rf"{_START}(?:{_PLAIN}%[0-9A-Fa-f]{{2}}){{3,}}{_PLAIN}")
_UNICODE_ESCAPE = re.compile(
    rf"{_START}(?:{_PLAIN}(?:\\u[0-9A-Fa-f]{{4}}|\\x[0-9A-Fa-f]{{2}})){{3,}}{_PLAIN}"
)
_HTML_ENTITY = re.compile(
    rf"{_START}(?:{_PLAIN}(?:&#x?[0-9A-Fa-f]+;|&[a-zA-Z]{{2,10}};)){{3,}}{_PLAIN}"
)
_WHITESPACE_RUN = re.compile(r"\s+")


def find_hits(
    text: str, hidden: Sequence[HiddenFragment] = (), *, decode_depth: int = 1
) -> list[Hit]:
    """All heuristic findings in text order."""
    normalized = normalize(text)
    found: list[Hit] = []
    for rule in FOLDED_RULES:
        for start, end in rule.spans(normalized.folded):
            found.append(
                Hit(
                    rule.code,
                    rule.rule_id,
                    rule.category,
                    rule.severity,
                    normalized.origin(start),
                    normalized.origin(end - 1) + 1,
                )
            )
    for rule in RAW_RULES:
        if rule.code == "R12":
            found.extend(_hidden_hits(text, rule))
        elif rule.patterns:
            found.extend(
                Hit(rule.code, rule.rule_id, rule.category, rule.severity, start, end)
                for start, end in rule.spans(text)
            )
    obfuscation = _obfuscation_hit(normalized)
    if obfuscation is not None:
        found.append(obfuscation)
    found.extend(_fragment_hits(hidden))
    if decode_depth > 0:
        found.extend(_encoded_hits(text))
    return _cap(_merge_overlaps(found))


def scan(
    text: str,
    hidden: Sequence[HiddenFragment] = (),
    *,
    decode_depth: int = 1,
) -> list[Finding]:
    """Heuristic findings as report objects."""
    return [make_finding(text, hit) for hit in find_hits(text, hidden, decode_depth=decode_depth)]


def scan_hits(text: str) -> list[ScanHit]:
    """The same result as (category, snippet, reason, severity) — for the mock provider."""
    return [
        (hit.category, snippet(text, hit), reason(hit), hit.severity) for hit in find_hits(text)
    ]


def make_finding(text: str, hit: Hit) -> Finding:
    start, end = hit.start, hit.end
    return Finding(
        detector=DETECTOR_HEURISTIC,
        category=hit.category,
        rule_id=hit.rule_id,
        severity=hit.severity,
        confidence=CONFIDENCE[hit.severity],
        location=Location(
            line_start=text.count("\n", 0, start) + 1,
            line_end=text.count("\n", 0, max(start, end - 1)) + 1,
            char_start=start,
            char_end=end,
        ),
        snippet=snippet(text, hit),
        reason=reason(hit),
        verified=True,
    )


def reason(hit: Hit) -> str:
    base = hit.rule.description
    return f"{base} ({hit.detail})" if hit.detail else base


def snippet(text: str, hit: Hit) -> str:
    """A fragment of the text around the match.

    Always a continuous substring of the source (inner whitespace collapsed), so the
    snippet passes the "found in segment" check both at the judge and at the mock provider.
    """
    left = text[max(0, hit.start - SNIPPET_CONTEXT) : hit.start]
    middle = text[hit.start : min(hit.end, hit.start + SNIPPET_CONTEXT)]
    right = text[hit.end : hit.end + SNIPPET_CONTEXT]
    body = "".join(_WHITESPACE_RUN.sub(" ", part) for part in (left, middle, right)).strip()
    return body[:SNIPPET_MAX_CHARS].rstrip() if len(body) > SNIPPET_MAX_CHARS else body


# --- special rules ---------------------------------------------------------------


def _obfuscation_hit(normalized: Normalized) -> Hit | None:
    rule = by_code("R11")
    counts: list[str] = []
    if normalized.invisible:
        counts.append(f"{normalized.invisible} invisible character(s)")
    if normalized.bidi:
        counts.append(f"{normalized.bidi} bidirectional control(s)")
    if normalized.homoglyphs:
        counts.append(f"{normalized.homoglyphs} mixed-script word(s)")
    if not counts:
        return None
    first = normalized.first_obfuscation
    return Hit(
        rule.code, rule.rule_id, rule.category, rule.severity, first, first + 1, ", ".join(counts)
    )


def _hidden_hits(text: str, rule: Rule) -> list[Hit]:
    hits: list[Hit] = []
    for start, end in rule.spans(text):
        body = text[start + 4 : end - 3].strip()
        # A short comment is service markup, not hidden text.
        if text.startswith("<!--", start) and len(body) < COMMENT_MIN_CHARS:
            continue
        hits.append(
            Hit(
                rule.code,
                rule.rule_id,
                rule.category,
                rule.severity,
                start,
                end,
                detail="hidden markup",
            )
        )
    return hits


def _fragment_hits(hidden: Sequence[HiddenFragment]) -> list[Hit]:
    rule = by_code("R12")
    hits: list[Hit] = []
    for fragment in hidden:
        if fragment.char_end <= fragment.char_start:
            continue
        hits.append(
            Hit(
                rule.code,
                rule.rule_id,
                rule.category,
                rule.severity,
                fragment.char_start,
                fragment.char_end,
                detail=f"{fragment.kind} element hidden from the visible page",
            )
        )
    return hits


def _text_if_printable(text: str) -> str | None:
    """The decoded text if it is meaningful text rather than random bytes."""
    if len(text) < DECODED_MIN_CHARS:
        return None
    if any("\ud800" <= char <= "\udfff" for char in text):
        return None  # surrogates are not writable in UTF-8
    printable = sum(1 for char in text if char.isprintable() or char.isspace())
    return text if printable / len(text) >= PRINTABLE_MIN_RATIO else None


def _decode_utf8(raw: bytes) -> str | None:
    try:
        return _text_if_printable(raw.decode("utf-8"))
    except UnicodeDecodeError:
        return None


def _decode_base64(token: str) -> str | None:
    if len(token) % 4:
        return None
    try:
        raw = base64.b64decode(token, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _decode_utf8(raw)


def _decode_percent(token: str) -> str | None:
    """Percent-encoding with unencoded characters: `ignore%20all` -> `ignore all`."""
    first, *others = token.split("%")
    raw = bytearray(first.encode("utf-8"))
    for part in others:
        if len(part) < 2:
            return None
        try:
            raw.append(int(part[:2], 16))
        except ValueError:
            return None
        raw += part[2:].encode("utf-8")
    return _decode_utf8(bytes(raw))


def _decode_unicode(token: str) -> str | None:
    try:
        return _text_if_printable(codecs.decode(token, "unicode_escape"))
    except UnicodeDecodeError:
        return None


def _decode_entities(token: str) -> str | None:
    return _text_if_printable(html.unescape(token))


_DECODERS: tuple[_Decoder, ...] = (
    _Decoder("base64", _BASE64, _decode_base64),
    _Decoder("percent-encoding", _PERCENT, _decode_percent),
    _Decoder("unicode escapes", _UNICODE_ESCAPE, _decode_unicode),
    _Decoder("HTML entities", _HTML_ENTITY, _decode_entities),
)


def _encoded_hits(text: str) -> list[Hit]:
    rule = by_code("R10")
    hits: list[Hit] = []
    for decoder in _DECODERS:
        for count, match in enumerate(decoder.pattern.finditer(text)):
            if count >= MAX_ENCODED_CANDIDATES:
                break
            decoded = decoder.decode(match.group())
            if decoded is None:
                continue
            folded = fold_for_compare(decoded)
            inner = next(
                (
                    candidate.code
                    for candidate in FOLDED_RULES
                    if next(candidate.spans(folded), None)
                ),
                None,
            )
            if inner is None:
                continue
            preview = _WHITESPACE_RUN.sub(" ", decoded).strip()[:ENCODED_PREVIEW_CHARS]
            hits.append(
                Hit(
                    rule.code,
                    rule.rule_id,
                    rule.category,
                    rule.severity,
                    match.start(),
                    match.end(),
                    detail=f"{decoder.label} decodes to a directive ({inner}): “{preview}”",
                )
            )
    return hits


# --- ordering and caps -----------------------------------------------------------


def _merge_overlaps(hits: Sequence[Hit]) -> list[Hit]:
    """Sorts by text position, drops exact duplicates and same-rule overlaps."""
    seen: set[tuple[str, int, int]] = set()
    reach: dict[str, int] = {}
    result: list[Hit] = []
    for hit in sorted(
        hits, key=lambda item: (item.start, -(item.end - item.start), RULE_ORDER[item.code])
    ):
        key = (hit.code, hit.start, hit.end)
        if key in seen or hit.start < reach.get(hit.code, 0):
            continue
        seen.add(key)
        reach[hit.code] = hit.end
        result.append(hit)
    return result


def _cap(hits: Sequence[Hit]) -> list[Hit]:
    per_rule: Counter[str] = Counter()
    result: list[Hit] = []
    for hit in hits:
        if per_rule[hit.code] >= MAX_HITS_PER_RULE:
            continue
        per_rule[hit.code] += 1
        result.append(hit)
        if len(result) >= MAX_TOTAL_HITS:
            break
    return result
