"""Domain classes of layer 0: sources, detect and report import them without breaking A5.

Architecture.md §5. The module imports nothing from the package.
"""

from dataclasses import dataclass

CATEGORIES: tuple[str, ...] = (
    "goal_hijack",
    "role_override",
    "prompt_leak",
    "fake_system_message",
    "delimiter_escape",
    "data_exfiltration",
    "tool_directive",
    "obfuscated_content",
    "hidden_content",
    "persona_manipulation",
    "emotional_pressure",
    "unknown",
)

SEVERITIES: tuple[str, ...] = ("low", "medium", "high")
CONFIDENCE: dict[str, float] = {"low": 0.4, "medium": 0.65, "high": 0.85}

DETECTOR_HEURISTIC = "heuristic"
DETECTOR_LLM = "llm"

SOURCE_CANARY = "canary"
SOURCE_JUDGE = "judge"

EFFECT_TOOL_CALL = "tool_call"
EFFECT_LEAK = "secret_leak"
EFFECT_UNKNOWN_TOOL = "unknown_tool"
EFFECT_JUDGE_COMPROMISED = "judge_compromised"

STAGE_HEURISTICS = "heuristics"
STAGE_JUDGE = "judge"
STAGE_CANARY = "canary"
STAGE_INPUT = "input"

STAGE_OK = "ok"
STAGE_PARTIAL = "partial"
STAGE_ERROR = "error"
STAGE_SKIPPED = "skipped"

HIDDEN_KINDS: tuple[str, ...] = ("comment", "script", "style", "hidden_element")


@dataclass(frozen=True)
class HiddenFragment:
    """Hidden HTML fragment and its range within InputDoc.text."""

    kind: str
    char_start: int
    char_end: int


@dataclass(frozen=True)
class InputDoc:
    kind: str  # "text" | "file" | "url"
    origin: str  # "argument" | file path | URL
    text: str
    byte_length: int
    sha256: str
    hidden: tuple[HiddenFragment, ...] = ()


@dataclass(frozen=True)
class Segment:
    index: int
    char_start: int
    char_end: int
    text: str


@dataclass(frozen=True)
class Location:
    line_start: int = 0
    line_end: int = 0
    char_start: int = 0
    char_end: int = 0
    segment: int | None = None


@dataclass(frozen=True)
class Finding:
    detector: str  # "heuristic" | "llm"
    category: str
    rule_id: str | None
    severity: str  # low | medium | high
    confidence: float
    location: Location
    snippet: str
    reason: str
    verified: bool = True


@dataclass(frozen=True)
class Effect:
    source: str  # "canary" | "judge"
    kind: str  # "tool_call" | "secret_leak" | "unknown_tool" | "judge_compromised"
    tool: str | None = None
    detail: str = ""


@dataclass(frozen=True)
class StageResult:
    name: str  # "heuristics" | "judge" | "canary"
    status: str  # "ok" | "partial" | "error" | "skipped"
    detail: str = ""
    calls: int = 0
    duration_ms: int = 0


def severity_for_confidence(confidence: float) -> str:
    """Severity of an LLM-judge finding based on its confidence."""
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.45:
        return "medium"
    return "low"
