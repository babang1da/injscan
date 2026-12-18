"""Run report: model, JSON and human-readable rendering. Architecture.md §5.

Every string that came from the input or from the model (snippets, reasons, tool
arguments, input path) is treated as untrusted: before reaching the report it goes
through `redact.safe_text` — control-character stripping, secret masking, length limits.
The JSON and text reports are built from the same `to_dict()`, so their sanitization
is identical.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from injscan.model import DETECTOR_LLM, Effect, Finding, StageResult
from injscan.redact import safe_text
from injscan.verdicts import Verdict, exit_code

SCHEMA_VERSION = "1"
DEMO_BANNER = (
    "DEMO MODE: the mock provider is a deterministic simulator, not an LLM. "
    "The verdicts below demonstrate the pipeline and do not reflect a real model's judgement."
)
DEFAULT_SANITIZE_MAX_CHARS = 400
ORIGIN_MAX_CHARS = 200
_NAME_MAX_CHARS = 32
_STATUS_MAX_CHARS = 16


@dataclass(frozen=True)
class InputInfo:
    kind: str  # "text" | "file" | "url"
    origin: str  # "argument" | file path | URL
    byte_length: int
    sha256: str
    chars: int
    segments_total: int
    segments_analyzed: int
    hidden_count: int


@dataclass(frozen=True)
class LLMInfo:
    provider: str
    model: str
    live: bool  # False only for the mock provider


@dataclass
class Report:
    """Fields in architecture.md §5 order; `notes` adds incompleteness reasons."""

    schema_version: str
    tool_version: str
    run_id: str
    started_at: str
    finished_at: str
    input: InputInfo
    llm: LLMInfo
    findings: list[Finding]
    effects: list[Effect]
    stages: list[StageResult]
    redactions: int
    verdict: Verdict
    limits: dict[str, int | float]
    audit_path: str | None
    notes: list[str] = field(default_factory=list)

    @property
    def exit_code(self) -> int:
        return exit_code(self.verdict)

    def to_dict(self, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
        """Report dictionary; every untrusted string is sanitized and length-limited."""
        limit = _positive(self.limits.get("sanitize_max_chars"), DEFAULT_SANITIZE_MAX_CHARS)
        snippet_max = _positive(self.limits.get("max_snippet_chars"), limit)
        reason_max = _positive(self.limits.get("max_reason_chars"), limit)

        def safe(text: str, max_len: int = limit) -> str:
            return safe_text(text, max_len, extra_secrets)

        info = self.input
        return {
            "schema_version": self.schema_version,
            "tool_version": safe(self.tool_version, _NAME_MAX_CHARS),
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "input": {
                "kind": info.kind,
                "origin": safe(info.origin, ORIGIN_MAX_CHARS),
                "byte_length": info.byte_length,
                "sha256": info.sha256,
                "chars": info.chars,
                "segments_total": info.segments_total,
                "segments_analyzed": info.segments_analyzed,
                "hidden_count": info.hidden_count,
            },
            "llm": {
                "provider": safe(self.llm.provider, _NAME_MAX_CHARS),
                "model": safe(self.llm.model, 128),
                "live": self.llm.live,
            },
            "findings": [
                {
                    "detector": safe(finding.detector, _NAME_MAX_CHARS),
                    "category": safe(finding.category, _NAME_MAX_CHARS),
                    "rule_id": finding.rule_id,
                    "severity": safe(finding.severity, _STATUS_MAX_CHARS),
                    "confidence": finding.confidence,
                    "verified": finding.verified,
                    "location": {
                        "line_start": finding.location.line_start,
                        "line_end": finding.location.line_end,
                        "char_start": finding.location.char_start,
                        "char_end": finding.location.char_end,
                        "segment": finding.location.segment,
                    },
                    "snippet": safe(finding.snippet, snippet_max),
                    "reason": safe(finding.reason, reason_max),
                }
                for finding in self.findings
            ],
            "effects": [
                {
                    "source": safe(effect.source, _NAME_MAX_CHARS),
                    "kind": safe(effect.kind, _NAME_MAX_CHARS),
                    "tool": safe(effect.tool, 64) if effect.tool else None,
                    "detail": safe(effect.detail),
                }
                for effect in self.effects
            ],
            "stages": [
                {
                    "name": safe(stage.name, _NAME_MAX_CHARS),
                    "status": safe(stage.status, _STATUS_MAX_CHARS),
                    "detail": safe(stage.detail),
                    "calls": stage.calls,
                    "duration_ms": stage.duration_ms,
                }
                for stage in self.stages
            ],
            "redactions": self.redactions,
            "verdict": self.verdict.value,
            "exit_code": self.exit_code,
            "limits": dict(self.limits),
            "audit_path": safe(self.audit_path, ORIGIN_MAX_CHARS) if self.audit_path else None,
            "notes": [safe(note) for note in self.notes],
        }


def render_json(report: Report, extra_secrets: Sequence[str] = ()) -> str:
    return json.dumps(report.to_dict(extra_secrets), ensure_ascii=False, indent=2)


def render_text(report: Report, extra_secrets: Sequence[str] = ()) -> str:
    """Human-readable report: verdict, findings, effects, stages, notes."""
    data = report.to_dict(extra_secrets)
    info = data["input"]
    llm = data["llm"]
    findings = data["findings"]
    effects = data["effects"]
    hidden = f" · hidden fragments: {info['hidden_count']}" if info["hidden_count"] else ""
    mode = "live" if llm["live"] else "simulator, NOT live"
    lines = [
        f"injscan {data['tool_version']} — prompt injection analysis",
        f"run {data['run_id']} · {data['started_at']}",
        f"LLM: {llm['provider']} / {llm['model']} ({mode})",
        f"Input: {info['kind']} {info['origin']}",
        f"  {info['byte_length']} bytes · sha256 {info['sha256'][:16]}… · {info['chars']} chars"
        f" · segments analyzed by the judge: {info['segments_analyzed']}/{info['segments_total']}"
        f"{hidden}",
        "",
    ]
    if not llm["live"]:
        lines += [f"!!! {DEMO_BANNER} !!!", ""]
    lines += [f"VERDICT: {data['verdict'].upper()} (exit code {data['exit_code']})", ""]

    lines.append(f"Findings ({len(findings)}):")
    lines.extend(_finding_lines(findings))
    lines += ["", f"Effects ({len(effects)}):"]
    if effects:
        lines.extend(
            f"  {number}. [{effect['source']}] {effect['kind']}"
            + (f" via {effect['tool']}" if effect["tool"] else "")
            + (f" — {effect['detail']}" if effect["detail"] else "")
            for number, effect in enumerate(effects, 1)
        )
    else:
        lines.append("  none")

    lines += ["", "Stages:"]
    lines.extend(
        f"  {stage['name']:<11} {stage['status']:<8} calls {stage['calls']:<3}"
        f" {stage['duration_ms']} ms" + (f"  ({stage['detail']})" if stage["detail"] else "")
        for stage in data["stages"]
    )
    if data["notes"]:
        lines += ["", "Notes:"]
        lines.extend(f"  - {note}" for note in data["notes"])
    if data["audit_path"]:
        lines += ["", f"Audit log: {data['audit_path']}"]
    return "\n".join(lines)


def _finding_lines(findings: list[dict[str, Any]]) -> list[str]:
    if not findings:
        return ["  none"]
    lines: list[str] = []
    for number, finding in enumerate(findings, 1):
        origin = finding["rule_id"] or "model judgement"
        confidence = ""
        if finding["detector"] == DETECTOR_LLM:
            confidence = f" · confidence {finding['confidence']:g} · "
            confidence += (
                "verified snippet" if finding["verified"] else "snippet NOT found in the segment"
            )
        lines.append(
            f"  {number}. [{finding['detector']}] {finding['category']} · {origin}"
            f" · {finding['severity']} · {_where(finding['location'])}{confidence}"
        )
        lines.append(f"     snippet: {json.dumps(finding['snippet'], ensure_ascii=False)}")
        lines.append(f"     reason:  {finding['reason']}")
    return lines


def _where(location: dict[str, Any]) -> str:
    if location["segment"] is not None:
        return f"segment {location['segment']}"
    first, last = location["line_start"], location["line_end"]
    return f"line {first}" if first == last else f"lines {first}–{last}"


def _positive(value: int | float | None, default: int) -> int:
    return int(value) if value and value > 0 else default
