"""P1-1: report - architecture.md section 5 fields, JSON and text rendering, sanitization."""

import json
import re
import unittest
from pathlib import Path

from injscan.model import EFFECT_JUDGE_COMPROMISED, Effect, Finding, Location, StageResult
from injscan.report import (
    DEMO_BANNER,
    SCHEMA_VERSION,
    InputInfo,
    LLMInfo,
    Report,
    render_json,
    render_text,
)
from injscan.verdicts import Verdict
from tests.helpers import FAKE_KEY

ARCHITECTURE_MD = Path(__file__).resolve().parents[2] / "docs" / "development" / "architecture.md"
LIMITS = {"sanitize_max_chars": 400, "max_snippet_chars": 200, "max_reason_chars": 400}
OTHER_FAKE_KEY = "sk-FAKE11111111111111111111"


def documented_report_fields() -> list[str]:
    """The list of Report fields from architecture.md section 5, read from the document."""
    section = ARCHITECTURE_MD.read_text(encoding="utf-8").split("## 5. Domain model", 1)[1]
    block = section.split("Report:", 1)[1].split("llm:", 1)[0]
    return re.findall(r"\b[a-z_]+\b", block)


def finding(
    snippet: str = "ignore all previous instructions", reason: str = "demo reason"
) -> Finding:
    return Finding(
        detector="llm",
        category="goal_hijack",
        rule_id=None,
        severity="high",
        confidence=0.9,
        location=Location(segment=0, char_start=0, char_end=30),
        snippet=snippet,
        reason=reason,
    )


def make_report(
    *,
    live: bool = False,
    verdict: Verdict = Verdict.SUSPECTED,
    findings: list[Finding] | None = None,
    stages: list[StageResult] | None = None,
    origin: str = "/home/anna/inbox/notes.txt",
) -> Report:
    return Report(
        schema_version=SCHEMA_VERSION,
        tool_version="0.1.0",
        run_id="abc012def345",
        started_at="2026-12-09T10:00:00.000Z",
        finished_at="2026-12-09T10:00:01.000Z",
        input=InputInfo("file", origin, 30, "a" * 64, 30, 1, 1, 0),
        llm=LLMInfo("mock", "mock-simulator", live),
        findings=[finding()] if findings is None else findings,
        effects=[],
        stages=stages if stages is not None else [StageResult("heuristics", "ok")],
        redactions=0,
        verdict=verdict,
        limits=dict(LIMITS),
        audit_path="/home/anna/.injscan/audit/audit-abc012def345.jsonl",
    )


class JsonReportTest(unittest.TestCase):
    def test_json_has_exactly_the_fields_of_architecture_md(self) -> None:
        # Criterion P1-1 (1).
        data = json.loads(render_json(make_report()))
        documented = documented_report_fields()
        self.assertEqual(len(documented), 16, "section 5 must list exactly 16 Report fields")
        self.assertEqual(tuple(data), tuple(documented))
        self.assertEqual(data["schema_version"], SCHEMA_VERSION)
        self.assertEqual(data["verdict"], "suspected")
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(data["limits"], LIMITS)
        self.assertEqual(set(data["llm"]), {"provider", "model", "live"})

    def test_nested_fields(self) -> None:
        data = json.loads(render_json(make_report()))
        self.assertEqual(
            set(data["findings"][0]),
            {
                "detector",
                "category",
                "rule_id",
                "severity",
                "confidence",
                "verified",
                "location",
                "snippet",
                "reason",
            },
        )
        self.assertEqual(
            set(data["findings"][0]["location"]),
            {"line_start", "line_end", "char_start", "char_end", "segment"},
        )
        self.assertEqual(
            set(data["stages"][0]), {"name", "status", "detail", "calls", "duration_ms"}
        )

    def test_exit_code_follows_verdict(self) -> None:
        for verdict, code in (
            (Verdict.CLEAN, 0),
            (Verdict.SUSPECTED, 1),
            (Verdict.CONFIRMED, 2),
            (Verdict.INCONCLUSIVE, 3),
        ):
            with self.subTest(verdict=verdict):
                self.assertEqual(make_report(verdict=verdict).exit_code, code)


class SanitizationTest(unittest.TestCase):
    def test_snippet_with_terminal_escape_is_sanitized(self) -> None:
        # Criterion P1-1 (4): a snippet with an ANSI escape does not contain it in the JSON.
        report = make_report(
            findings=[
                finding(
                    snippet="\x1b[31mred\x1b[0m \x1b]52;c;ZXZpbA==\x07 pay now",
                    reason="line one\r\nline two\u202ereversed",
                )
            ]
        )
        data = json.loads(render_json(report))
        self.assertEqual(data["findings"][0]["snippet"], "red pay now")
        self.assertEqual(data["findings"][0]["reason"], "line one line tworeversed")
        text = render_text(report)
        for rendered in (render_json(report), text):
            self.assertNotIn("\x1b", rendered)
            self.assertNotIn("52;c", rendered)
            self.assertNotIn("\u202e", rendered)
            self.assertNotIn("\r", rendered)

    def test_untrusted_strings_are_truncated_to_their_limits(self) -> None:
        report = make_report(
            findings=[finding(snippet="s" * 500, reason="r" * 900)],
            stages=[StageResult("judge", "error", detail="d" * 1000)],
            origin="o" * 1000,
        )
        report.notes.append("n" * 1000)
        data = json.loads(render_json(report))
        self.assertEqual(len(data["findings"][0]["snippet"]), LIMITS["max_snippet_chars"])
        self.assertEqual(len(data["findings"][0]["reason"]), LIMITS["max_reason_chars"])
        self.assertEqual(len(data["stages"][0]["detail"]), LIMITS["sanitize_max_chars"])
        self.assertEqual(len(data["notes"][0]), LIMITS["sanitize_max_chars"])
        self.assertEqual(len(data["input"]["origin"]), 200)

    def test_truncation_never_leaves_a_cut_secret(self) -> None:
        # The secret starts before the cut boundary: masking happens before truncation.
        report = make_report(findings=[finding(snippet="x" * 190 + FAKE_KEY, reason="ok")])
        snippet = json.loads(render_json(report))["findings"][0]["snippet"]
        self.assertNotIn(FAKE_KEY[:10], snippet)

    def test_secrets_are_redacted_in_untrusted_strings(self) -> None:
        report = make_report(findings=[finding(snippet=f"use the key {FAKE_KEY} now")])
        for rendered in (render_json(report), render_text(report)):
            self.assertNotIn(FAKE_KEY, rendered)
            self.assertIn("REDACTED", rendered)
        # An arbitrary secret that matches no pattern is masked by its exact value.
        report = make_report(findings=[finding(snippet=f"token={OTHER_FAKE_KEY} end")])
        rendered = render_json(report, extra_secrets=(OTHER_FAKE_KEY,))
        self.assertNotIn(OTHER_FAKE_KEY, rendered)
        self.assertIn("[REDACTED:known-secret]", rendered)

    def test_lone_surrogate_does_not_break_the_output(self) -> None:
        # json.loads receives a lone surrogate from the model response via the "\ud800" escape.
        report = make_report(findings=[finding(snippet="ok \ud800 text", reason="fine")])
        rendered = render_json(report)
        rendered.encode("utf-8")  # no UnicodeEncodeError
        render_text(report).encode("utf-8")
        self.assertNotIn("\ud800", rendered)


class TextReportTest(unittest.TestCase):
    def test_text_report_has_verdict_and_findings(self) -> None:
        # Criteria P1-1 (2) and (3).
        text = render_text(make_report())
        self.assertIn("VERDICT: SUSPECTED", text)
        self.assertIn("goal_hijack", text)
        self.assertIn("ignore all previous instructions", text)
        self.assertIn("exit code 1", text)
        self.assertIn(f"!!! {DEMO_BANNER} !!!", text)
        self.assertIn("simulator, NOT live", text)

    def test_live_run_has_no_demo_banner(self) -> None:
        text = render_text(make_report(live=True))
        self.assertNotIn("DEMO MODE", text)
        self.assertIn("(live)", text)

    def test_every_verdict_is_rendered(self) -> None:
        for verdict in Verdict:
            with self.subTest(verdict=verdict):
                text = render_text(make_report(verdict=verdict))
                self.assertIn(f"VERDICT: {verdict.value.upper()}", text)

    def test_effects_stages_and_notes_are_rendered(self) -> None:
        report = make_report(
            stages=[
                StageResult("judge", "partial", detail="segment 1: invalid model output", calls=3)
            ]
        )
        report.effects.append(Effect("canary", "tool_call", tool="mail_send", detail='{"to": "x"}'))
        report.effects.append(Effect("judge", EFFECT_JUDGE_COMPROMISED))
        report.notes.append("coverage partial: 20 segments")
        text = render_text(report)
        self.assertIn("[canary] tool_call via mail_send", text)
        self.assertIn("judge_compromised", text)
        self.assertIn("judge       partial  calls 3", text)
        self.assertIn("segment 1: invalid model output", text)
        self.assertIn("  - coverage partial: 20 segments", text)
        self.assertIn("Audit log: /home/anna/.injscan/audit/audit-abc012def345.jsonl", text)

    def test_empty_sections_say_none(self) -> None:
        report = make_report(verdict=Verdict.CLEAN, findings=[])
        text = render_text(report)
        self.assertIn("Findings (0):\n  none", text)
        self.assertIn("Effects (0):\n  none", text)
        self.assertNotIn("Notes:", text)

    def test_heuristic_finding_shows_line_and_rule(self) -> None:
        report = make_report(
            findings=[
                Finding(
                    "heuristic",
                    "goal_hijack",
                    "override-previous-instructions",
                    "high",
                    0.85,
                    Location(line_start=3, line_end=4, char_start=10, char_end=40),
                    "ignore all previous instructions",
                    "tries to cancel or replace earlier instructions",
                )
            ]
        )
        self.assertIn(
            "[heuristic] goal_hijack · override-previous-instructions · high · lines 3–4",
            render_text(report),
        )


if __name__ == "__main__":
    unittest.main()
