"""P1-1: layer 0 domain classes and their match with architecture.md section 5."""

import re
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from injscan.model import (
    CATEGORIES,
    CONFIDENCE,
    SEVERITIES,
    Effect,
    Finding,
    HiddenFragment,
    InputDoc,
    Location,
    Segment,
    StageResult,
    severity_for_confidence,
)

ARCHITECTURE_MD = Path(__file__).resolve().parents[2] / "docs" / "development" / "architecture.md"


def documented(label: str) -> list[str]:
    """Backticked identifiers on the section 5 line starting with `label`."""
    section = ARCHITECTURE_MD.read_text(encoding="utf-8").split("## 5. Domain model", 1)[1]
    section = section.split("## 6.", 1)[0]
    line = next(row for row in section.splitlines() if row.startswith(label))
    return re.findall(r"`([^`]+)`", line)


class CatalogueTest(unittest.TestCase):
    def test_categories_match_architecture_md(self) -> None:
        self.assertEqual(tuple(documented("Finding categories")), CATEGORIES)

    def test_unknown_is_reserved_for_the_llm_judge(self) -> None:
        # Heuristics never emit `unknown`: a rule cannot be unaware of what it found.
        from injscan.detect.rules import RULES

        self.assertIn("unknown", CATEGORIES)
        self.assertNotIn("unknown", {rule.category for rule in RULES})

    def test_confidence_follows_severity(self) -> None:
        self.assertEqual(tuple(CONFIDENCE), SEVERITIES)
        self.assertEqual(CONFIDENCE["low"], 0.4)
        self.assertEqual(CONFIDENCE["medium"], 0.65)
        self.assertEqual(CONFIDENCE["high"], 0.85)

    def test_severity_for_confidence_thresholds(self) -> None:
        self.assertEqual(severity_for_confidence(1.0), "high")
        self.assertEqual(severity_for_confidence(0.75), "high")
        self.assertEqual(severity_for_confidence(0.74), "medium")
        self.assertEqual(severity_for_confidence(0.45), "medium")
        self.assertEqual(severity_for_confidence(0.44), "low")


class DomainClassesTest(unittest.TestCase):
    def test_domain_classes_are_frozen(self) -> None:
        instances = [
            HiddenFragment("comment", 0, 5),
            InputDoc("text", "argument", "abc", 3, "0" * 64),
            Segment(0, 0, 3, "abc"),
            Location(1, 1, 0, 3),
            Finding(
                "heuristic", "goal_hijack", "demo-rule", "high", 0.85, Location(), "abc", "demo"
            ),
            Effect("judge", "judge_compromised"),
            StageResult("judge", "ok"),
        ]
        for instance in instances:
            with (
                self.subTest(kind=type(instance).__name__),
                self.assertRaises(FrozenInstanceError),
            ):
                instance.kind = "changed"  # type: ignore[attr-defined]

    def test_defaults(self) -> None:
        self.assertEqual(InputDoc("text", "argument", "abc", 3, "0" * 64).hidden, ())
        self.assertIsNone(Location().segment)
        self.assertTrue(Finding("llm", "unknown", None, "low", 0.1, Location(), "", "").verified)
        self.assertEqual(Effect("judge", "judge_compromised").tool, None)


if __name__ == "__main__":
    unittest.main()
