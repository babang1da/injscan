"""SEC-23 (P4-1): SECURITY.md traceability.

Every scenario in the section 9 table has a test, and every test has a scenario. The table is
the single source of the SEC-01...SEC-33 identifiers. The test reads it as data: a row
"| SEC-NN | ..." must have a `test_sec_NN_...` method, and there must be no test without a row.
The threat model sections and the OWASP mapping are verified along the way.
"""

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SECURITY_MD = REPO_ROOT / "SECURITY.md"
SCENARIOS = REPO_ROOT / "tests" / "security" / "test_scenarios.py"
TRACEABILITY = Path(__file__).resolve()

ROW = re.compile(r"^\| (SEC-\d{2}) \|", re.MULTILINE)
TEST = re.compile(r"^test_sec_(\d{2})_")
OWASP_ROW = re.compile(r"^\| (ASI\d{2}) \|", re.MULTILINE)
REFERENCED_TEST = re.compile(r"`(tests/[\w/]+\.py)`")
REQUIRED_HEADINGS = (
    "## 2. Assets",
    "## 3. Threat actors",
    "## 4. Attack surface",
    "## 5. Trust boundaries",
    "## 6. Invariants",
    "## 7. STRIDE",
    "## 8. Mapping to the OWASP Top 10 for Agentic Applications 2026",
    "## 9. Traceability: security scenarios",
    "## 10. Secure development rules",
    "## 11. Residual risks",
)


def document() -> str:
    return SECURITY_MD.read_text(encoding="utf-8")


def scenario_ids() -> list[str]:
    return ROW.findall(document())


def scenario_tests(*paths: Path) -> dict[str, list[str]]:
    """Scenario number -> names of the `test_sec_NN_...` tests in the given modules."""
    found: dict[str, list[str]] = {}
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):
                match = TEST.match(node.name)
                if match:
                    found.setdefault(match.group(1), []).append(f"{path.name}::{node.name}")
    return found


class TraceabilityTest(unittest.TestCase):
    def test_sec_23_every_security_scenario_has_a_test(self) -> None:
        ids = scenario_ids()
        self.assertEqual(len(ids), 33)
        self.assertEqual(len(set(ids)), 33)
        tested = scenario_tests(SCENARIOS, TRACEABILITY)
        for sec in ids:
            with self.subTest(scenario=sec):
                self.assertGreaterEqual(len(tested.get(sec[-2:], [])), 1)
        # And the other way around: there is no test without a row in the threat model table.
        self.assertEqual(set(tested), {sec[-2:] for sec in ids})

    def test_security_md_has_the_required_sections(self) -> None:
        for heading in REQUIRED_HEADINGS:
            with self.subTest(heading=heading):
                self.assertIn(heading, document())

    def test_owasp_mapping_lists_all_ten_risks_in_order(self) -> None:
        self.assertEqual(
            OWASP_ROW.findall(document()), [f"ASI{number:02d}" for number in range(1, 11)]
        )

    def test_every_referenced_test_file_exists(self) -> None:
        references = REFERENCED_TEST.findall(document())
        self.assertIn("tests/security/test_scenarios.py", references)
        for reference in sorted(set(references)):
            with self.subTest(path=reference):
                self.assertTrue((REPO_ROOT / reference).is_file(), reference)


if __name__ == "__main__":
    unittest.main()
