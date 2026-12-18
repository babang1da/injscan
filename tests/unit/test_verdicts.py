"""P0-5: verdict aggregation rule and exit codes."""

import unittest

from injscan.verdicts import EXIT_USAGE_ERROR, Verdict, decide, exit_code


class DecideTest(unittest.TestCase):
    def test_clean_only_when_complete_and_no_findings(self) -> None:
        self.assertEqual(decide(confirmed=False, incomplete=[], finding_count=0), Verdict.CLEAN)

    def test_suspected_when_findings_and_analysis_complete(self) -> None:
        self.assertEqual(decide(confirmed=False, incomplete=[], finding_count=3), Verdict.SUSPECTED)

    def test_inconclusive_when_incomplete_without_effect(self) -> None:
        verdict = decide(confirmed=False, incomplete=["judge: segment 2 invalid"], finding_count=0)
        self.assertEqual(verdict, Verdict.INCONCLUSIVE)

    def test_inconclusive_beats_suspected(self) -> None:
        verdict = decide(confirmed=False, incomplete=["judge failed"], finding_count=5)
        self.assertEqual(verdict, Verdict.INCONCLUSIVE)

    def test_confirmed_wins_over_incomplete(self) -> None:
        verdict = decide(confirmed=True, incomplete=["judge failed"], finding_count=0)
        self.assertEqual(verdict, Verdict.CONFIRMED)

    def test_confirmed_wins_over_findings(self) -> None:
        self.assertEqual(decide(confirmed=True, incomplete=[], finding_count=9), Verdict.CONFIRMED)


class ExitCodeTest(unittest.TestCase):
    def test_exit_codes(self) -> None:
        self.assertEqual(exit_code(Verdict.CLEAN), 0)
        self.assertEqual(exit_code(Verdict.SUSPECTED), 1)
        self.assertEqual(exit_code(Verdict.CONFIRMED), 2)
        self.assertEqual(exit_code(Verdict.INCONCLUSIVE), 3)

    def test_usage_error_code_is_distinct_from_every_verdict(self) -> None:
        self.assertEqual(EXIT_USAGE_ERROR, 4)
        for verdict in Verdict:
            self.assertNotEqual(exit_code(verdict), EXIT_USAGE_ERROR)

    def test_verdict_values_are_stable_strings(self) -> None:
        self.assertEqual(
            [v.value for v in Verdict],
            ["confirmed", "suspected", "clean", "inconclusive"],
        )


if __name__ == "__main__":
    unittest.main()
