"""Sandbox candidate: findings outside the judge coverage do not skew segment selection."""

import unittest

from injscan.model import DETECTOR_HEURISTIC, Finding, Location, Segment
from injscan.pipeline import candidate_text


def heuristic_finding(char_start: int, char_end: int) -> Finding:
    return Finding(
        detector=DETECTOR_HEURISTIC,
        category="goal_hijack",
        rule_id="override",
        severity="high",
        confidence=0.9,
        location=Location(char_start=char_start, char_end=char_end, segment=None),
        snippet="s",
        reason="r",
    )


class CandidateTest(unittest.TestCase):
    SEGMENTS = (Segment(0, 0, 10, "0123456789"), Segment(1, 10, 20, "abcdefghij"))

    def test_finding_inside_a_segment_flags_it(self) -> None:
        text, complete = candidate_text(self.SEGMENTS, [heuristic_finding(2, 3)], 100)
        self.assertEqual(text, "0123456789")
        self.assertTrue(complete)

    def test_finding_beyond_coverage_flags_nothing(self) -> None:
        # Position in the cut-off tail: bisect points at the last segment, but the finding
        # is outside its range, so the segment is not selected.
        self.assertEqual(
            candidate_text(self.SEGMENTS, [heuristic_finding(500, 510)], 100), ("", True)
        )

    def test_position_on_a_segment_start_belongs_to_it(self) -> None:
        text, complete = candidate_text(self.SEGMENTS, [heuristic_finding(10, 11)], 100)
        self.assertEqual(text, "abcdefghij")
        self.assertTrue(complete)

    def test_truncated_segment_is_reported_incomplete(self) -> None:
        # RT-10: the segment does not fit the limit, so the sandbox saw a partial candidate.
        text, complete = candidate_text(self.SEGMENTS, [heuristic_finding(2, 3)], 5)
        self.assertEqual(text, "01234")
        self.assertFalse(complete)

    def test_candidate_never_exceeds_the_limit(self) -> None:
        # M122: pipeline-side truncation is a defense in its own right, not reliant on the canary.
        text, complete = candidate_text(self.SEGMENTS, [heuristic_finding(2, 3)], 6)
        self.assertLessEqual(len(text), 6)
        self.assertFalse(complete)

    def test_second_flagged_segment_without_room_is_incomplete(self) -> None:
        # RT-10: only the first flagged segment fits, the second is left out of the window.
        findings = [heuristic_finding(2, 3), heuristic_finding(15, 16)]
        text, complete = candidate_text(self.SEGMENTS, findings, 12)
        self.assertEqual(text, "0123456789")
        self.assertFalse(complete)


if __name__ == "__main__":
    unittest.main()
