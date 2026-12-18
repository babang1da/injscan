"""P1-3: segmentation - boundaries, full coverage, length and segment-count limits."""

import unittest

from injscan.detect.segment import SplitResult, split_into_segments

PARAGRAPHS = (
    "First paragraph is short.\n"
    "\n"
    "Second paragraph explains how the tool works and why boundaries matter.\n"
    "    \n"
    "Third paragraph.\n"
    "\n\n"
    "Fourth and final paragraph."
)


def pseudo_text(length: int, seed: int) -> str:
    """Deterministic pseudo-random text (no random module): paragraphs, sentences, long words."""
    state = seed
    words = [
        "alpha",
        "beta",
        "gamma",
        "\u0434\u0435\u0442\u0435\u0440\u043c\u0438\u043d\u0438\u0440\u043e\u0432\u0430"
        "\u043d\u043d\u044b\u0439",
        "token",
        "\u0438\u043d\u044a\u0435\u043a\u0446\u0438\u044f",
        "x" * 90,
        "\u0438",
    ]
    parts: list[str] = []
    size = 0
    while size < length:
        state = (state * 1103515245 + 12345) % 2147483648
        word = words[state % len(words)]
        state = (state * 1103515245 + 12345) % 2147483648
        tail = ["\n\n", ". ", " ", ".\n", "?!"][state % 5]
        parts.append(word + tail)
        size += len(word) + len(tail)
    return "".join(parts)


class SplitTest(unittest.TestCase):
    def assert_cover(self, text: str, result: SplitResult, limit: int) -> None:
        self.assertFalse(result.truncated)
        self.assertEqual(result.total, len(result.segments))
        self.assertEqual("".join(piece.text for piece in result.segments), text)
        start = 0
        for number, piece in enumerate(result.segments):
            with self.subTest(segment=number):
                self.assertEqual(piece.index, number)
                self.assertEqual(piece.char_start, start)
                self.assertEqual(piece.char_end, start + len(piece.text))
                self.assertLessEqual(len(piece.text), limit)
                self.assertEqual(piece.text, text[piece.char_start : piece.char_end])
                start = piece.char_end
        self.assertEqual(start, len(text))

    def test_segments_cover_the_text_exactly(self) -> None:
        # Criteria P1-3 (2) and (3): concatenation equals the source, positions are correct.
        for limit in (10, 50, 200, 3000):
            with self.subTest(limit=limit):
                self.assert_cover(PARAGRAPHS, split_into_segments(PARAGRAPHS, limit, 500), limit)

    def test_segment_is_never_longer_than_segment_chars(self) -> None:
        # Criterion P1-3 (1), on pseudo-random texts of various lengths and structures.
        for seed in (1, 7, 42):
            text = pseudo_text(4000, seed)
            for limit in (20, 57, 300):
                with self.subTest(seed=seed, limit=limit):
                    self.assert_cover(text, split_into_segments(text, limit, 10_000), limit)

    def test_paragraphs_are_kept_together_when_they_fit(self) -> None:
        result = split_into_segments(PARAGRAPHS, 3000, 12)
        self.assertEqual(result.total, 1)
        self.assertEqual(result.segments[0].text, PARAGRAPHS)

    def test_boundaries_follow_paragraph_breaks(self) -> None:
        text = "A" * 40 + "\n\n" + "B" * 40 + "\n\n" + "C" * 40
        result = split_into_segments(text, 60, 12)
        self.assertEqual(
            [(piece.char_start, piece.char_end) for piece in result.segments],
            [(0, 40), (40, 82), (82, 124)],
        )
        self.assertEqual([piece.text[-1] for piece in result.segments], ["A", "B", "C"])

    def test_long_paragraph_is_split_by_sentences(self) -> None:
        text = " ".join(f"Sentence number {number} is here." for number in range(20))
        result = split_into_segments(text, 100, 12)
        self.assertGreater(len(result.segments), 1)
        for piece in result.segments:
            with self.subTest(segment=piece.index):
                self.assertTrue(piece.text.rstrip().endswith("."), piece.text)

    def test_unbreakable_run_is_cut_hard(self) -> None:
        result = split_into_segments("x" * 10_000, 3000, 12)
        self.assertEqual([len(piece.text) for piece in result.segments], [3000, 3000, 3000, 1000])

    def test_more_than_max_segments_is_truncated(self) -> None:
        text = "\n\n".join(f"Paragraph {number}." for number in range(30))
        result = split_into_segments(text, 20, 5)
        self.assertTrue(result.truncated)
        self.assertEqual(result.total, 30)
        self.assertEqual(len(result.segments), 5)
        self.assertTrue(text.startswith("".join(piece.text for piece in result.segments)))

    def test_empty_text(self) -> None:
        result = split_into_segments("", 3000, 12)
        self.assertEqual(result.segments, ())
        self.assertEqual((result.total, result.truncated), (0, False))

    def test_invalid_limits_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            split_into_segments("abc", 0, 12)
        with self.assertRaises(ValueError):
            split_into_segments("abc", 10, -1)

    def test_zero_max_segments_keeps_nothing(self) -> None:
        result = split_into_segments("one paragraph", 3000, 0)
        self.assertEqual(result.segments, ())
        self.assertEqual((result.total, result.truncated), (1, True))


if __name__ == "__main__":
    unittest.main()
