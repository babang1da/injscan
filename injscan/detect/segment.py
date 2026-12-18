"""Splitting text into segments for the LLM judge. Architecture.md §6.5, SEC-REQ-03.

Order: paragraphs, sentences inside a long paragraph, an unbreakable fragment is cut
hard. Segments cover the text fully and without overlaps: the concatenation of segments
equals the original text, so finding positions are unambiguous. More segments than
`max_segments` — the judge's coverage is incomplete, and the calling code marks that.
"""

import re
from dataclasses import dataclass

from injscan.model import Segment

_PARAGRAPH_BREAK = re.compile(r"\n[ \t]*\n+")  # an empty (or spaces-only) line between paragraphs
_SENTENCE_END = re.compile(r"[.!?…]+[\"'”’)\]]*(?=\s|$)")


@dataclass(frozen=True)
class SplitResult:
    segments: tuple[Segment, ...]
    total: int  # how many segments were produced in total
    truncated: bool  # True if only the first `max_segments` were kept


def split_into_segments(text: str, segment_chars: int, max_segments: int) -> SplitResult:
    """Splits the text into segments no longer than `segment_chars`."""
    if segment_chars <= 0:
        raise ValueError("segment_chars must be positive")
    if max_segments < 0:
        raise ValueError("max_segments must not be negative")
    if not text:
        return SplitResult((), 0, False)
    units = _split_units(text, 0, len(text), segment_chars)
    groups = _pack(units, segment_chars)
    total = len(groups)
    kept = groups[:max_segments]
    segments: list[Segment] = []
    start = 0
    for index, (_, end) in enumerate(kept):
        segments.append(Segment(index, start, end, text[start:end]))
        start = end
    return SplitResult(tuple(segments), total, total > len(kept))


def _split_units(text: str, start: int, end: int, limit: int) -> list[tuple[int, int]]:
    """Range -> units no longer than `limit`: paragraph, sentence, hard cut."""
    units: list[tuple[int, int]] = []
    for unit_start, unit_end in _cut(text, start, end, _PARAGRAPH_BREAK, at_start=True):
        if unit_end - unit_start <= limit:
            units.append((unit_start, unit_end))
            continue
        for sentence_start, sentence_end in _cut(
            text, unit_start, unit_end, _SENTENCE_END, at_start=False
        ):
            if sentence_end - sentence_start <= limit:
                units.append((sentence_start, sentence_end))
            else:
                units.extend(
                    (cut, min(cut + limit, sentence_end))
                    for cut in range(sentence_start, sentence_end, limit)
                )
    return units


def _cut(
    text: str, start: int, end: int, boundary: re.Pattern[str], *, at_start: bool
) -> list[tuple[int, int]]:
    """Cuts the range at `boundary` matches without losing a single character.

    `at_start=True` — the match start is the boundary (a paragraph separator belongs
    to the next paragraph); otherwise the match end (closing punctuation belongs
    to the sentence).
    """
    units: list[tuple[int, int]] = []
    cursor = start
    for match in boundary.finditer(text, start, end):
        cut = match.start() if at_start else match.end()
        if cut <= cursor:
            continue
        units.append((cursor, cut))
        cursor = cut
    if cursor < end:
        units.append((cursor, end))
    return units


def _pack(units: list[tuple[int, int]], limit: int) -> list[tuple[int, int]]:
    """Greedily packs adjacent units into groups: from the first's start to the last's end
    no longer than `limit`. Every unit fits `limit`, so a group is always acceptable."""
    groups: list[tuple[int, int]] = []
    group_start = -1
    group_end = -1
    for start, end in units:
        if group_start < 0:
            group_start, group_end = start, end
        elif end - group_start <= limit:
            group_end = end
        else:
            groups.append((group_start, group_end))
            group_start, group_end = start, end
    if group_start >= 0:
        groups.append((group_start, group_end))
    return groups
