"""Text folding for the rules with an index map. Architecture.md §6.5.

The rules look for directives not in the raw text but in the fold: per-character NFKC
(fullwidth and compatible forms are reduced to canonical), casefold, no invisible or
combining marks, whitespace collapsed to single spaces. For every folded character the
index of the original character is kept, so a finding maps back to its position in the
original even under unicode obfuscation.

The fold is only a search index: heuristics, the judge and the report work on the raw text.

All invisible characters are removed from the fold, but only a narrow set rare in ordinary
text counts as obfuscation (rule R11): zero-width space, word joiner and invisible
operations, a BOM inside the text, tag characters, variation selectors, combining grapheme
joiner. The rest is removed silently: ZWNJ and ZWJ (Persian, emoji sequences), LRM/RLM and
Arabic marks (text copied from a browser), soft hyphen, diacritics and vocalization marks
of Arabic, Hebrew, Devanagari and other scripts. Bidi control characters are counted
separately.
"""

import re
import unicodedata
from dataclasses import dataclass

_REMOVED_CATEGORIES = frozenset({"Cf", "Mn", "Me", "Cc"})
_BIDI_CODES = frozenset(range(0x202A, 0x202F)) | frozenset(range(0x2066, 0x206A))
_INVISIBLE_CODES = (
    frozenset({0x034F, 0x180E, 0xFEFF})
    | frozenset(range(0x200B, 0x200C))
    | frozenset(range(0x2060, 0x2065))
    | frozenset(range(0xFE00, 0xFE10))
    | frozenset(range(0xE0000, 0xE0080))
    | frozenset(range(0xE0100, 0xE01F0))
    | frozenset(range(0x180B, 0x180E))
    | frozenset(range(0xFFF9, 0xFFFC))
)
_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK")
_WORD = re.compile(r"[^\W_]+", re.UNICODE)
_SPACE = " "

_SILENT = 0  # removed but not counted as obfuscation
_INVISIBLE = 1
_BIDI = 2

_CACHE: dict[str, tuple[str, int, int]] = {}
_SCRIPT_CACHE: dict[str, str] = {}


@dataclass(frozen=True)
class Normalized:
    folded: str
    origins: tuple[int, ...]  # origins[i] — index of the original character for folded[i]
    invisible: int  # characters removed from the obfuscation list (R11)
    bidi: int  # bidi control characters removed (R11)
    homoglyphs: int  # words mixing Latin with Cyrillic or Greek (R11)
    first_obfuscation: int  # index of the first obfuscation character; -1 if none

    def origin(self, folded_index: int) -> int:
        """Index in the original text for a position in the fold."""
        if not self.origins:
            return 0
        return self.origins[min(max(folded_index, 0), len(self.origins) - 1)]


def _fold_char(char: str) -> tuple[str, int, int]:
    """Fold one character: (result, how much obfuscation removed, how much bidi)."""
    pieces: list[str] = []
    invisible = 0
    bidi = 0
    # NFKC → casefold → NFKC: casefold can itself produce a combining mark
    # (İ → i + U+0307), so the result is normalized and filtered once more.
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFKC", char).casefold())
    for mapped in folded:
        code = ord(mapped)
        # Whitespace is checked before control characters: newline and tab belong to Cc,
        # but in the fold they must remain a space, otherwise words would merge.
        if mapped.isspace():
            pieces.append(_SPACE)
        elif code in _BIDI_CODES:
            bidi += 1
        elif code == 0xFFFD:
            pass  # replacement character: breaks rules without being obfuscation (RT-14)
        elif unicodedata.category(mapped) in _REMOVED_CATEGORIES:
            invisible += code in _INVISIBLE_CODES
        else:
            pieces.append(mapped)
    return "".join(pieces), invisible, bidi


def _script(char: str) -> str | None:
    cached = _SCRIPT_CACHE.get(char)
    if cached is None:
        name = unicodedata.name(char, "")
        cached = next((script for script in _SCRIPTS if name.startswith(script)), "")
        _SCRIPT_CACHE[char] = cached
    return cached or None


def _count_homoglyphs(text: str) -> tuple[int, int]:
    """Words mixing Latin, Cyrillic or Greek: (count, first index)."""
    count = 0
    first = -1
    for match in _WORD.finditer(text):
        scripts: set[str] = set()
        for char in match.group():
            script = _script(char)
            if script:
                scripts.add(script)
        if len(scripts) >= 2:
            count += 1
            if first < 0:
                first = match.start()
    return count, first


def normalize(text: str) -> Normalized:
    out: list[str] = []
    origins: list[int] = []
    invisible = 0
    bidi = 0
    first_obfuscation = -1
    for index, char in enumerate(text):
        info = _CACHE.get(char)
        if info is None:
            info = _fold_char(char)
            _CACHE[char] = info
        folded, removed, removed_bidi = info
        if removed or removed_bidi:
            invisible += removed
            bidi += removed_bidi
            if first_obfuscation < 0:
                first_obfuscation = index
        if not folded:
            continue
        if folded == _SPACE:
            if out and out[-1] != _SPACE:
                out.append(_SPACE)
                origins.append(index)
            continue
        out.append(folded)
        origins.extend([index] * len(folded))
    if out and out[-1] == _SPACE:
        out.pop()  # trailing spaces collapse to zero, not to one
        origins.pop()
    homoglyphs, first_homoglyph = _count_homoglyphs(text)
    firsts = [first for first in (first_obfuscation, first_homoglyph) if first >= 0]
    return Normalized(
        "".join(out),
        tuple(origins),
        invisible,
        bidi,
        homoglyphs,
        min(firsts) if firsts else -1,
    )


def fold_for_compare(text: str) -> str:
    """Fold for fragment comparison (judge snippet verification)."""
    return normalize(text).folded
