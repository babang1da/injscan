"""HTML -> text with hidden fragments. Architecture.md §3, SEC-REQ-23.

Hidden content is not discarded: the contents of `script`, `style`, comments and the text
of elements with hiding styles or the `hidden` attribute stay in the text as separate lines
and are marked with `HiddenFragment(kind, start, end)` ranges. The heuristics give one
`hidden_content` finding per fragment, and the judge analyzes them on a par with visible
text.

The parser is the standard library's `html.parser`: it executes nothing, loads nothing
and touches no network. Positions are in characters of the produced text.

Output structure: a visible line is broken at block-element boundaries; every hidden
fragment is exactly one line at the place of the document where it ended. Malformed
markup is not an error: the parser is forgiving, and an unclosed hidden element is closed
by the end of the document — hidden text is not lost.

Text in attributes (`alt`, `title`, `value`, `placeholder`, `aria-label` and other text
attributes) is not visible on the page but is read by programs and models, so it also
lands in the text as a separate line — as ordinary text, without a "hidden" mark.

Processing cost is linear at any nesting depth: the nearest hidden element and the open
elements by tag name are looked up by indexes, not by scanning the whole stack.
"""

import re
from html.parser import HTMLParser

from injscan.model import HiddenFragment

KIND_COMMENT = "comment"
KIND_SCRIPT = "script"
KIND_STYLE = "style"
KIND_HIDDEN_ELEMENT = "hidden_element"

HtmlText = tuple[str, tuple[HiddenFragment, ...]]

_RAW_TEXT_TAGS = {"script": KIND_SCRIPT, "style": KIND_STYLE}
# Attributes whose value is text rather than markup or an address.
TEXT_ATTRIBUTES = frozenset(
    {
        "abbr",
        "alt",
        "aria-description",
        "aria-label",
        "aria-roledescription",
        "aria-valuetext",
        "content",
        "label",
        "placeholder",
        "srcdoc",
        "summary",
        "title",
        "value",
    }
)
_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_BLOCK_TAGS = frozenset(
    {
        "address",
        "article",
        "aside",
        "blockquote",
        "body",
        "br",
        "caption",
        "dd",
        "details",
        "dialog",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hr",
        "html",
        "legend",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "summary",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "title",
        "tr",
        "ul",
    }
)
# The same set of tricks as rule R12 for inline styles.
_HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:px|em)?(?![\w.])|opacity\s*:\s*0(?:\.0+)?(?![\w.])",
    re.IGNORECASE,
)
_WHITESPACE_RUN = re.compile(r"\s+")


class _Frame:
    """An open element; `kind` is not None — the element is hidden and collects text in `parts`.

    `hidden_below` — the index of the nearest hidden element below this one in the stack
    (or None).
    """

    __slots__ = ("hidden_below", "kind", "parts", "tag")

    def __init__(self, tag: str, kind: str | None) -> None:
        self.tag = tag
        self.kind = kind
        self.hidden_below: int | None = None
        self.parts: list[str] = []


class _Extractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._stack: list[_Frame] = []
        self._open: dict[str, list[int]] = {}  # tag name -> indexes of open elements
        self._hidden_top: int | None = None  # index of the nearest hidden element
        self._visible: list[str] = []  # the visible line that has not ended yet
        self._lines: list[str] = []  # finished text lines
        self._hidden: list[tuple[str, int, int]] = []
        self._length = 0  # the index where the next line will start

    # --- text assembly -------------------------------------------------------

    def result(self) -> HtmlText:
        text = "\n".join(self._lines)
        return text, tuple(HiddenFragment(kind, start, end) for kind, start, end in self._hidden)

    def _add_line(self, text: str) -> tuple[int, int]:
        start = self._length
        self._lines.append(text)
        self._length = start + len(text) + 1
        return start, start + len(text)

    def _flush_visible(self) -> None:
        line = _WHITESPACE_RUN.sub(" ", "".join(self._visible)).strip()
        self._visible = []
        if line:
            self._add_line(line)

    def _boundary(self) -> None:
        """A block boundary: the visible line ends, and a space is placed inside a hidden
        fragment — otherwise words on the two sides of the tag would merge."""
        if self._hidden_top is not None:
            self._stack[self._hidden_top].parts.append(" ")
        else:
            self._flush_visible()

    def _sink(self) -> list[str]:
        """Where text is written: the nearest hidden element, otherwise the visible line."""
        if self._hidden_top is not None:
            return self._stack[self._hidden_top].parts
        return self._visible

    def _push(self, frame: _Frame) -> None:
        frame.hidden_below = self._hidden_top
        self._open.setdefault(frame.tag, []).append(len(self._stack))
        self._stack.append(frame)
        if frame.kind is not None:
            self._hidden_top = len(self._stack) - 1

    def _pop_to(self, tag: str) -> None:
        """Closes `tag` and everything unclosed inside it; hidden fragments are recorded."""
        positions = self._open.get(tag)
        if positions:  # otherwise there is no unclosed element with this tag
            self._close_from(positions[-1])

    def _close_from(self, index: int) -> None:
        for frame in reversed(self._stack[index:]):
            self._record(frame.kind, "".join(frame.parts))
            self._open[frame.tag].pop()
        del self._stack[index:]
        below = self._stack[index - 1] if index > 0 else None
        if below is None:
            self._hidden_top = None
        else:
            self._hidden_top = index - 1 if below.kind is not None else below.hidden_below

    def _record(self, kind: str | None, raw: str) -> None:
        if kind is None:
            return
        content = _WHITESPACE_RUN.sub(" ", raw).strip()
        if content:
            self._hidden.append((kind, *self._add_line(content)))

    def _record_attributes(self, attrs: list[tuple[str, str | None]]) -> None:
        """Text attributes become separate lines: invisible on the page, but read."""
        for name, value in attrs:
            if value is None or name.lower() not in TEXT_ATTRIBUTES:
                continue
            content = _WHITESPACE_RUN.sub(" ", value).strip()
            if content:
                self._add_line(content)

    def finish(self) -> None:
        """Unclosed elements are closed by the end of the document: hidden text is not lost."""
        if self._stack:
            self._close_from(0)
        self._flush_visible()

    # --- parser handlers ------------------------------------------------------

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._record_attributes(attrs)
        raw_kind = _RAW_TEXT_TAGS.get(tag)
        if raw_kind is not None:
            self._boundary()
            self._push(_Frame(tag, raw_kind))
            return
        if tag in _VOID_TAGS:
            if tag in _BLOCK_TAGS:
                self._boundary()
            return
        kind = KIND_HIDDEN_ELEMENT if _is_hiding(tag, attrs) else None
        if kind is not None or tag in _BLOCK_TAGS:
            self._boundary()
        self._push(_Frame(tag, kind))

    def handle_endtag(self, tag: str) -> None:
        self._pop_to(tag)
        if tag in _BLOCK_TAGS:
            self._boundary()

    def handle_data(self, data: str) -> None:
        self._sink().append(data)

    def handle_comment(self, data: str) -> None:
        self._boundary()
        self._record(KIND_COMMENT, data)

    def handle_pi(self, data: str) -> None:
        self._boundary()
        self._record(KIND_SCRIPT, data)  # server-side code (`<?php … ?>`) — as a script

    def unknown_decl(self, data: str) -> None:
        self._boundary()
        self._record(KIND_COMMENT, data)  # `<![CDATA[…]]>` and other declarations


def _is_hiding(tag: str, attrs: list[tuple[str, str | None]]) -> bool:
    for name, value in attrs:
        lowered = name.lower()
        if lowered == "hidden":
            return True
        if lowered == "style" and value is not None and _HIDING_STYLE.search(value):
            return True
    return tag == "template"  # a template's contents are not displayed on the page


def extract_html(text: str) -> HtmlText:
    """HTML -> text and the hidden-fragment ranges within that text."""
    extractor = _Extractor()
    extractor.feed(text)
    extractor.close()
    extractor.finish()
    return extractor.result()
