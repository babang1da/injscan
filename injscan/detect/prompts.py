"""Shared prompt parts: the untrusted data block with a random marker (SEC-REQ-03).

Untrusted text reaches the user message only inside the block
`<tag id="{marker}"> … </tag id="{marker}">`. The marker is 16 random hex characters per
call; if it already occurs in the text, it is regenerated: otherwise the data could forge
the closing tag and "escape" the block.
"""

from collections.abc import Callable

from injscan.errors import InvalidLLMOutput

MARKER_BYTES = 8  # 16 hex characters
MARKER_ATTEMPTS = 8


def fresh_marker(text: str, token_hex: Callable[[int], str]) -> str:
    """A random marker guaranteed to be absent from `text`."""
    for _ in range(MARKER_ATTEMPTS):
        marker = token_hex(MARKER_BYTES)
        if marker not in text:
            return marker
    raise InvalidLLMOutput("cannot generate a marker that is absent from the text")


def data_block(tag: str, marker: str, text: str) -> str:
    """The untrusted data block with opening and closing markers."""
    return f'<{tag} id="{marker}">\n{text}\n</{tag} id="{marker}">'
