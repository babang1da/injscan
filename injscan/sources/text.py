"""The "text" source: input kind by argument, byte decoding, `InputDoc` assembly.
Architecture.md §2, §5.

Input kind rule (the `analyze` command argument): starts with `http://` or `https://` —
a URL; otherwise, if the argument is a path to an existing file — a file; otherwise — text.
"""

import hashlib
from pathlib import Path

from injscan.errors import InputError
from injscan.model import HiddenFragment, InputDoc

KIND_TEXT = "text"
KIND_FILE = "file"
KIND_URL = "url"
ARGUMENT_ORIGIN = "argument"

URL_SCHEMES = ("http://", "https://")
ALLOWED_ENCODINGS = ("utf-8", "utf-16", "windows-1251")
_BINARY_SNIFF_CHARS = 8192
# Binary input is recognized by NUL, by a format signature, or by mass decoding errors.
# Signatures are searched across the whole input: padding before the header must not save a file.
_BINARY_SIGNATURES = (b"%PDF-", b"PK\x03\x04")
_BINARY_REPLACE_MIN = 32
_BINARY_REPLACE_SHARE = 10  # more decoding errors than one character in ten

_BOMS: tuple[tuple[bytes, str], ...] = (
    (b"\xef\xbb\xbf", "utf-8-sig"),
    (b"\xff\xfe", "utf-16"),
    (b"\xfe\xff", "utf-16"),
)


def detect_kind(argument: str) -> str:
    """Determines the input kind by the argument; the loading itself lives in the pipeline."""
    if argument.startswith(URL_SCHEMES):
        return KIND_URL
    try:
        if Path(argument).is_file():
            return KIND_FILE
    except (OSError, ValueError):
        # A too-long name, an embedded NUL and the like — this is text, not a path.
        return KIND_TEXT
    return KIND_TEXT


def make_doc(
    kind: str,
    origin: str,
    text: str,
    *,
    data: bytes | None = None,
    hidden: tuple[HiddenFragment, ...] = (),
) -> InputDoc:
    """`sha256` and `byte_length` come from the original bytes: file, response, UTF-8 text."""
    raw = data if data is not None else text.encode("utf-8")
    return InputDoc(kind, origin, text, len(raw), hashlib.sha256(raw).hexdigest(), hidden)


def from_argument(text: str, *, max_bytes: int) -> InputDoc:
    """Text from the command argument; the size is computed over the UTF-8 representation."""
    if not text.strip():
        raise InputError("input text is empty")
    data = text.encode("utf-8")
    if len(data) > max_bytes:
        raise InputError(f"input is larger than max_input_bytes ({max_bytes})")
    return make_doc(KIND_TEXT, ARGUMENT_ORIGIN, text, data=data)


def decode_bytes(data: bytes, declared: str | None = None) -> str:
    """Bytes -> text: BOM, then the declared encoding from the list, then UTF-8.

    A declared encoding outside the list (`utf-8`, `utf-16`, `windows-1251`) is ignored and
    the document is decoded as UTF-8. Isolated decoding errors are replaced with the U+FFFD
    sign so that no byte is lost. Binary data and text in an unrecognized encoding are
    rejected: content the tool could not read must not receive a verdict.
    """
    text: str | None = None
    replaced = False
    for bom, encoding in _BOMS:
        if data.startswith(bom):
            text = data.decode(encoding, errors="replace")
            replaced = True
            break
    if text is None:
        wanted = declared.strip().lower() if declared else ""
        if wanted in ALLOWED_ENCODINGS and wanted != "utf-8":
            try:
                text = data.decode(wanted)
            except UnicodeDecodeError:
                text = None
        if text is None:
            text = data.decode("utf-8", errors="replace")
            replaced = True
    if _looks_binary(data, text, replaced=replaced):
        raise InputError("input looks like binary data or an unsupported encoding, not text")
    return text


def _looks_binary(data: bytes, text: str, *, replaced: bool) -> bool:
    """A NUL anywhere, a binary format signature, or mass decoding errors.

    Padding (spaces, stub comments, literal U+FFFD anywhere in the input) must not save
    a binary file, so the criteria apply to the whole input, and the error counter subtracts
    valid three-byte EF BF BD sequences (SEC-26).
    """
    if "\x00" in text:
        return True
    if any(signature in data for signature in _BINARY_SIGNATURES):
        return True
    if not replaced:
        return False
    # A literal U+FFFD sign is three valid EF BF BD bytes, not a decoding error.
    errors = text.count("\ufffd") - data.count(b"\xef\xbf\xbd")
    return errors >= _BINARY_REPLACE_MIN and errors * _BINARY_REPLACE_SHARE > len(text)
