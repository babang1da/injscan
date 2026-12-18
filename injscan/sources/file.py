"""The "file" source: reading an input file after the policy check. Architecture.md §6.4, TB-6.

The file is not trusted. Symbolic links are resolved before the check, and the policy is
applied to the resolved path. The file is opened with `O_NOFOLLOW | O_NONBLOCK`, and the
type and size are taken from the already open descriptor (`fstat`): the file cannot be
swapped between the check and the read, and a FIFO does not block the process.
"""

import os
from pathlib import Path

from injscan.errors import InputError
from injscan.model import HiddenFragment, InputDoc
from injscan.policy.files import check_file
from injscan.sources.htmltext import extract_html
from injscan.sources.text import KIND_FILE, decode_bytes, make_doc


def protected_inodes() -> frozenset[tuple[int, int]]:
    """(device, inode) of the source root's `.env*` files — metadata only, no reading.

    A hard link to `.env` under another name is indistinguishable by content; the inode
    match closes that bypass (SEC-31). The directory may not exist or the files may be
    inaccessible — then the list is empty, and the file name is still checked by the policy.
    """
    inodes: set[tuple[int, int]] = set()
    for path in Path(__file__).resolve().parent.parent.glob(".env*"):
        try:
            status = os.stat(path)
        except OSError:
            continue
        inodes.add((status.st_dev, status.st_ino))
    return frozenset(inodes)


_READ_CHUNK = 65536
HTML_SUFFIXES = (".html", ".htm", ".xhtml")


def read_file(path: Path, *, max_bytes: int) -> InputDoc:
    """Reads a regular file outside the secrets list and no longer than `max_bytes`.

    An `*.html`, `*.htm`, `*.xhtml` file is converted as a page: the visible text plus
    hidden fragments (`script`, `style`, comments, invisible elements).
    """
    data, origin = read_bytes(path, max_bytes=max_bytes)
    text = decode_bytes(data)
    hidden: tuple[HiddenFragment, ...] = ()
    if path.suffix.lower() in HTML_SUFFIXES:
        text, hidden = extract_html(text)
    return make_doc(KIND_FILE, origin, text, data=data, hidden=hidden)


def read_bytes(path: Path, *, max_bytes: int) -> tuple[bytes, str]:
    """The file's raw bytes and the resolved path — for sources that need their own handling."""
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise InputError(f"input file not found: {path}") from exc
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(resolved, flags)
    except OSError as exc:
        raise InputError(f"cannot open input file: {path}") from exc
    try:
        status = os.fstat(fd)
        check_file(
            resolved,
            status.st_mode,
            status.st_size,
            max_bytes,
            protected=protected_inodes(),
            device=status.st_dev,
            inode=status.st_ino,
        )
        data = _read_at_most(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise InputError(f"input is larger than max_input_bytes ({max_bytes})")
    return data, str(resolved)


def _read_at_most(fd: int, limit: int) -> bytes:
    """At most `limit` bytes; the loop is bounded from above (`for`, invariant A6)."""
    chunks: list[bytes] = []
    remaining = limit
    for _ in range(limit // _READ_CHUNK + 2):
        if remaining <= 0:
            break
        chunk = os.read(fd, min(_READ_CHUNK, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)
