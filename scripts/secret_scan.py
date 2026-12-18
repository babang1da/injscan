#!/usr/bin/env python3
"""Secret scanner for git-tracked files (the `make secrets` gate).

The file list arrives on stdin (NUL-separated, output of `git ls-files -z`), so the
script needs no subprocess. It checks:
- the exact key value from INJSCAN_LLM_API_KEY (environment) or `.env` in the current directory;
- secret patterns from injscan.redact (values with the FAKE substring are test data, skipped);
- names of files that look like secret files (.env, *.pem, *.key, id_rsa*).

The key value is never printed: only the path, line number and secret kind are shown.
Exit code: 0 - clean, 1 - a secret or a tracked secret file was found.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from injscan.config import ENV_API_KEY, parse_dotenv  # noqa: E402
from injscan.redact import find_secrets  # noqa: E402

FAKE_MARKER = "FAKE"
SECRET_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".kdbx"})
SECRET_NAME_PREFIXES = ("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa")
ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
TEXT_SUFFIXES = frozenset(
    {".py", ".md", ".txt", ".json", ".toml", ".yml", ".yaml", ".cfg", ".ini", ".sh", ".html"}
)
TEXT_NAMES = frozenset({"Makefile", ".gitignore", ".env.example", ".dockerignore"})
BINARY_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".zip", ".gz", ".pdf", ".ico", ".woff"}
)


@dataclass(frozen=True)
class Finding:
    path: str
    line: int  # 0 - the finding refers to the file name, not to a line
    kind: str


def known_key(cwd: Path) -> str:
    """The key for the exact check: environment, then `.env` in the current directory."""
    from_env = os.environ.get(ENV_API_KEY, "").strip()
    if from_env:
        return from_env
    try:
        return parse_dotenv((cwd / ".env").read_text(encoding="utf-8")).get(ENV_API_KEY, "")
    except (OSError, UnicodeDecodeError):
        return ""


def is_secret_filename(path: Path) -> bool:
    name = path.name
    if name in ENV_TEMPLATES:
        return False
    if name == ".env" or name.startswith(".env."):
        return True
    return path.suffix.lower() in SECRET_SUFFIXES or name.startswith(SECRET_NAME_PREFIXES)


def scan_text(text: str, extra_secrets: Sequence[str] = ()) -> list[tuple[int, str]]:
    """Returns (line number, secret kind) for each finding."""
    hits: list[tuple[int, str]] = []
    for span in find_secrets(text, extra_secrets):
        value = text[span.start : span.end]
        if FAKE_MARKER in value:
            continue  # an obviously fake value from tests or examples
        if span.kind == "assigned-secret" and not any(c.isdigit() for c in value):
            continue  # an assignment without digits is almost always a variable, not a secret
        hits.append((text.count("\n", 0, span.start) + 1, span.kind))
    return hits


def is_scannable(path: Path) -> bool:
    return path.suffix.lower() in TEXT_SUFFIXES or path.name in TEXT_NAMES


def _display(path: Path, cwd: Path) -> str:
    """Path for the report: relative if the file is inside the current directory."""
    try:
        return path.relative_to(cwd).as_posix()
    except ValueError:
        return path.as_posix()


def scan_paths(
    paths: Sequence[Path], cwd: Path, extra_secrets: Sequence[str] = ()
) -> list[Finding]:
    """Reads files by their original paths; only the name in the report is made relative."""
    findings: list[Finding] = []
    for path in paths:
        shown = _display(path, cwd)
        if is_secret_filename(path):
            findings.append(Finding(shown, 0, "secret-file-name"))
        if not is_scannable(path) or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for line, kind in scan_text(text, extra_secrets):
            findings.append(Finding(shown, line, kind))
    return findings


def read_stdin_paths() -> list[Path]:
    raw = sys.stdin.buffer.read()
    return [Path(part.decode("utf-8", "surrogateescape")) for part in raw.split(b"\0") if part]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan git-tracked files for secrets.")
    parser.add_argument("--check-file", type=Path, help="check a single file (scanner self-check)")
    args = parser.parse_args(argv)
    cwd = Path.cwd()
    key = known_key(cwd)
    secrets: tuple[str, ...] = (key,) if key else ()
    paths = [args.check_file] if args.check_file is not None else read_stdin_paths()
    findings = scan_paths(paths, cwd, secrets)
    if not findings:
        mode = "on" if key else "off"
        print(f"OK: secrets not found (exact key check: {mode})")
        return 0
    for finding in findings:
        where = finding.path if finding.line == 0 else f"{finding.path}:{finding.line}"
        print(f"SECRET {where}: {finding.kind}")
    print(f"FAILED: {len(findings)} finding(s)")
    return 1


if __name__ == "__main__":
    sys.exit(main())
