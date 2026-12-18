"""Audit log in JSONL. Architecture.md §9.

Audit rule: input content, prompts and model responses are never recorded —
only sizes, counters, hashes and reasons. Every value is additionally sanitized:
secrets are masked, control characters are stripped (protection against log record
forgery). Secrets the log learned from the pipeline (the API key) are masked too:
their value may not match any pattern.
"""

import json
import os
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from injscan.redact import scrub

FILE_MODE = 0o600
DIR_MODE = 0o700


class AuditLog:
    """Appends the events of one run to `audit-<run_id>.jsonl`."""

    def __init__(self, audit_dir: str, run_id: str, *, secrets: Sequence[str] = ()) -> None:
        self._run_id = run_id
        self._secrets = tuple(secret for secret in secrets if secret)
        directory = Path(audit_dir)
        directory.mkdir(parents=True, exist_ok=True, mode=DIR_MODE)
        self._path = directory / f"audit-{run_id}.jsonl"
        # O_NOFOLLOW: a symbolic link named as the log will not redirect writes.
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self._path, flags, FILE_MODE)
        self._file = os.fdopen(fd, "a", encoding="utf-8")

    @property
    def path(self) -> str:
        return str(self._path)

    def emit(self, event: str, **fields: Any) -> None:
        record: dict[str, Any] = {"ts": _utc_now(), "run_id": self._run_id, "event": event}
        for key, value in fields.items():
            record[key] = _scrub_value(value, self._secrets)
        self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _scrub_value(value: Any, secrets: Sequence[str] = ()) -> Any:
    if isinstance(value, str):
        return scrub(value, secrets)
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _scrub_value(item, secrets) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item, secrets) for item in value]
    return scrub(str(value), secrets)
