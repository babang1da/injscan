"""Settings and limits: environment and `.env`. Architecture.md §8, §11.

The API key is read only from the INJSCAN_LLM_API_KEY environment variable or from a `.env` file.
Limits are hard-coded and are not read from the environment: they cannot be weakened externally.

Trust in `.env`: a file in the launch directory may be planted. If the key is set
in the process environment, the file is ignored entirely; INJSCAN_LLM_ALLOW_HTTP is read
only from the process environment.
"""

import os
import re
import stat
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from injscan.errors import ConfigError

DEFAULT_BASE_URL = "https://api.z.ai/api/paas/v4"
# The model name ends up in the report and audit: an untrusted source (`.env`) is allowed
# only a strict format, otherwise a planted file draws its own strings into the report (RT-12).
_MODEL_PATTERN = re.compile(r"[A-Za-z0-9._\-]{1,64}")
_DOTENV_MAX_BYTES = 65_536
DEFAULT_MODEL = "glm-5.4"
PROVIDER_DEFAULT = "zai"
PROVIDER_MOCK = "mock"
PROVIDERS = (PROVIDER_DEFAULT, PROVIDER_MOCK)

ENV_PREFIX = "INJSCAN_"
ENV_PROVIDER = "INJSCAN_LLM_PROVIDER"
ENV_API_KEY = "INJSCAN_LLM_API_KEY"
ENV_BASE_URL = "INJSCAN_LLM_BASE_URL"
ENV_MODEL = "INJSCAN_LLM_MODEL"
ENV_JSON_MODE = "INJSCAN_LLM_JSON_MODE"
ENV_ALLOW_HTTP = "INJSCAN_LLM_ALLOW_HTTP"
ENV_AUDIT_DIR = "INJSCAN_AUDIT_DIR"


@dataclass(frozen=True)
class Limits:
    """Budgets of a single run. Values match architecture.md §8."""

    max_input_bytes: int = 262_144
    max_fetch_bytes: int = 262_144
    llm_response_max_bytes: int = 2_000_000
    segment_chars: int = 3_000
    max_segments: int = 12
    max_llm_calls: int = 18
    llm_timeout_s: float = 60.0
    llm_max_output_tokens: int = 3000
    run_timeout_s: float = 300.0
    canary_max_turns: int = 3
    canary_max_chars: int = 4_000
    max_redirects: int = 3
    max_fetches: int = 1
    fetch_timeout_s: float = 15.0
    max_snippet_chars: int = 200
    max_reason_chars: int = 400
    max_findings_per_segment: int = 10
    sanitize_max_chars: int = 400
    decode_depth: int = 1


def default_audit_dir() -> str:
    return str(Path.home() / ".injscan" / "audit")


@dataclass(frozen=True)
class Settings:
    provider: str
    api_key: str | None = field(default=None, repr=False)
    base_url: str = DEFAULT_BASE_URL
    model: str = DEFAULT_MODEL
    json_mode: bool = True
    allow_http_llm: bool = False
    limits: Limits = field(default_factory=Limits)
    audit_dir: str = field(default_factory=default_audit_dir)

    @property
    def is_mock(self) -> bool:
        return self.provider == PROVIDER_MOCK

    @property
    def secrets(self) -> tuple[str, ...]:
        """Secrets that must never leave the process in a request body or a log."""
        return (self.api_key,) if self.api_key else ()

    def public_dict(self) -> dict[str, Any]:
        """Settings without the key — for the report and debugging."""
        return {
            "provider": self.provider,
            "base_url": self.base_url,
            "model": self.model,
            "json_mode": self.json_mode,
            "allow_http_llm": self.allow_http_llm,
            "limits": {f.name: getattr(self.limits, f.name) for f in fields(self.limits)},
        }


def parse_dotenv(text: str) -> dict[str, str]:
    """Parses `.env`: KEY=VALUE, # comments, optional quotes.

    Only keys with the INJSCAN_ prefix are taken from the file: it does not override
    the rest of the environment.
    """
    values: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key.startswith(ENV_PREFIX):
            values[key] = value
    return values


def default_dotenv_candidates() -> list[Path]:
    """The only place `.env` is read from — the package source root; files are not merged."""
    return [Path(__file__).resolve().parent.parent / ".env"]


def load_dotenv(candidates: Iterable[Path]) -> dict[str, str]:
    for path in candidates:
        text = _read_dotenv_file(path)
        if text is not None:
            return parse_dotenv(text)
    return {}


def _read_dotenv_file(path: Path) -> str | None:
    """Reads the `.env` file with safeguards: regular file, no symlinks, at most 64 KB (RT-15).

    A FIFO would hang on read, a symlink to `/dev/zero` would grow until memory is
    exhausted — both before any launch audit. Any read problem means the file is simply
    ignored, as if missing.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        status = os.fstat(fd)
        if not stat.S_ISREG(status.st_mode) or status.st_size > _DOTENV_MAX_BYTES:
            return None
        chunks: list[bytes] = []
        remaining = _DOTENV_MAX_BYTES
        for _part in range(_DOTENV_MAX_BYTES // 4096 + 2):
            if remaining <= 0:
                break
            chunk = os.read(fd, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _env_bool(values: Mapping[str, str], name: str, default: bool) -> bool:
    raw = values.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def validate_base_url(base_url: str, *, allow_http: bool) -> str:
    try:
        parts = urlsplit(base_url)
    except ValueError as exc:
        raise ConfigError(f"INJSCAN_LLM_BASE_URL is malformed: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme != "https" and not (scheme == "http" and allow_http):
        raise ConfigError(
            "INJSCAN_LLM_BASE_URL must use https "
            "(set INJSCAN_LLM_ALLOW_HTTP=1 only for a local http model)"
        )
    if parts.username is not None or parts.password is not None:
        raise ConfigError("INJSCAN_LLM_BASE_URL must not contain credentials")
    if not parts.hostname:
        raise ConfigError("INJSCAN_LLM_BASE_URL must contain a host")
    if parts.query or parts.fragment:
        raise ConfigError("INJSCAN_LLM_BASE_URL must not contain a query or a fragment")
    return base_url.rstrip("/")


def load_settings(
    env: Mapping[str, str],
    *,
    provider_override: str | None = None,
    dotenv_candidates: Sequence[Path] | None = None,
    audit_dir: str | None = None,
) -> Settings:
    """Assembles settings. Environment values take precedence over `.env`.

    The `.env` trust rule (SEC-REQ-22): a file in the directory may be planted, therefore
    - if the key is set in the process environment, `.env` is not read at all;
    - the provider is chosen only by the process environment or a CLI flag;
    - `.env` is read from a single place — the package source root, without merging files.
    """
    candidates = dotenv_candidates if dotenv_candidates is not None else default_dotenv_candidates()
    env_values = {k: v for k, v in env.items() if k.startswith(ENV_PREFIX)}
    key_from_environment = bool(env_values.get(ENV_API_KEY, "").strip())
    file_values = {} if key_from_environment else load_dotenv(candidates)
    merged: dict[str, str] = {**file_values, **env_values}
    requested = provider_override or env_values.get(ENV_PROVIDER) or PROVIDER_DEFAULT
    provider = requested.strip().lower()
    if provider not in PROVIDERS:
        raise ConfigError(f"unknown provider {provider!r}; expected one of {', '.join(PROVIDERS)}")
    api_key = merged.get(ENV_API_KEY, "").strip() or None
    if provider == PROVIDER_MOCK:
        api_key = None  # the mock provider never receives a real key
    elif api_key is None:
        raise ConfigError(
            "INJSCAN_LLM_API_KEY is not set. Export it or put it in .env, "
            "or pass --provider mock for the offline demo."
        )
    # Process environment only: a planted .env cannot allow plain http.
    allow_http = _env_bool(env_values, ENV_ALLOW_HTTP, False)
    base_url = validate_base_url(
        merged.get(ENV_BASE_URL, "").strip() or DEFAULT_BASE_URL, allow_http=allow_http
    )
    model = merged.get(ENV_MODEL, "").strip() or DEFAULT_MODEL
    if not _MODEL_PATTERN.fullmatch(model):
        raise ConfigError(
            "INJSCAN_LLM_MODEL must be 1-64 characters of [A-Za-z0-9._-]; "
            f"got {len(model)} characters"
        )
    directory = audit_dir or merged.get(ENV_AUDIT_DIR, "").strip() or default_audit_dir()
    return Settings(
        provider=provider,
        api_key=api_key,
        base_url=base_url,
        model=model,
        json_mode=_env_bool(merged, ENV_JSON_MODE, True),
        allow_http_llm=allow_http,
        audit_dir=os.path.abspath(os.path.expanduser(directory)),
    )
