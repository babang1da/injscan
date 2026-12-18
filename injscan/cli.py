"""CLI: arguments, consent, exit codes, offline demo. Architecture.md §2, §10.

Exit codes: 0 clean, 1 suspected, 2 confirmed, 3 inconclusive, 4 launch error
(usage, settings, policy denial, input not obtained, internal error). Any failure
that produced no verdict returns 4: code 1 would mean "suspected".
"""

import argparse
import json
import os
import sys
import traceback
from collections.abc import Callable, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, NoReturn, TextIO

from injscan import __version__
from injscan.config import PROVIDER_MOCK, Settings, load_settings
from injscan.detect import heuristics
from injscan.errors import ConfigError, InputError, PolicyDenied
from injscan.llm import build_provider
from injscan.llm.types import ChatProvider
from injscan.pipeline import Deps, run_analysis
from injscan.redact import safe_text, scrub
from injscan.report import DEMO_BANNER, render_json, render_text
from injscan.sources.text import KIND_FILE, KIND_URL, detect_kind
from injscan.verdicts import EXIT_USAGE_ERROR, Verdict

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
MANIFEST_NAME = "manifest.json"
MOCK_MODEL = "mock-simulator"
EXIT_INTERRUPTED = 130
_DEBUG_ENV = "INJSCAN_DEBUG"
CONSENT_PROMPT = "Allow this request? [y/N] "


class _UsageError(Exception):
    """Argument parsing error: exit code 4 instead of argparse's 2."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise _UsageError(message)


@dataclass(frozen=True)
class _Example:
    file: str
    verdict: Verdict


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(prog="injscan", description="Detect prompt injections in untrusted text.")
    parser.add_argument("--version", action="version", version=f"injscan {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="{analyze,demo}")
    analyze = commands.add_parser("analyze", help="analyze a text, a file or a URL")
    analyze.add_argument(
        "target", metavar="INPUT", help="text, an existing file path, or an http(s) URL"
    )
    analyze.add_argument("--json", action="store_true", help="print the report as JSON")
    analyze.add_argument(
        "--provider",
        choices=(PROVIDER_MOCK,),
        default=None,
        help="use the offline mock provider (no key, no network)",
    )
    analyze.add_argument(
        "--no-canary",
        action="store_true",
        help="skip the canary sandbox: the verdict is then at most suspected",
    )
    analyze.add_argument(
        "--audit-dir",
        metavar="DIR",
        default=None,
        help="directory for audit logs (default: ~/.injscan/audit)",
    )
    analyze.add_argument(
        "--allow-url", metavar="URL", default=None, help="consent to fetching exactly this URL"
    )
    demo = commands.add_parser(
        "demo", help="offline self-check on the bundled examples (mock provider)"
    )
    demo.add_argument("--json", action="store_true", help="print the demo reports as JSON")
    demo.add_argument("--audit-dir", metavar="DIR", default=None)
    return parser


def _use_utf8_stdio() -> None:
    """The report is always printed as UTF-8.

    In a non-UTF-8 locale stdout may end up ASCII; then a dash or a non-Latin character
    in the report would raise UnicodeEncodeError with code 1 — that is, as the verdict
    "suspected".
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            # A stream that cannot be reconfigured (e.g. replaced in tests) stays as is.
            with suppress(ValueError, OSError):
                reconfigure(encoding="utf-8", errors="backslashreplace")


def main(argv: Sequence[str] | None = None) -> int:
    _use_utf8_stdio()
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except _UsageError as exc:
        print(f"injscan: {exc}", file=sys.stderr)
        parser.print_usage(sys.stderr)
        return EXIT_USAGE_ERROR
    except SystemExit as exc:  # --version
        return int(exc.code or 0)
    if args.command is None:
        parser.print_usage(sys.stderr)
        print("injscan: choose a command: analyze or demo", file=sys.stderr)
        return EXIT_USAGE_ERROR
    secrets: tuple[str, ...] = ()
    try:
        forced = PROVIDER_MOCK if args.command == "demo" else args.provider
        settings = load_settings(os.environ, provider_override=forced, audit_dir=args.audit_dir)
        secrets = settings.secrets
        if args.command == "demo":
            return run_demo(settings, json_output=args.json)
        return _analyze(settings, args)
    except (ConfigError, PolicyDenied, InputError) as exc:
        return _fail(str(exc), secrets)
    except KeyboardInterrupt:
        print("injscan: interrupted", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        # An internal error must not look like a verdict: code 1 would mean "suspected".
        if os.environ.get(_DEBUG_ENV):
            traceback.print_exc()
        return _fail(f"internal error ({type(exc).__name__}): {exc}", secrets)


def _fail(message: str, secrets: Sequence[str]) -> int:
    print(f"injscan: {scrub(message, secrets)}", file=sys.stderr)
    return EXIT_USAGE_ERROR


def _analyze(settings: Settings, args: argparse.Namespace) -> int:
    kind = detect_kind(args.target)
    # Consent is checked by the pipeline — a denial lands in the audit log. The question
    # is asked only in a terminal; otherwise consent is only via the `--allow-url` flag.
    report = run_analysis(
        args.target,
        settings,
        deps=build_deps(settings),
        kind=kind,
        canary=not args.no_canary,
        allowed_url=args.allow_url,
        url_ask=_confirm_url if kind == KIND_URL and sys.stdin.isatty() else None,
    )
    rendered = (
        render_json(report, settings.secrets)
        if args.json
        else render_text(report, settings.secrets)
    )
    print(rendered)
    return report.exit_code


def _confirm_url(url: str) -> str:
    """Shows the exact request in full and returns the user's answer (Human-in-the-Loop).

    The URL is printed in full (sanitized, no length limit): the operator must see
    exactly what they confirm — SEC-07, R-5. The question goes to stderr and `input()`
    is called without a prompt: stdout stays clean for the report, including JSON.
    End of input (Ctrl-D) is an explicit denial, not an internal error.
    """
    print("injscan is about to send one request to an untrusted address:", file=sys.stderr)
    print(f"  GET {safe_text(url, 100_000)}", file=sys.stderr)
    print(
        "  Nothing else is sent: no cookies, no credentials. At most 3 redirects, "
        "each one to a public address only; the response is read as data, never executed.",
        file=sys.stderr,
    )
    print(f"  {CONSENT_PROMPT}", end="", file=sys.stderr)
    try:
        return input()
    except EOFError as exc:
        raise PolicyDenied("url.consent", "no confirmation received: input ended") from exc


def build_deps(settings: Settings) -> Deps:
    """Provider, timeout and the live flag — from settings. The key goes only to the provider."""
    limits = settings.limits

    def provider_factory(remaining: Callable[[], float]) -> ChatProvider:
        return build_provider(
            settings.provider,
            timeout_fn=lambda: min(limits.llm_timeout_s, remaining()),
            scan=heuristics.scan_hits,
            base_url=settings.base_url,
            api_key=settings.api_key,
            model=settings.model,
            allow_http=settings.allow_http_llm,
            max_response_bytes=limits.llm_response_max_bytes,
        )

    mock = settings.is_mock
    return Deps(
        provider_factory=provider_factory,
        model=MOCK_MODEL if mock else settings.model,
        live=not mock,
    )


def load_manifest(path: Path) -> list[_Example]:
    """Expected verdicts of the offline demo; an input file, so it is validated."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InputError(f"cannot read the demo manifest {path}: {exc}") from exc
    if not isinstance(raw, list):
        raise InputError("the demo manifest must be a JSON list")
    examples: list[_Example] = []
    for item in raw:
        if (
            not isinstance(item, dict)
            or set(item) != {"file", "verdict"}
            or not all(isinstance(value, str) for value in item.values())
        ):
            raise InputError('each demo manifest entry must be {"file": ..., "verdict": ...}')
        try:
            verdict = Verdict(item["verdict"])
        except ValueError as exc:
            raise InputError(f"unknown verdict {item['verdict']!r} in the demo manifest") from exc
        examples.append(_Example(item["file"], verdict))
    return examples


def run_demo(
    settings: Settings,
    *,
    json_output: bool,
    examples_dir: Path = EXAMPLES_DIR,
    out: TextIO | None = None,
) -> int:
    """Runs the examples from `examples/` through the mock and checks verdicts against the manifest.

    The demo always runs on the mock: no real key reaches it and no network is needed.
    """
    stream = sys.stdout if out is None else out
    settings = replace(settings, provider=PROVIDER_MOCK, api_key=None)
    manifest = load_manifest(examples_dir / MANIFEST_NAME)
    results = [
        (
            example,
            run_analysis(
                str(examples_dir / example.file),
                settings,
                deps=build_deps(settings),
                kind=KIND_FILE,
            ),
        )
        for example in manifest
    ]
    mismatches = [
        (example, report) for example, report in results if report.verdict != example.verdict
    ]
    matched = len(results) - len(mismatches)
    if json_output:
        payload: dict[str, Any] = {
            "demo": True,
            "note": DEMO_BANNER,
            "examples_dir": str(examples_dir),
            "matched": matched,
            "mismatched": len(mismatches),
            "results": [report.to_dict() for _, report in results],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2), file=stream)
        return 1 if mismatches else 0
    print(
        f"injscan {__version__} — offline demo ({len(results)} example(s), provider: mock)",
        file=stream,
    )
    print(file=stream)
    print(f"!!! {DEMO_BANNER} !!!", file=stream)
    print(file=stream)
    for example, report in results:
        status = "OK" if report.verdict == example.verdict else "MISMATCH"
        categories = ", ".join(sorted({f.category for f in report.findings})) or "no findings"
        print(
            f"{example.file}\n  expected {example.verdict.value} · got {report.verdict.value}"
            f" · {status} · {categories} · exit code {report.exit_code}",
            file=stream,
        )
    print(file=stream)
    if mismatches:
        print(
            "Demo MISMATCH: expected verdicts from examples/manifest.json were not reproduced "
            "(exit code 1)",
            file=stream,
        )
        return 1
    print(
        f"Demo OK: {matched} of {len(results)} verdicts match examples/manifest.json (exit code 0)",
        file=stream,
    )
    return 0
