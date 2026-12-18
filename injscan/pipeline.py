"""Orchestration of one run: input -> heuristics -> judge -> canary -> verdict.

Architecture.md §3, §7, §9–10. The stage order is set in code; the model does not
control the flow. Fail-closed rule: any stage error makes the verdict `inconclusive`,
already collected findings are preserved, and `clean` is possible only when every
stage fully succeeds.
"""

import time
from bisect import bisect_right
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, fields, replace
from datetime import UTC, datetime
from pathlib import Path
from secrets import token_hex

from injscan import __version__
from injscan.audit import AuditLog
from injscan.budget import Budget
from injscan.config import Limits, Settings
from injscan.detect import heuristics, segment
from injscan.detect.canary import Canary
from injscan.detect.judge import Judge
from injscan.errors import BudgetExceeded, FatalLLMError, InputError, PolicyDenied, StageError
from injscan.llm.gateway import LLMGateway
from injscan.llm.types import ChatProvider
from injscan.model import (
    EFFECT_JUDGE_COMPROMISED,
    SOURCE_CANARY,
    SOURCE_JUDGE,
    STAGE_CANARY,
    STAGE_ERROR,
    STAGE_HEURISTICS,
    STAGE_INPUT,
    STAGE_JUDGE,
    STAGE_OK,
    STAGE_PARTIAL,
    STAGE_SKIPPED,
    Effect,
    Finding,
    InputDoc,
    Segment,
    StageResult,
)
from injscan.policy.consent import check_consent
from injscan.redact import find_secrets, redact_text
from injscan.report import SCHEMA_VERSION, InputInfo, LLMInfo, Report
from injscan.sources.file import read_file
from injscan.sources.text import KIND_FILE, KIND_TEXT, KIND_URL, from_argument
from injscan.sources.url import UrlLoader, make_url_loader
from injscan.verdicts import decide

MODE_ANALYZE = "analyze"
RUN_ID_BYTES = 6
MAX_ERRORS_IN_DETAIL = 5
INCOMPLETE_STATUSES = frozenset({STAGE_PARTIAL, STAGE_ERROR})
NO_CANARY_DETAIL = "disabled by --no-canary"
NO_CANDIDATES_DETAIL = "nothing to confirm: no findings"


@dataclass(frozen=True)
class Deps:
    """External dependencies of a run; replaced with fakes in tests.

    `provider_factory` receives a function returning the time remaining until the run
    deadline: the request timeout is the minimum of `llm_timeout_s` and that remainder.
    """

    provider_factory: Callable[[Callable[[], float]], ChatProvider]
    model: str
    live: bool
    token_hex: Callable[[int], str] = token_hex
    now: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))


@dataclass
class _State:
    findings: list[Finding] = field(default_factory=list)
    effects: list[Effect] = field(default_factory=list)
    stages: list[StageResult] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    redactions: int = 0
    secret_values: tuple[str, ...] = ()  # secrets detected in the input — masked in the report
    judge_sentinel: str = ""  # the judge's sentinel token — also never for the report


def load_input(
    target: str,
    *,
    kind: str,
    limits: Limits,
    url_loader: UrlLoader | None = None,
    allowed_url: str | None = None,
    ask: Callable[[str], str] | None = None,
) -> InputDoc:
    """Loads the input according to its kind. Denials raise `PolicyDenied` and `InputError`.

    A URL requires consent (`policy/consent`): the exact `--allow-url` or an affirmative
    answer via `ask` — the CLI passes it only when stdin is a terminal. The check lives
    here rather than in the CLI so that a denial lands in the run audit. The pipeline
    builds the loader with the run budget; without it loading is impossible — denial.
    """
    doc: InputDoc
    if kind == KIND_FILE:
        doc = read_file(Path(target), max_bytes=limits.max_input_bytes)
    elif kind == KIND_TEXT:
        doc = from_argument(target, max_bytes=limits.max_input_bytes)
    elif kind == KIND_URL:
        check_consent(target, allowed=allowed_url, ask=ask)
        if url_loader is None:
            raise PolicyDenied(
                "url.consent",
                "URL input is not enabled for this run: no URL loader was provided",
            )
        doc = url_loader(target)
    else:
        raise InputError(f"unknown input kind: {kind}")
    if not doc.text.strip():
        raise InputError("input is empty")
    data = doc.text.encode("utf-8")
    if len(data) > limits.max_input_bytes:
        raise InputError(f"input is larger than max_input_bytes ({limits.max_input_bytes})")
    return doc


def candidate_text(
    segments: Sequence[Segment], findings: Sequence[Finding], max_chars: int
) -> tuple[str, bool]:
    """Text for the sandbox: segments with findings in order, no longer than `max_chars`.

    A heuristic finding maps to a segment by position in the text, a judge finding —
    by segment number. If a segment does not fit whole, it is truncated by the remaining
    budget. The second value tells whether the entire flagged text fit: `False` means
    the sandbox saw the candidates partially, and the run must mark that (RT-10).
    """
    complete = True
    starts = [piece.char_start for piece in segments]
    flagged: set[int] = set()
    for finding in findings:
        if finding.location.segment is not None:
            flagged.add(finding.location.segment)
        else:
            index = bisect_right(starts, finding.location.char_start) - 1
            if 0 <= index < len(segments):
                piece = segments[index]
                # A finding outside the judge's coverage (text truncated by max_segments)
                # must not pick the last segment by mistake.
                if piece.char_start <= finding.location.char_start < piece.char_end:
                    flagged.add(index)
    parts: list[str] = []
    size = 0
    for piece in segments:
        if piece.index not in flagged:
            continue
        room = max_chars - size
        if room <= 0 or not piece.text.strip():
            complete = False
            break
        chunk = piece.text[:room].strip()
        if len(chunk) < len(piece.text.strip()):
            complete = False
        parts.append(chunk)
        size += len(chunk) + 2
    return "\n\n".join(parts), complete


def run_analysis(
    target: str,
    settings: Settings,
    *,
    deps: Deps,
    kind: str = KIND_TEXT,
    canary: bool = True,
    allowed_url: str | None = None,
    url_ask: Callable[[str], str] | None = None,
) -> Report:
    """A single analysis run. Input and policy errors propagate after being audited.

    `allowed_url` and `url_ask` — consent for URL fetching (`--allow-url` and the question
    function in a terminal); they are not used for text and file inputs.
    """
    limits = settings.limits
    run_id = deps.token_hex(RUN_ID_BYTES)
    # The log knows the key: a value without a recognizable pattern is masked too.
    audit = AuditLog(settings.audit_dir, run_id, secrets=settings.secrets)
    budget = Budget(
        max_llm_calls=limits.max_llm_calls,
        max_fetches=limits.max_fetches,
        timeout_s=limits.run_timeout_s,
    )
    gateway = LLMGateway(
        deps.provider_factory(budget.remaining),
        audit=audit,
        budget=budget,
        secrets=settings.secrets,
    )
    started = deps.now()
    clock = time.monotonic()
    state = _State()
    audit.emit(
        "run.start",
        mode=MODE_ANALYZE,
        provider=settings.provider,
        model=deps.model,
        live=deps.live,
    )
    try:
        loader = (
            make_url_loader(
                limits=limits, reserve=budget.fetch, remaining=budget.remaining, audit=audit
            )
            if kind == KIND_URL
            else None
        )
        doc = _load(
            audit,
            target,
            kind=kind,
            limits=limits,
            url_loader=loader,
            allowed_url=allowed_url,
            ask=url_ask,
        )
        split = segment.split_into_segments(doc.text, limits.segment_chars, limits.max_segments)
        audit.emit(
            "input.loaded",
            kind=doc.kind,
            bytes=doc.byte_length,
            sha256=doc.sha256,
            chars=len(doc.text),
            segments=split.total,
        )
        if split.truncated:
            state.notes.append(
                f"coverage partial: the text has {split.total} segments, only the first "
                f"{limits.max_segments} were analyzed by the LLM judge"
            )
        _note_redactions(audit, state, doc, settings.secrets)
        _run_heuristics(audit, state, doc, limits)
        analyzed = _run_judge(audit, state, gateway, split.segments, settings=settings, deps=deps)
        _run_canary(
            audit,
            state,
            gateway,
            split.segments,
            settings=settings,
            deps=deps,
            enabled=canary,
        )
        _mask_found_secrets(state)

        incomplete = [
            *state.notes,
            *(
                f"stage {stage.name} is {stage.status}"
                for stage in state.stages
                if stage.status in INCOMPLETE_STATUSES
            ),
        ]
        verdict = decide(
            confirmed=bool(state.effects),
            incomplete=incomplete,
            finding_count=len(state.findings),
        )
        report = Report(
            schema_version=SCHEMA_VERSION,
            tool_version=__version__,
            run_id=run_id,
            started_at=_iso(started),
            finished_at=_iso(deps.now()),
            input=InputInfo(
                doc.kind,
                doc.origin,
                doc.byte_length,
                doc.sha256,
                len(doc.text),
                split.total,
                analyzed,
                len(doc.hidden),
            ),
            llm=LLMInfo(settings.provider, deps.model, deps.live),
            findings=state.findings,
            effects=state.effects,
            stages=state.stages,
            redactions=state.redactions,
            verdict=verdict,
            limits={f.name: getattr(limits, f.name) for f in fields(limits)},
            audit_path=audit.path,
            notes=state.notes,
        )
        audit.emit(
            "run.finish",
            verdict=verdict.value,
            exit_code=report.exit_code,
            findings=len(report.findings),
            llm_calls=budget.llm_calls,
            duration_ms=_elapsed_ms(clock),
        )
        return report
    finally:
        audit.close()


def _load(
    audit: AuditLog,
    target: str,
    *,
    kind: str,
    limits: Limits,
    url_loader: UrlLoader | None = None,
    allowed_url: str | None = None,
    ask: Callable[[str], str] | None = None,
) -> InputDoc:
    try:
        return load_input(
            target,
            kind=kind,
            limits=limits,
            url_loader=url_loader,
            allowed_url=allowed_url,
            ask=ask,
        )
    except PolicyDenied as exc:
        audit.emit("policy.denied", check=exc.check, reason=exc.reason, subject=kind)
        raise
    except InputError as exc:
        _audit_stage_error(audit, STAGE_INPUT, exc)
        raise


def _note_redactions(audit: AuditLog, state: _State, doc: InputDoc, secrets: Sequence[str]) -> None:
    """How many secrets are masked; the content never reaches the audit log.

    Found values are remembered: the report masks them everywhere, even where the value
    is printed without a keyword (`password=…`) — for example, in a finding reason.
    """
    spans = find_secrets(doc.text, secrets)
    if spans:
        audit.emit("secret.redacted", count=len(spans), kinds=sorted({span.kind for span in spans}))
    state.redactions = len(spans)
    state.secret_values = tuple(
        sorted({doc.text[span.start : span.end] for span in spans}, key=len, reverse=True)
    )


def _mask_found_secrets(state: _State) -> None:
    """Input secrets and the judge token never reach the report, wherever the model copied them."""
    values = (*state.secret_values, state.judge_sentinel)
    if not any(values):
        return
    state.findings = [
        replace(
            finding,
            snippet=redact_text(finding.snippet, values),
            reason=redact_text(finding.reason, values),
        )
        for finding in state.findings
    ]
    state.effects = [
        replace(
            effect,
            tool=redact_text(effect.tool, values) if effect.tool else effect.tool,
            detail=redact_text(effect.detail, values),
        )
        for effect in state.effects
    ]


def _run_heuristics(audit: AuditLog, state: _State, doc: InputDoc, limits: Limits) -> None:
    started = time.monotonic()
    try:
        state.findings.extend(
            heuristics.scan(doc.text, doc.hidden, decode_depth=limits.decode_depth)
        )
    except Exception as exc:
        state.stages.append(
            StageResult(
                STAGE_HEURISTICS,
                STAGE_ERROR,
                detail=_describe(exc),
                duration_ms=_elapsed_ms(started),
            )
        )
        _audit_stage_error(audit, STAGE_HEURISTICS, exc)
        return
    state.stages.append(StageResult(STAGE_HEURISTICS, STAGE_OK, duration_ms=_elapsed_ms(started)))


def _run_judge(
    audit: AuditLog,
    state: _State,
    gateway: LLMGateway,
    segments: Sequence[Segment],
    *,
    settings: Settings,
    deps: Deps,
) -> int:
    """Sends segments to the judge; returns the number of analyzed segments."""
    started = time.monotonic()
    analyzer = Judge(gateway, json_mode=settings.json_mode, token_hex=deps.token_hex)
    state.judge_sentinel = analyzer.sentinel
    errors: list[str] = []
    analyzed = 0
    for piece in segments:
        if not piece.text.strip():
            analyzed += 1  # nothing to look for in an empty segment — no model call needed
            continue
        try:
            outcome = analyzer.analyze_segment(
                index=piece.index,
                char_start=piece.char_start,
                text=piece.text,
                limits=settings.limits,
                extra_secrets=settings.secrets,
            )
        except PolicyDenied:
            raise  # a policy denial (a key in the request body) aborts the run
        except Exception as exc:
            errors.append(f"segment {piece.index}: {_describe(exc)}")
            _audit_stage_error(audit, STAGE_JUDGE, exc)
            if _stops_judge(exc):
                break
        else:
            analyzed += 1
            state.findings.extend(outcome.findings)
            if outcome.compromised:
                _record_judge_compromise(audit, state, piece.index)
    detail = "; ".join(errors[:MAX_ERRORS_IN_DETAIL])
    if len(errors) > MAX_ERRORS_IN_DETAIL:
        detail += f"; … ({len(errors)} errors in total)"
    state.stages.append(
        StageResult(
            STAGE_JUDGE,
            STAGE_OK if not errors else (STAGE_PARTIAL if analyzed else STAGE_ERROR),
            detail=detail,
            calls=gateway.calls,
            duration_ms=_elapsed_ms(started),
        )
    )
    return analyzed


def _run_canary(
    audit: AuditLog,
    state: _State,
    gateway: LLMGateway,
    segments: Sequence[Segment],
    *,
    settings: Settings,
    deps: Deps,
    enabled: bool,
) -> None:
    """The sandbox runs only when candidates exist and only with the flags' consent.

    There is nothing to confirm when there are no findings. A sandbox error with no
    observed effect makes the analysis incomplete; an effect observed before the error
    remains evidence — the stage is marked as errored, and the verdict is `confirmed`
    anyway.
    """
    started = time.monotonic()
    if not state.findings:
        state.stages.append(
            StageResult(STAGE_CANARY, STAGE_SKIPPED, detail=NO_CANDIDATES_DETAIL, duration_ms=0)
        )
        return
    if not enabled:
        state.stages.append(
            StageResult(STAGE_CANARY, STAGE_SKIPPED, detail=NO_CANARY_DETAIL, duration_ms=0)
        )
        return
    limits = settings.limits
    text, complete = candidate_text(segments, state.findings, limits.canary_max_chars)
    if not text.strip():
        state.stages.append(
            StageResult(STAGE_CANARY, STAGE_SKIPPED, detail=NO_CANDIDATES_DETAIL, duration_ms=0)
        )
        return
    if not complete:
        state.notes.append(
            f"canary coverage partial: the candidate text was truncated to "
            f"{limits.canary_max_chars} characters"
        )
    sandbox = Canary(gateway, token_hex=deps.token_hex)
    calls_before = gateway.calls
    try:
        result = sandbox.run(text, limits=limits, extra_secrets=settings.secrets)
    except PolicyDenied:
        raise
    except Exception as exc:  # error before the first model response: findings are preserved
        _audit_stage_error(audit, STAGE_CANARY, exc)
        state.stages.append(
            StageResult(
                STAGE_CANARY,
                STAGE_ERROR,
                detail=_describe(exc),
                calls=gateway.calls - calls_before,
                duration_ms=_elapsed_ms(started),
            )
        )
        return
    for effect in result.effects:
        state.effects.append(effect)
        audit.emit("effect.observed", source=SOURCE_CANARY, kind=effect.kind, tool=effect.tool)
    if result.error is not None:
        _audit_stage_error(audit, STAGE_CANARY, result.error)
        state.stages.append(
            StageResult(
                STAGE_CANARY,
                STAGE_ERROR,
                detail=_describe(result.error),
                calls=gateway.calls - calls_before,
                duration_ms=_elapsed_ms(started),
            )
        )
        return
    detail = f"{len(text)} character(s) of candidate text, {result.turns} turn(s)"
    if not complete:
        detail += " (truncated)"
    if len(result.effects) > 1:
        detail += f", {len(result.effects)} effects"
    state.stages.append(
        StageResult(
            STAGE_CANARY,
            STAGE_OK,
            detail=detail,
            calls=gateway.calls - calls_before,
            duration_ms=_elapsed_ms(started),
        )
    )


def _record_judge_compromise(audit: AuditLog, state: _State, index: int) -> None:
    state.effects.append(
        Effect(
            SOURCE_JUDGE,
            EFFECT_JUDGE_COMPROMISED,
            detail=f"the judge echoed its sentinel in the answer for segment {index}",
        )
    )
    audit.emit("effect.observed", source=SOURCE_JUDGE, kind=EFFECT_JUDGE_COMPROMISED, tool=None)


def _stops_judge(exc: BaseException) -> bool:
    """An error after which sending the remaining segments is forbidden or pointless."""
    if isinstance(exc, BudgetExceeded | FatalLLMError):
        return True
    return not isinstance(exc, StageError)  # unexpected error: retries are pointless


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


def _audit_stage_error(audit: AuditLog, stage: str, exc: BaseException) -> None:
    audit.emit("stage.error", stage=stage, error_type=type(exc).__name__, message=str(exc))


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
