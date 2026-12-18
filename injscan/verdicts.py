"""Verdicts, exit codes and the aggregation rule. Architecture.md §7.

Fail-closed rule: `clean` is possible only when every stage fully succeeds.
"""

from collections.abc import Sequence
from enum import StrEnum


class Verdict(StrEnum):
    CONFIRMED = "confirmed"
    SUSPECTED = "suspected"
    CLEAN = "clean"
    INCONCLUSIVE = "inconclusive"


EXIT_USAGE_ERROR = 4

_EXIT_CODES: dict[Verdict, int] = {
    Verdict.CLEAN: 0,
    Verdict.SUSPECTED: 1,
    Verdict.CONFIRMED: 2,
    Verdict.INCONCLUSIVE: 3,
}


def exit_code(verdict: Verdict) -> int:
    return _EXIT_CODES[verdict]


def decide(*, confirmed: bool, incomplete: Sequence[str] = (), finding_count: int) -> Verdict:
    """Aggregates stage results.

    Priority: confirmed > inconclusive > suspected > clean.
    `incomplete` — reasons for incompleteness (stage errors, incomplete coverage).
    """
    if confirmed:
        return Verdict.CONFIRMED
    if incomplete:
        return Verdict.INCONCLUSIVE
    return Verdict.SUSPECTED if finding_count > 0 else Verdict.CLEAN
