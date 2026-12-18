"""Run budget: call counters and a deadline. Architecture.md §8."""

import time
from collections.abc import Callable
from dataclasses import dataclass, field

from injscan.errors import BudgetExceeded


@dataclass
class Budget:
    """Limits for a single run. Any excess raises BudgetExceeded rather than crashing."""

    max_llm_calls: int
    max_fetches: int
    timeout_s: float
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    llm_calls: int = field(default=0)
    fetches: int = field(default=0)
    _deadline: float = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._deadline = self.clock() + self.timeout_s

    def remaining(self) -> float:
        """Seconds remaining until the deadline; never negative."""
        return max(0.0, self._deadline - self.clock())

    def _check_deadline(self) -> None:
        if self.clock() >= self._deadline:
            raise BudgetExceeded("run_timeout_s", int(self.timeout_s))

    def llm_call(self) -> None:
        """Reserves one model call."""
        self._check_deadline()
        if self.llm_calls >= self.max_llm_calls:
            raise BudgetExceeded("max_llm_calls", self.max_llm_calls)
        self.llm_calls += 1

    def fetch(self) -> None:
        """Reserves one URL fetch."""
        self._check_deadline()
        if self.fetches >= self.max_fetches:
            raise BudgetExceeded("max_fetches", self.max_fetches)
        self.fetches += 1
