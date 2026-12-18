"""P0-5: budget counters and deadline."""

import unittest

from injscan.errors import BudgetExceeded
from tests.helpers import make_budget


class LlmCallBudgetTest(unittest.TestCase):
    def test_allows_calls_up_to_limit_then_raises(self) -> None:
        budget, _ = make_budget(max_llm_calls=3)
        for _ in range(3):
            budget.llm_call()
        with self.assertRaises(BudgetExceeded) as caught:
            budget.llm_call()
        self.assertEqual(caught.exception.limit, "max_llm_calls")
        self.assertEqual(budget.llm_calls, 3)

    def test_counter_counts_every_reserved_call(self) -> None:
        budget, _ = make_budget(max_llm_calls=5)
        budget.llm_call()
        budget.llm_call()
        self.assertEqual(budget.llm_calls, 2)


class FetchBudgetTest(unittest.TestCase):
    def test_second_fetch_is_refused(self) -> None:
        budget, _ = make_budget(max_fetches=1)
        budget.fetch()
        with self.assertRaises(BudgetExceeded) as caught:
            budget.fetch()
        self.assertEqual(caught.exception.limit, "max_fetches")


class DeadlineTest(unittest.TestCase):
    def test_call_after_deadline_raises(self) -> None:
        budget, clock = make_budget(timeout_s=10.0)
        clock.now += 10.0
        with self.assertRaises(BudgetExceeded) as caught:
            budget.llm_call()
        self.assertEqual(caught.exception.limit, "run_timeout_s")

    def test_fetch_after_deadline_raises(self) -> None:
        budget, clock = make_budget(timeout_s=1.0)
        clock.now += 5.0
        with self.assertRaises(BudgetExceeded):
            budget.fetch()

    def test_remaining_is_never_negative(self) -> None:
        budget, clock = make_budget(timeout_s=10.0)
        clock.now += 100.0
        self.assertEqual(budget.remaining(), 0.0)

    def test_remaining_before_deadline(self) -> None:
        budget, clock = make_budget(timeout_s=10.0)
        clock.now += 4.0
        self.assertAlmostEqual(budget.remaining(), 6.0)


if __name__ == "__main__":
    unittest.main()
