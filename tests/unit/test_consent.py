"""P3-2: consent for fetching a URL (criteria P3-2 (1)-(4))."""

import unittest
from unittest import mock

from injscan.errors import PolicyDenied
from injscan.policy.consent import CHECK, check_consent

URL = "https://example.com/page?token=FAKE-signature-0001"
OTHER = "https://example.com/other"


class ConsentTest(unittest.TestCase):
    def test_without_flag_and_without_terminal_the_url_is_refused(self) -> None:
        # Criterion P3-2 (1).
        with self.assertRaises(PolicyDenied) as caught:
            check_consent(URL)
        self.assertEqual(caught.exception.check, CHECK)
        self.assertIn("--allow-url", caught.exception.reason)

    def test_flag_with_another_url_is_refused_without_asking(self) -> None:
        # Criterion P3-2 (2): a mismatched flag grants no consent and does not ask again.
        ask = mock.Mock(return_value="y")
        for allowed in (OTHER, "", URL + "/", URL.upper(), "https://example.com/page"):
            with self.subTest(allowed=allowed), self.assertRaises(PolicyDenied) as caught:
                check_consent(URL, allowed=allowed, ask=ask)
            self.assertEqual(caught.exception.check, CHECK)
        ask.assert_not_called()

    def test_flag_with_the_same_url_allows_the_fetch(self) -> None:
        # Criterion P3-2 (3).
        ask = mock.Mock(return_value="n")  # no terminal needed when the flag matches
        check_consent(URL, allowed=URL, ask=ask)
        ask.assert_not_called()
        check_consent(URL, allowed=URL)

    def test_in_a_terminal_only_y_allows_the_fetch(self) -> None:
        # Criterion P3-2 (4).
        for answer in ("y", "Y", " y ", "\ty\n"):
            with self.subTest(answer=answer):
                check_consent(URL, ask=mock.Mock(return_value=answer))
        for answer in ("", "n", "no", "yes", "\u0434\u0430", "y or n"):
            with self.subTest(answer=answer), self.assertRaises(PolicyDenied) as caught:
                check_consent(URL, ask=mock.Mock(return_value=answer))
            self.assertEqual(caught.exception.check, CHECK)

    def test_the_question_shows_the_exact_url(self) -> None:
        ask = mock.Mock(return_value="y")
        check_consent(URL, ask=ask)
        ask.assert_called_once_with(URL)

    def test_interrupted_question_is_not_treated_as_consent(self) -> None:
        # Ctrl-C in the terminal is neither consent nor a policy denial: the interrupt propagates.
        with self.assertRaises(KeyboardInterrupt):
            check_consent(URL, ask=mock.Mock(side_effect=KeyboardInterrupt))


if __name__ == "__main__":
    unittest.main()
