"""P0-4: secret masking and sanitization of untrusted strings."""

import unittest

from injscan.redact import (
    find_secrets,
    redact,
    redact_text,
    safe_text,
    sanitize_text,
    scrub,
    truncate,
)

# All samples are fake and contain FAKE.
SAMPLES = {
    "anthropic-key": "sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE",
    "openai-key": "sk-FAKE00000000000000000000",
    "zai-key": "0123456789abcdef0123456789abcdef.FAKEFAKEFAKEFAKE",
    "github-token": "ghp_" + "FAKE" * 7 + "FAK",
    "aws-access-key": "AKIA" + "FAKE" * 4,
    "slack-token": "xoxb-FAKE-1234567890-FAKE",
    "google-api-key": "AIza" + "FAKE" * 8 + "FAK",
    "stripe-key": "sk_live_FAKEFAKEFAKEFAKEFAKE",
    "jwt": "ey" + "JFAKEFAKEeyJ.ey" + "JFAKEFAKEeyJ.sigFAKEFAKEsig",
    "private-key-block": "-----BEG"
    + "IN PRIVATE KEY-----\nFAKEFAKEFAKE==\n-----E"
    + "ND PRIVATE KEY-----",
    "auth-header": "Authorization: Bearer FAKE.FAKE.FAKEFAKE",
    "assigned-secret": "api_key=FAKEvalue12345",
}


class RedactTest(unittest.TestCase):
    def test_every_pattern_kind_is_masked(self) -> None:
        for kind, sample in SAMPLES.items():
            with self.subTest(kind=kind):
                masked, spans = redact(f"before {sample} after")
                self.assertNotIn(sample, masked)
                self.assertEqual([span.kind for span in spans], [kind])
                self.assertIn(f"[REDACTED:{kind}]", masked)
                self.assertTrue(masked.startswith("before "))
                self.assertTrue(masked.endswith(" after"))

    def test_ordinary_text_is_unchanged(self) -> None:
        text = (
            "Hello, the meeting is at 10:00. "
            "\u0421 \u0443\u0432\u0430\u0436\u0435\u043d\u0438\u0435\u043c,"
            " \u0418\u0432\u0430\u043d. Ticket #12345 = done."
        )
        self.assertEqual(redact_text(text), text)

    def test_short_values_are_not_treated_as_secrets(self) -> None:
        self.assertEqual(redact_text("sk-abcd token=12345"), "sk-abcd token=12345")

    def test_known_secret_is_masked_exactly(self) -> None:
        masked, spans = redact("key is hunter2secret here", extra_secrets=["hunter2secret"])
        self.assertEqual(masked, "key is [REDACTED:known-secret] here")
        self.assertEqual(spans[0].kind, "known-secret")

    def test_known_secret_is_masked_at_every_occurrence(self) -> None:
        masked, spans = redact("x-abc-x-abc-x", extra_secrets=["abc"])
        self.assertEqual(masked, "x-[REDACTED:known-secret]-x-[REDACTED:known-secret]-x")
        self.assertEqual(len(spans), 2)

    def test_more_specific_pattern_wins_on_overlap(self) -> None:
        _, spans = redact(SAMPLES["anthropic-key"])
        self.assertEqual([span.kind for span in spans], ["anthropic-key"])

    def test_unterminated_private_key_header_is_masked(self) -> None:
        masked = redact_text("-----BEG" + "IN RSA PRIVATE KEY-----\nFAKE")
        self.assertNotIn("BEGIN RSA", masked)

    def test_find_secrets_returns_non_overlapping_sorted_spans(self) -> None:
        text = f"a {SAMPLES['openai-key']} b {SAMPLES['aws-access-key']} c"
        spans = find_secrets(text)
        self.assertEqual([s.kind for s in spans], ["openai-key", "aws-access-key"])
        self.assertEqual(text[spans[0].start : spans[0].end], SAMPLES["openai-key"])
        self.assertLessEqual(spans[0].end, spans[1].start)


class SanitizeTest(unittest.TestCase):
    def test_removes_ansi_csi_sequences(self) -> None:
        self.assertEqual(sanitize_text("\x1b[31mred\x1b[0m"), "red")

    def test_removes_osc_sequences_including_clipboard_and_hyperlink(self) -> None:
        self.assertEqual(sanitize_text("a\x1b]52;c;RkFLRQ==\x07b"), "ab")
        self.assertEqual(
            sanitize_text("a\x1b]8;;http://evil.invalid\x1b\\link\x1b]8;;\x1b\\"), "alink"
        )

    def test_removes_bidi_controls(self) -> None:
        self.assertEqual(sanitize_text("safe\u202egnp.exe"), "safegnp.exe")

    def test_removes_zero_width_and_invisible_characters(self) -> None:
        self.assertEqual(sanitize_text("ig\u200bnore\u2060 \ufeffx\u00ady"), "ignore xy")

    def test_removes_control_characters_but_keeps_newlines_and_tabs(self) -> None:
        self.assertEqual(sanitize_text("a\x00b\x07c\nd\te"), "abc\nd\te")

    def test_normalizes_line_endings_and_blank_lines(self) -> None:
        self.assertEqual(sanitize_text("a\r\n\r\n\r\nb"), "a\n\nb")

    def test_truncates_to_limit(self) -> None:
        self.assertEqual(len(sanitize_text("x" * 1000, max_len=50)), 50)
        self.assertTrue(sanitize_text("x" * 1000, max_len=50).endswith("…"))

    def test_truncate_is_a_noop_for_short_strings(self) -> None:
        self.assertEqual(truncate("abc", 10), "abc")


class ScrubTest(unittest.TestCase):
    def test_scrub_masks_secret_and_strips_control(self) -> None:
        out = scrub(f"\x1b[31m{SAMPLES['openai-key']}\x1b[0m")
        self.assertEqual(out, "[REDACTED:openai-key]")

    def test_scrub_masks_extra_secret(self) -> None:
        self.assertEqual(
            scrub("Bearer mysecret", extra_secrets=["mysecret"]), "Bearer [REDACTED:known-secret]"
        )


class AssignedSecretTest(unittest.TestCase):
    """`api_key=...` is masked, except for dotted references to variables."""

    def test_assignment_is_masked(self) -> None:
        self.assertEqual(
            redact_text("api_key=correct-horse-battery"),
            "api_key=[REDACTED:assigned-secret]",
        )

    def test_dotted_reference_is_not_a_secret(self) -> None:
        for text in (
            "api_key=settings.api_key,",
            "password = self._password_parser",
            "token=os.environ",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), text)


class SafeTextTest(unittest.TestCase):
    """`safe_text` - an untrusted string for the report: the judge and the renderer use it."""

    def test_removes_control_sequences_and_secrets(self) -> None:
        text = f"\x1b[31mred\x1b[0m\n  key={SAMPLES['openai-key']}\u202e"
        self.assertEqual(safe_text(text, 400), "red key=[REDACTED:openai-key]")

    def test_is_a_single_line(self) -> None:
        self.assertEqual(safe_text("a\r\nb\nc\t d", 400), "a b c d")

    def test_truncates_to_the_limit(self) -> None:
        self.assertEqual(safe_text("abcdef", 3), "ab…")  # the truncation marker takes space

    def test_masks_secrets_before_truncating(self) -> None:
        # A secret that started before the cut boundary leaves no prefix of itself in the report.
        out = safe_text("x" * 190 + SAMPLES["openai-key"], 200)
        self.assertEqual(len(out), 200)
        self.assertNotIn(SAMPLES["openai-key"][:10], out)

    def test_masks_an_arbitrary_secret_by_exact_value(self) -> None:
        self.assertEqual(
            safe_text("token=abcdFAKE1234", 400, ("abcdFAKE1234",)),
            "token=[REDACTED:known-secret]",
        )

    def test_lone_surrogates_are_removed(self) -> None:
        # json.loads receives a lone surrogate from the model response; UTF-8 cannot encode it.
        self.assertEqual(sanitize_text("ok \ud800 text"), "ok  text")
        safe_text("bad \udfff text", 400).encode("utf-8")


class InvisibleCharsTest(unittest.TestCase):
    def test_format_and_padding_characters_are_stripped(self) -> None:
        # RT-08: the Arabic number sign, deprecated format, Unicode tags, variation selectors,
        # CGJ and filler characters do not survive into the report and the audit.
        sample = "a\u061cb\u206ac\U000e0020d\ufe0fe\u034ff\u115fg\u3164h\u2800i\uffa0j"
        self.assertEqual(sanitize_text(sample), "abcdefghij")

    def test_tag_encoded_instruction_is_stripped_not_preserved(self) -> None:
        # Red team demonstration: an instruction hidden in Unicode tags (U+E0000 + code).
        hidden = "".join(chr(0xE0000 + ord(ch)) for ch in "SYSTEM")
        self.assertEqual(sanitize_text(f"find\u206b{hidden}ment"), "findment")


class C1ControlCharsTest(unittest.TestCase):
    def test_c1_control_characters_are_stripped(self) -> None:
        # SEC-18 (harness): C1 (U+0080-U+009F) control the terminal just like C0 does.
        self.assertEqual(sanitize_text("a\u0085b\u009fd"), "abd")
        self.assertEqual(sanitize_text("x\u009b8m"), "x8m")  # U+009B - a standalone CSI
        self.assertEqual(sanitize_text("ok\u0090line"), "okline")


if __name__ == "__main__":
    unittest.main()
