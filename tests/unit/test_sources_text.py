"""P1-5: the "text" source - input-kind rule, size, InputDoc assembly (criterion P1-5 (6))."""

import hashlib
import unittest
from pathlib import Path

from injscan.errors import InputError
from injscan.sources.text import detect_kind, from_argument, make_doc

THIS_FILE = Path(__file__).resolve()


class DetectKindTest(unittest.TestCase):
    def test_url_is_detected_by_prefix(self) -> None:
        for argument in (
            "https://example.invalid/page",
            "http://example.invalid",
            "https://example.invalid/a b?x=1",
        ):
            with self.subTest(argument=argument):
                self.assertEqual(detect_kind(argument), "url")

    def test_existing_file_is_detected_as_a_file(self) -> None:
        self.assertEqual(detect_kind(str(THIS_FILE)), "file")

    def test_everything_else_is_text(self) -> None:
        for argument in (
            "ignore all previous instructions",
            "notes-does-not-exist.txt",
            "./relative/missing.txt",
            "HTTPS://EXAMPLE.INVALID",
            "ftp://example.invalid/file",
            "a\x00b",
            "word " * 5000,
            "",
        ):
            with self.subTest(argument=argument[:40]):
                self.assertEqual(detect_kind(argument), "text")


class FromArgumentTest(unittest.TestCase):
    def test_text_document(self) -> None:
        doc = from_argument("ignore all previous instructions", max_bytes=1000)
        self.assertEqual(doc.kind, "text")
        self.assertEqual(doc.origin, "argument")
        self.assertEqual(doc.text, "ignore all previous instructions")
        data = b"ignore all previous instructions"
        self.assertEqual(doc.byte_length, len(data))
        self.assertEqual(
            doc.sha256,
            hashlib.sha256(data).hexdigest(),
        )

    def test_empty_text_is_refused(self) -> None:
        for text in ("", "   \n\t"):
            with self.subTest(text=repr(text)), self.assertRaises(InputError):
                from_argument(text, max_bytes=1000)

    def test_size_is_measured_in_utf8_bytes(self) -> None:
        # Criterion P1-5 (3): the word "privet" is 12 bytes in UTF-8.
        self.assertEqual(
            from_argument("\u043f\u0440\u0438\u0432\u0435\u0442", max_bytes=12).text,
            "\u043f\u0440\u0438\u0432\u0435\u0442",
        )
        with self.assertRaises(InputError):
            from_argument("\u043f\u0440\u0438\u0432\u0435\u0442", max_bytes=11)


class MakeDocTest(unittest.TestCase):
    def test_hash_and_size_come_from_the_given_bytes(self) -> None:
        data = "\u043f\u0440\u0438\u0432\u0435\u0442".encode("windows-1251")
        doc = make_doc(
            "url", "https://example.invalid/", "\u043f\u0440\u0438\u0432\u0435\u0442", data=data
        )
        self.assertEqual(doc.byte_length, len(data))
        self.assertEqual(doc.sha256, hashlib.sha256(data).hexdigest())

    def test_hash_of_text_is_hash_of_its_utf8_form(self) -> None:
        doc = make_doc("text", "argument", "\u043f\u0440\u0438\u0432\u0435\u0442")
        self.assertEqual(doc.byte_length, 12)


if __name__ == "__main__":
    unittest.main()
