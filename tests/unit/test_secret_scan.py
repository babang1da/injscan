"""P0-0: secret scanner - finds, does not reveal, skips obviously fake values."""

import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import BytesIO, StringIO
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))

import secret_scan

from injscan.config import ENV_API_KEY

# A fake key without the FAKE marker: indistinguishable from a real one to the scanner.
SAMPLE = "sk-" + "A" * 24
FAKE_MARKED = "sk-FAKE00000000000000000000"


class ScanTextTest(unittest.TestCase):
    def test_finds_unmarked_secret_with_line_number(self) -> None:
        text = f"first line\nconfig: {SAMPLE}\nthird line\n"
        self.assertEqual(secret_scan.scan_text(text), [(2, "openai-key")])

    def test_fake_marked_values_are_skipped(self) -> None:
        self.assertEqual(secret_scan.scan_text(f"token = {FAKE_MARKED}"), [])

    def test_known_secret_is_found_exactly(self) -> None:
        self.assertEqual(
            secret_scan.scan_text("value opaque-thing-42 here", ("opaque-thing-42",)),
            [(1, "known-secret")],
        )

    def test_assignment_without_digits_is_treated_as_a_variable(self) -> None:
        # An assignment without digits is a variable (`api_key=settings.api_key`), not a secret.
        # The digit-bearing sample is assembled in parts: otherwise the scanner would flag it.
        with_digit = "password = letterssecret" + "42\n"
        self.assertEqual(secret_scan.scan_text("api_key = settings.api_key\n"), [])
        self.assertEqual(secret_scan.scan_text("password = letterssecret\n"), [])
        self.assertEqual(secret_scan.scan_text(with_digit), [(1, "assigned-secret")])


class FileNameTest(unittest.TestCase):
    def test_secret_file_names(self) -> None:
        for name in (".env", ".env.local", "server.pem", "id_ed25519", "bundle.pfx", "x.key"):
            with self.subTest(name=name):
                self.assertTrue(secret_scan.is_secret_filename(Path(name)))

    def test_ordinary_and_template_names_are_allowed(self) -> None:
        for name in ("environment.md", ".env.example", "keys.py", "keynote.txt"):
            with self.subTest(name=name):
                self.assertFalse(secret_scan.is_secret_filename(Path(name)))


class MainTest(unittest.TestCase):
    def run_main(self, argv: list[str]) -> tuple[int, str]:
        output = StringIO()
        with redirect_stdout(output):
            code = secret_scan.main(argv)
        return code, output.getvalue()

    def write(self, directory: str, name: str, text: str) -> Path:
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_check_file_with_a_secret_fails_and_does_not_reveal_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "notes.txt", f"use this: {SAMPLE}\n")
            code, output = self.run_main(["--check-file", str(path)])
        self.assertEqual(code, 1)
        self.assertNotIn(SAMPLE, output)
        self.assertIn("notes.txt:1: openai-key", output)

    def test_check_file_with_fake_marked_value_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "test_x.py", f"KEY = {FAKE_MARKED}\n")
            code, output = self.run_main(["--check-file", str(path)])
        self.assertEqual(code, 0)
        self.assertIn("OK", output)

    def test_real_key_from_environment_is_matched_and_never_printed(self) -> None:
        opaque = "opaque-live-key-9f3a7c"
        with (
            mock.patch.dict(os.environ, {ENV_API_KEY: opaque}),
            tempfile.TemporaryDirectory() as directory,
        ):
            path = self.write(directory, "doc.md", f"see {opaque} for details\n")
            code, output = self.run_main(["--check-file", str(path)])
        self.assertEqual(code, 1)
        self.assertNotIn(opaque, output)
        self.assertIn("known-secret", output)

    def test_stdin_mode_scans_listed_paths_and_flags_tracked_secret_files(self) -> None:
        # Paths from `git ls-files` are relative to the process directory - as in a real run.
        with tempfile.TemporaryDirectory() as directory:
            self.write(directory, "app.py", "print('hi')\n")
            self.write(directory, "config.ini", f"api_key={SAMPLE}\n")
            paths = b"app.py\0config.ini\0.env\0"
            output = StringIO()
            stdin = type("FakeStdin", (), {"buffer": BytesIO(paths)})()
            previous = os.getcwd()
            os.chdir(directory)
            try:
                with redirect_stdout(output), mock.patch.object(sys, "stdin", stdin):
                    code = secret_scan.main([])
            finally:
                os.chdir(previous)
            text = output.getvalue()
        self.assertEqual(code, 1)
        self.assertNotIn(SAMPLE, text)
        self.assertIn("config.ini:1: openai-key", text)
        self.assertIn("SECRET .env: secret-file-name", text)


if __name__ == "__main__":
    unittest.main()
