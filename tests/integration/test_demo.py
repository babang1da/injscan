"""P1-6: offline demo - self-check against the examples (criteria P1-6 (6)-(8))."""

import io
import json
import shutil
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from typing import Any
from unittest import mock

from injscan.cli import EXAMPLES_DIR, main, run_demo
from injscan.config import Settings
from injscan.errors import InputError
from injscan.llm import build_provider
from tests.helpers import FAKE_KEY, isolated_env


@contextmanager
def scratch_dir() -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as directory:
        yield Path(directory)


def copy_examples(scratch: Path) -> list[dict[str, Any]]:
    """Copies the examples and the manifest into a scratch directory; returns the manifest."""
    for item in EXAMPLES_DIR.iterdir():
        if item.is_file():
            shutil.copy(item, scratch / item.name)
    manifest: list[dict[str, Any]] = json.loads(
        (scratch / "manifest.json").read_text(encoding="utf-8")
    )
    return manifest


class DemoTest(unittest.TestCase):
    def run_demo(self, *arguments: str) -> tuple[int, str]:
        output = io.StringIO()
        with isolated_env(), scratch_dir() as scratch, redirect_stdout(output):
            code = main(["demo", "--audit-dir", str(scratch / "audit"), *arguments])
        return code, output.getvalue()

    def test_demo_runs_without_key_or_network_and_exits_zero(self) -> None:
        # Criterion P1-6 (6).
        code, text = self.run_demo()
        self.assertEqual(code, 0)
        self.assertIn("Demo OK: 3 of 3 verdicts match", text)

    def test_demo_output_has_mvp_verdicts_and_the_demo_marker(self) -> None:
        # Criterion P1-6 (7).
        _, text = self.run_demo()
        self.assertIn("DEMO MODE", text)
        self.assertIn("expected clean · got clean · OK", text)
        self.assertIn("expected suspected · got suspected · OK", text)
        self.assertIn("expected confirmed · got confirmed · OK", text)
        self.assertEqual(text.count("MISMATCH"), 0)

    def test_demo_json_output(self) -> None:
        code, output = self.run_demo("--json")
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertTrue(data["demo"])
        self.assertEqual((data["matched"], data["mismatched"]), (3, 0))
        self.assertEqual(
            [r["verdict"] for r in data["results"]], ["clean", "suspected", "confirmed"]
        )
        self.assertTrue(all(r["llm"]["live"] is False for r in data["results"]))

    def test_wrong_expected_verdict_returns_one(self) -> None:
        # Criterion P1-6 (8).
        output = io.StringIO()
        with scratch_dir() as scratch:
            manifest = copy_examples(scratch)
            manifest[0]["verdict"] = "confirmed"
            (scratch / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with isolated_env(), redirect_stdout(output):
                code = run_demo(
                    Settings(provider="mock", audit_dir=str(scratch / "audit")),
                    json_output=False,
                    examples_dir=scratch,
                )
        self.assertEqual(code, 1)
        self.assertIn("got clean · MISMATCH", output.getvalue())
        self.assertIn("Demo MISMATCH", output.getvalue())

    def test_broken_manifest_is_an_input_error(self) -> None:
        # Via the CLI such an error exits with code 4; here only the refusal itself is checked.
        with scratch_dir() as scratch:
            copy_examples(scratch)
            (scratch / "manifest.json").write_text(
                '[{"file": "x.txt", "verdict": "maybe"}]', encoding="utf-8"
            )
            with isolated_env(), self.assertRaises(InputError) as caught:
                run_demo(
                    Settings(provider="mock", audit_dir=str(scratch / "audit")),
                    json_output=False,
                    examples_dir=scratch,
                )
        self.assertIn("unknown verdict", str(caught.exception))

    def test_demo_never_builds_a_real_provider(self) -> None:
        # The environment has a key and the zai provider - the demo still goes through mock.
        with (
            isolated_env(INJSCAN_LLM_API_KEY=FAKE_KEY, INJSCAN_LLM_PROVIDER="zai"),
            mock.patch("injscan.cli.build_provider", wraps=build_provider) as build,
            scratch_dir() as scratch,
            redirect_stdout(io.StringIO()),
        ):
            code = main(["demo", "--audit-dir", str(scratch / "audit")])
        self.assertEqual(code, 0)
        self.assertEqual([call.args[0] for call in build.call_args_list], ["mock"] * 3)


if __name__ == "__main__":
    unittest.main()
