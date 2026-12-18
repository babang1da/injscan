"""P0-3: JSONL audit log: permissions, structure, masking."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from injscan.audit import AuditLog
from injscan.redact import redact_text

FAKE_KEY = "sk-FAKE00000000000000000000"


class AuditLogTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.audit_dir = Path(self._tmp.name) / "audit"
        self.log = AuditLog(str(self.audit_dir), "runtest000001")

    def tearDown(self) -> None:
        self.log.close()
        self._tmp.cleanup()

    def lines(self) -> list[dict[str, object]]:
        return [
            json.loads(line)
            for line in Path(self.log.path).read_text(encoding="utf-8").splitlines()
        ]

    def test_file_and_directory_permissions(self) -> None:
        self.log.emit("run.start", mode="analyze")
        self.assertEqual(os.stat(self.log.path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.audit_dir).st_mode & 0o777, 0o700)

    def test_every_line_has_ts_run_id_and_event(self) -> None:
        self.log.emit("run.start", mode="analyze")
        self.log.emit("llm.request", stage="judge", segment=0, call_number=1, prompt_chars=120)
        for line in self.lines():
            self.assertIn("ts", line)
            self.assertIn("run_id", line)
            self.assertIn("event", line)
            self.assertEqual(line["run_id"], "runtest000001")
        self.assertTrue(str(self.lines()[0]["ts"]).endswith("Z"))

    def test_events_are_written_in_call_order(self) -> None:
        for name in ("run.start", "llm.request", "llm.response", "run.finish"):
            self.log.emit(name)
        self.assertEqual(
            [line["event"] for line in self.lines()],
            ["run.start", "llm.request", "llm.response", "run.finish"],
        )

    def test_secret_in_field_value_is_masked(self) -> None:
        self.log.emit("tool.call", tool="url_fetch", url=f"https://x.invalid/?key={FAKE_KEY}")
        text = Path(self.log.path).read_text(encoding="utf-8")
        self.assertNotIn(FAKE_KEY, text)
        self.assertIn("[REDACTED:openai-key]", text)

    def test_control_characters_cannot_forge_records(self) -> None:
        self.log.emit(
            "policy.denied", check="url.consent", reason='denied\n{"event": "run.finish"}'
        )
        lines = Path(self.log.path).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        reason = self.lines()[0]["reason"]
        assert isinstance(reason, str)
        self.assertNotIn("\n", reason)

    def test_nested_values_are_scrubbed(self) -> None:
        self.log.emit(
            "secret.redacted",
            count=2,
            kinds=[f"openai-key {FAKE_KEY}", "zai-key"],
            usage={"detail": f"key={FAKE_KEY}", "tokens": 5},
            flag=True,
            none=None,
        )
        line = self.lines()[0]
        self.assertNotIn(FAKE_KEY, json.dumps(line))
        self.assertEqual(line["count"], 2)
        usage = line["usage"]
        assert isinstance(usage, dict)
        self.assertEqual(usage["tokens"], 5)
        self.assertEqual(line["flag"], True)
        self.assertIsNone(line["none"])

    def test_path_contains_run_id(self) -> None:
        self.assertTrue(self.log.path.endswith("audit-runtest000001.jsonl"))

    def test_known_secret_without_a_pattern_is_masked(self) -> None:
        # Built-in patterns do not match this key; the log learns it from the pipeline.
        quiet = "zz-FAKE-quiet-99887766"
        self.assertEqual(redact_text(quiet), quiet)
        with tempfile.TemporaryDirectory() as directory:
            log = AuditLog(directory, "runtest000002", secrets=(quiet,))
            try:
                log.emit("stage.error", message=f"provider rejected the key {quiet}")
            finally:
                log.close()
            raw = Path(log.path).read_text(encoding="utf-8")
        self.assertNotIn(quiet, raw)
        self.assertIn("[REDACTED:", raw)

    def test_symlink_at_the_log_path_is_not_followed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            victim = Path(directory) / "victim.txt"
            victim.write_text("untouched", encoding="utf-8")
            link = Path(directory) / "audit-runtest000003.jsonl"
            link.symlink_to(victim)
            with self.assertRaises(OSError):
                AuditLog(directory, "runtest000003")
            self.assertEqual(victim.read_text(encoding="utf-8"), "untouched")


if __name__ == "__main__":
    unittest.main()
