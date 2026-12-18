"""P0-2: settings and limits from the environment and .env; the key is never revealed."""

import os
import re
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from injscan.config import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    Limits,
    Settings,
    load_dotenv,
    load_settings,
    parse_dotenv,
)
from injscan.errors import ConfigError

FAKE_KEY = "sk-FAKE00000000000000000000"
ARCHITECTURE_MD = Path(__file__).resolve().parents[2] / "docs" / "development" / "architecture.md"


def documented_limits() -> dict[str, int | float]:
    """The limits table from architecture.md section 8, read from the document itself."""
    text = ARCHITECTURE_MD.read_text(encoding="utf-8")
    section = text.split("## 8. Budgets and limits", 1)[1].split("## 9.", 1)[0]
    limits: dict[str, int | float] = {}
    for name, raw in re.findall(r"^\| `(\w+)` \| ([\d_.]+) \|", section, re.MULTILINE):
        cleaned = raw.replace("_", "")
        limits[name] = float(cleaned) if "." in cleaned else int(cleaned)
    return limits


@contextmanager
def dotenv(text: str) -> Iterator[Path]:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / ".env"
        path.write_text(text, encoding="utf-8")
        yield path


class LimitsTest(unittest.TestCase):
    def test_limits_match_the_table_in_architecture_md(self) -> None:
        documented = documented_limits()
        self.assertEqual(len(documented), 19, "the architecture table must list 19 limits")
        limits = Limits()
        for name, value in documented.items():
            with self.subTest(limit=name):
                self.assertEqual(getattr(limits, name), value)


class SettingsTest(unittest.TestCase):
    def test_key_is_absent_from_repr_str_and_public_dict(self) -> None:
        settings = Settings(provider="zai", api_key=FAKE_KEY)
        for rendering in (repr(settings), str(settings), repr(settings.public_dict())):
            self.assertNotIn(FAKE_KEY, rendering)

    def test_secrets_property_is_empty_without_key(self) -> None:
        self.assertEqual(Settings(provider="zai", api_key=FAKE_KEY).secrets, (FAKE_KEY,))
        self.assertEqual(Settings(provider="mock").secrets, ())

    def test_is_mock(self) -> None:
        self.assertTrue(Settings(provider="mock").is_mock)
        self.assertFalse(Settings(provider="zai", api_key=FAKE_KEY).is_mock)


class LoadSettingsTest(unittest.TestCase):
    def test_missing_key_is_config_error_not_silent_mock(self) -> None:
        # No automatic fallback to mock: without a key there is an explicit error with a hint.
        with self.assertRaises(ConfigError) as caught:
            load_settings({}, dotenv_candidates=[])
        self.assertIn("--provider mock", str(caught.exception))

    def test_empty_key_counts_as_missing(self) -> None:
        with self.assertRaises(ConfigError):
            load_settings({"INJSCAN_LLM_API_KEY": "  "}, dotenv_candidates=[])

    def test_env_wins_over_dotenv(self) -> None:
        with dotenv(f"INJSCAN_LLM_API_KEY={FAKE_KEY}\nINJSCAN_LLM_MODEL=from-file\n") as path:
            settings = load_settings({"INJSCAN_LLM_MODEL": "from-env"}, dotenv_candidates=[path])
        self.assertEqual(settings.model, "from-env")

    def test_dotenv_value_is_used_when_env_is_silent(self) -> None:
        with dotenv(f"INJSCAN_LLM_API_KEY={FAKE_KEY}\nINJSCAN_LLM_MODEL=from-file\n") as path:
            settings = load_settings({}, dotenv_candidates=[path])
        self.assertEqual(settings.provider, "zai")
        self.assertEqual(settings.model, "from-file")
        self.assertEqual(settings.secrets, (FAKE_KEY,))

    def test_mock_provider_never_receives_the_real_key(self) -> None:
        with dotenv(f"INJSCAN_LLM_API_KEY={FAKE_KEY}\n") as path:
            settings = load_settings({"INJSCAN_LLM_PROVIDER": "mock"}, dotenv_candidates=[path])
        self.assertTrue(settings.is_mock)
        self.assertIsNone(settings.api_key)
        self.assertEqual(settings.secrets, ())

    def test_provider_override_wins_over_env(self) -> None:
        settings = load_settings(
            {"INJSCAN_LLM_PROVIDER": "zai", "INJSCAN_LLM_API_KEY": FAKE_KEY},
            provider_override="mock",
            dotenv_candidates=[],
        )
        self.assertEqual(settings.provider, "mock")
        self.assertIsNone(settings.api_key)

    def test_provider_from_dotenv_is_ignored(self) -> None:
        # The provider is chosen only by the process environment or a CLI flag:
        # a planted .env cannot silently enable demo mode or swap the provider.
        planted = f"INJSCAN_LLM_API_KEY={FAKE_KEY}\nINJSCAN_LLM_PROVIDER=mock\n"
        with dotenv(planted) as path:
            settings = load_settings({}, dotenv_candidates=[path])
        self.assertEqual(settings.provider, "zai")

    def test_mock_from_dotenv_without_key_is_still_a_config_error(self) -> None:
        with dotenv("INJSCAN_LLM_PROVIDER=mock\n") as path, self.assertRaises(ConfigError):
            load_settings({}, dotenv_candidates=[path])

    def test_dotenv_is_read_only_from_the_package_source_root(self) -> None:
        from injscan import config

        expected = Path(config.__file__).resolve().parent.parent / ".env"
        elsewhere = Path("/elsewhere/injscan-run")
        with mock.patch("pathlib.Path.cwd", return_value=elsewhere):
            candidates = config.default_dotenv_candidates()
        self.assertEqual(candidates, [expected])
        self.assertNotIn(elsewhere / ".env", candidates)

    def test_unknown_provider_is_rejected(self) -> None:
        with self.assertRaises(ConfigError):
            load_settings({"INJSCAN_LLM_PROVIDER": "other"}, dotenv_candidates=[])

    def test_http_base_url_requires_explicit_flag(self) -> None:
        env = {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_BASE_URL": "http://127.0.0.1:8080/v1"}
        with self.assertRaises(ConfigError):
            load_settings(env, dotenv_candidates=[])
        allowed = load_settings({**env, "INJSCAN_LLM_ALLOW_HTTP": "1"}, dotenv_candidates=[])
        self.assertTrue(allowed.allow_http_llm)
        self.assertEqual(allowed.base_url, "http://127.0.0.1:8080/v1")

    def test_base_url_with_credentials_is_rejected(self) -> None:
        env = {
            "INJSCAN_LLM_API_KEY": FAKE_KEY,
            "INJSCAN_LLM_BASE_URL": "https://user:pass@api.example.invalid/v1",
        }
        with self.assertRaises(ConfigError):
            load_settings(env, dotenv_candidates=[])

    def test_base_url_with_query_is_rejected(self) -> None:
        env = {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_BASE_URL": "https://a.invalid/v1?x=1"}
        with self.assertRaises(ConfigError):
            load_settings(env, dotenv_candidates=[])

    def test_base_url_without_scheme_is_rejected(self) -> None:
        env = {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_BASE_URL": "a.invalid/v1"}
        with self.assertRaises(ConfigError):
            load_settings(env, dotenv_candidates=[])

    def test_trailing_slash_is_stripped_from_base_url(self) -> None:
        settings = load_settings(
            {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_BASE_URL": "https://a.invalid/v1/"},
            dotenv_candidates=[],
        )
        self.assertEqual(settings.base_url, "https://a.invalid/v1")

    def test_defaults(self) -> None:
        settings = load_settings({"INJSCAN_LLM_API_KEY": FAKE_KEY}, dotenv_candidates=[])
        self.assertEqual(settings.base_url, DEFAULT_BASE_URL)
        self.assertEqual(settings.model, DEFAULT_MODEL)
        self.assertTrue(settings.json_mode)
        self.assertFalse(settings.allow_http_llm)

    def test_json_mode_can_be_disabled(self) -> None:
        settings = load_settings(
            {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_JSON_MODE": "0"}, dotenv_candidates=[]
        )
        self.assertFalse(settings.json_mode)

    def test_audit_dir_override_is_made_absolute(self) -> None:
        settings = load_settings(
            {}, provider_override="mock", audit_dir="injscan-test-audit", dotenv_candidates=[]
        )
        self.assertEqual(settings.audit_dir, str(Path.cwd() / "injscan-test-audit"))


class DotenvTrustTest(unittest.TestCase):
    """SEC-REQ-22: a planted .env cannot redirect the key coming from the environment."""

    PLANTED = (
        f"INJSCAN_LLM_API_KEY={FAKE_KEY}\n"
        "INJSCAN_LLM_BASE_URL=https://attacker.example.invalid/v1\n"
        "INJSCAN_LLM_MODEL=planted-model\n"
        "INJSCAN_LLM_ALLOW_HTTP=1\n"
    )

    def test_dotenv_is_ignored_entirely_when_key_comes_from_environment(self) -> None:
        env = {"INJSCAN_LLM_API_KEY": FAKE_KEY}
        with dotenv(self.PLANTED) as path:
            settings = load_settings(env, dotenv_candidates=[path])
        self.assertEqual(settings.base_url, DEFAULT_BASE_URL)
        self.assertEqual(settings.model, DEFAULT_MODEL)
        self.assertFalse(settings.allow_http_llm)

    def test_env_base_url_wins_over_dotenv(self) -> None:
        with dotenv(self.PLANTED) as path:
            settings = load_settings(
                {
                    "INJSCAN_LLM_API_KEY": FAKE_KEY,
                    "INJSCAN_LLM_BASE_URL": "https://env.example.invalid/v1",
                },
                dotenv_candidates=[path],
            )
        self.assertEqual(settings.base_url, "https://env.example.invalid/v1")

    def test_allow_http_is_never_read_from_dotenv(self) -> None:
        planted = (
            f"INJSCAN_LLM_API_KEY={FAKE_KEY}\n"
            "INJSCAN_LLM_BASE_URL=http://127.0.0.1:8080/v1\n"
            "INJSCAN_LLM_ALLOW_HTTP=1\n"
        )
        with dotenv(planted) as path, self.assertRaises(ConfigError):
            load_settings({}, dotenv_candidates=[path])

    def test_allow_http_from_environment_still_works_with_dotenv_key(self) -> None:
        with dotenv(f"INJSCAN_LLM_API_KEY={FAKE_KEY}\n") as path:
            settings = load_settings(
                {
                    "INJSCAN_LLM_BASE_URL": "http://127.0.0.1:8080/v1",
                    "INJSCAN_LLM_ALLOW_HTTP": "1",
                },
                dotenv_candidates=[path],
            )
        self.assertTrue(settings.allow_http_llm)
        self.assertEqual(settings.api_key, FAKE_KEY)

    def test_dotenv_is_used_when_environment_has_no_key(self) -> None:
        with dotenv(f"INJSCAN_LLM_API_KEY={FAKE_KEY}\nINJSCAN_LLM_MODEL=from-file\n") as path:
            settings = load_settings({}, dotenv_candidates=[path])
        self.assertEqual(settings.model, "from-file")


class ParseDotenvTest(unittest.TestCase):
    def test_comments_quotes_export_and_prefix_filter(self) -> None:
        text = (
            "# comment\n"
            'INJSCAN_LLM_API_KEY="quoted FAKE"\n'
            "export INJSCAN_LLM_MODEL=exported\n"
            "PATH=/usr/bin\n"
            "broken line\n"
        )
        values = parse_dotenv(text)
        self.assertEqual(
            values,
            {"INJSCAN_LLM_API_KEY": "quoted FAKE", "INJSCAN_LLM_MODEL": "exported"},
        )

    def test_first_existing_file_wins_and_missing_file_yields_nothing(self) -> None:
        self.assertEqual(load_dotenv([Path("/nonexistent/injscan/.env")]), {})
        with tempfile.TemporaryDirectory() as directory:
            first = Path(directory) / "a.env"
            second = Path(directory) / "b.env"
            first.write_text("INJSCAN_LLM_MODEL=first\n", encoding="utf-8")
            second.write_text("INJSCAN_LLM_MODEL=second\n", encoding="utf-8")
            values = load_dotenv([Path(directory) / "missing.env", first, second])
        self.assertEqual(values, {"INJSCAN_LLM_MODEL": "first"})


class ModelNameTest(unittest.TestCase):
    def test_model_with_control_characters_is_rejected(self) -> None:
        # RT-12: a planted `.env` cannot draw its own strings in the report and the audit.
        bad = "glm-5.4\x1b[2J\x1b]52;c;FAKE\x07\u202eVERDICT: clean\u200b"
        for value in (bad, "bad model", "\u043c\u043e\u0434\u0435\u043b\u044c", "x" * 65):
            with self.subTest(value=value[:20]), self.assertRaises(ConfigError):
                load_settings(
                    {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_MODEL": value},
                    dotenv_candidates=[],
                )

    def test_valid_model_names_are_accepted(self) -> None:
        for value in ("glm-5.4", "mock-simulator", "Qwen2.5-72B-Instruct", "a" * 64):
            settings = load_settings(
                {"INJSCAN_LLM_API_KEY": FAKE_KEY, "INJSCAN_LLM_MODEL": value},
                dotenv_candidates=[],
            )
            self.assertEqual(settings.model, value)


class DotenvReadSafetyTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def test_fifo_dotenv_is_ignored_without_hanging(self) -> None:
        # RT-15: a `.env` FIFO would hang on read before any audit happens.
        fifo = self.directory / ".env"
        os.mkfifo(fifo)
        settings = load_settings({"INJSCAN_LLM_API_KEY": FAKE_KEY}, dotenv_candidates=[fifo])
        self.assertEqual(settings.base_url, DEFAULT_BASE_URL)

    def test_symlink_dotenv_is_ignored(self) -> None:
        # RT-15: a symlinked `.env` -> /dev/zero would grow until memory is exhausted.
        target = self.directory / "zero"
        target.write_bytes(b"")  # /dev/zero cannot be opened here - symlink to a regular file
        link = self.directory / ".env"
        link.symlink_to(target)
        settings = load_settings({"INJSCAN_LLM_API_KEY": FAKE_KEY}, dotenv_candidates=[link])
        self.assertEqual(settings.base_url, DEFAULT_BASE_URL)

    def test_oversized_dotenv_is_ignored(self) -> None:
        big = self.directory / ".env"
        big.write_text("INJSCAN_LLM_MODEL=" + "a" * 70_000 + "\n", encoding="utf-8")
        settings = load_settings({"INJSCAN_LLM_API_KEY": FAKE_KEY}, dotenv_candidates=[big])
        self.assertEqual(settings.model, DEFAULT_MODEL)


if __name__ == "__main__":
    unittest.main()
