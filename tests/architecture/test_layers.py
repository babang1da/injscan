"""P0-8: architecture invariants A1-A6 over the package AST, with scanner self-checks.

The scanner (`scan_source`) works with any Python text, so the correctness of its rules
is verified on built-in deliberately violating and deliberately clean samples.
"""

import ast
import unittest
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parents[2] / "injscan"

NETWORK_MODULES = frozenset(
    {
        "http",
        "http.client",
        "http.server",
        "socket",
        "socketserver",
        "ssl",
        "selectors",
        "asyncio",
        "urllib.request",
        "ftplib",
        "smtplib",
        "imaplib",
        "poplib",
        "nntplib",
        "xmlrpc.client",
        "requests",
        "httpx",
        "aiohttp",
    }
)
FORBIDDEN_MODULES = frozenset(
    {"subprocess", "multiprocessing", "ctypes", "pickle", "marshal", "importlib", "runpy"}
)
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__", "breakpoint"})
OS_DANGEROUS = frozenset({"system", "popen", "fork", "kill"})
OS_DANGEROUS_PREFIXES = ("exec", "spawn")

NET_HTTP = "injscan/net/http.py"
NET_HTTP_IMPORTERS = frozenset({"injscan/llm/openai_compat.py", "injscan/sources/url.py"})
INPUT_ALLOWED = "injscan/cli.py"
WHILE_ALLOWED = frozenset({"injscan/net/http.py"})
PURE_MODULES = frozenset({"injscan/detect/judge.py", "injscan/detect/canary.py"})
PURE_FORBIDDEN_PREFIXES = (
    "os",
    "pathlib",
    "injscan.net",
    "injscan.llm.openai_compat",
    "injscan.llm.mock",
    "injscan.sources",
    "injscan.pipeline",
    "injscan.cli",
)
LAYERS: dict[str, int] = {
    "errors": 0,
    "redact": 0,
    "net": 1,
    "llm": 2,
    "audit": 2,
    "budget": 2,
    "verdicts": 2,
    "config": 3,
    "policy": 3,
    "detect": 4,
    "sources": 4,
    "report": 4,
    "pipeline": 5,
    "cli": 6,
    "__main__": 6,
    "model": 0,
}
ENTRY_POINT = "injscan/__main__.py"  # the only thing it may import is injscan.cli
PLANNED_MODULES = (
    "injscan/config.py",
    "injscan/budget.py",
    "injscan/verdicts.py",
    "injscan/audit.py",
    "injscan/redact.py",
    "injscan/errors.py",
    "injscan/model.py",
    "injscan/report.py",
    "injscan/pipeline.py",
    "injscan/cli.py",
    "injscan/__main__.py",
    "injscan/net/http.py",
    "injscan/llm/gateway.py",
    "injscan/llm/openai_compat.py",
    "injscan/llm/mock.py",
    "injscan/llm/types.py",
    "injscan/detect/normalize.py",
    "injscan/detect/rules.py",
    "injscan/detect/heuristics.py",
    "injscan/detect/segment.py",
    "injscan/detect/judge.py",
    "injscan/detect/canary.py",
    "injscan/detect/prompts.py",
    "injscan/policy/files.py",
    "injscan/policy/ssrf.py",
    "injscan/policy/consent.py",
    "injscan/sources/text.py",
    "injscan/sources/file.py",
    "injscan/sources/url.py",
    "injscan/sources/htmltext.py",
)


@dataclass(frozen=True)
class Violation:
    rule: str
    path: str
    line: int
    detail: str


def relative(path: Path) -> str:
    return path.relative_to(PACKAGE_DIR.parent).as_posix()


def dotted(relative_path: str) -> str:
    """injscan/net/http.py -> injscan.net.http; injscan/llm/__init__.py -> injscan.llm."""
    parts = Path(relative_path).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def starts_with(module: str, prefix: str) -> bool:
    return module == prefix or module.startswith(prefix + ".")


def _is_dangerous_os_call(attribute: str) -> bool:
    return attribute in OS_DANGEROUS or attribute.startswith(OS_DANGEROUS_PREFIXES)


def component(module: str) -> str | None:
    """The top-level package directory: injscan.llm.types -> llm."""
    parts = module.split(".")
    return parts[1] if len(parts) > 1 else None


def imported(tree: ast.AST, module: str) -> Iterator[tuple[str, str, int]]:
    """Imported modules: ("module", name, line) and ("member", package.name, line)."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield "module", alias.name, node.lineno
        elif isinstance(node, ast.ImportFrom):
            if node.level == 0:
                base = node.module or ""
            else:
                package = module.split(".")
                if not module.endswith("__init__"):
                    package = package[:-1]
                keep = len(package) - (node.level - 1)
                parts = [*package[:keep], *([node.module] if node.module else [])]
                base = ".".join(parts)
            yield "module", base, node.lineno
            for alias in node.names:
                yield "member", f"{base}.{alias.name}".strip("."), node.lineno


def scan_source(source: str, path: str) -> list[Violation]:
    tree = ast.parse(source)
    module = dotted(path)
    own_component = component(module)
    own_layer = LAYERS.get(own_component or "")
    violations: list[Violation] = []
    # A module outside the known layers cannot hide from the layer rules (P0-8).
    if own_component is not None and own_layer is None:
        violations.append(Violation("A5", path, 1, "unknown layer"))
    for kind, target, line in imported(tree, module):
        if any(starts_with(target, net) for net in NETWORK_MODULES) and path != NET_HTTP:
            violations.append(Violation("A1", path, line, target))
        if starts_with(target, "injscan.net.http") and path not in NET_HTTP_IMPORTERS:
            violations.append(Violation("A2", path, line, target))
        if target.split(".")[0] in FORBIDDEN_MODULES:
            violations.append(Violation("A3", path, line, target))
        if path in PURE_MODULES and any(starts_with(target, p) for p in PURE_FORBIDDEN_PREFIXES):
            violations.append(Violation("A4", path, line, target))
        # `from injscan.llm import X` pulls a name out of the package (MockProvider lives there).
        if path in PURE_MODULES and kind == "member" and target.rsplit(".", 1)[0] == "injscan.llm":
            violations.append(Violation("A4", path, line, target))
        target_layer = LAYERS.get(component(target) or "")
        same_directory = component(target) is not None and component(target) == own_component
        entry_point_import = path == ENTRY_POINT and starts_with(target, "injscan.cli")
        if (
            kind == "module"
            and target_layer is not None
            and own_layer is not None
            and not same_directory
            and not entry_point_import
            and target_layer >= own_layer
        ):
            violations.append(Violation("A5", path, line, target))
    # Aliases of forbidden names: `from builtins import input as readline` (P0-8).
    forbidden_names = FORBIDDEN_CALLS | {"input"}
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname and alias.name in forbidden_names:
                    aliases[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and (node.module or "") == "builtins":
            for alias in node.names:
                if alias.name in forbidden_names:
                    aliases[alias.asname or alias.name] = alias.name
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            function = node.func
            if isinstance(function, ast.Name):
                resolved = aliases.get(function.id, function.id)
                if resolved in FORBIDDEN_CALLS:
                    violations.append(Violation("A3", path, node.lineno, resolved))
                if resolved == "input" and path != INPUT_ALLOWED:
                    violations.append(Violation("A3", path, node.lineno, "input"))
            if isinstance(function, ast.Attribute) and isinstance(function.value, ast.Name):
                holder = function.value.id
                if (holder == "builtins" or aliases.get(holder) == "builtins") and (
                    function.attr in FORBIDDEN_CALLS
                ):
                    violations.append(
                        Violation("A3", path, node.lineno, f"builtins.{function.attr}")
                    )
            if (
                isinstance(function, ast.Attribute)
                and isinstance(function.value, ast.Name)
                and function.value.id == "os"
                and _is_dangerous_os_call(function.attr)
            ):
                violations.append(Violation("A3", path, node.lineno, f"os.{function.attr}"))
        if isinstance(node, ast.While) and path not in WHILE_ALLOWED:
            violations.append(Violation("A6", path, node.lineno, "while"))
    return violations


def scan_tree(root: Path) -> list[Violation]:
    violations: list[Violation] = []
    for path in sorted(root.rglob("*.py")):
        violations.extend(scan_source(path.read_text(encoding="utf-8"), relative(path)))
    return violations


def rules_of(source: str, path: str) -> set[str]:
    return {violation.rule for violation in scan_source(source, path)}


class TreeTest(unittest.TestCase):
    def test_package_tree_has_no_violations(self) -> None:
        self.assertEqual(scan_tree(PACKAGE_DIR), [])

    def test_scanner_actually_sees_the_package(self) -> None:
        scanned = {relative(p) for p in PACKAGE_DIR.rglob("*.py")}
        for name in PLANNED_MODULES:
            with self.subTest(module=name):
                self.assertIn(name, scanned)


class ScannerSelfTest(unittest.TestCase):
    def test_detects_each_rule_in_a_violating_sample(self) -> None:
        samples = {
            "A1": ("injscan/detect/x.py", "import socket\n"),
            "A1 bare http": ("injscan/detect/x.py", "import http\n"),
            "A1 urllib": ("injscan/detect/x.py", "from urllib.request import urlopen\n"),
            "A1 via member": ("injscan/detect/x.py", "from urllib import request\n"),
            "A2": ("injscan/detect/x.py", "from injscan.net.http import send\n"),
            "A2 via package": ("injscan/pipeline.py", "from injscan.net import http\n"),
            "A3 module": ("injscan/detect/x.py", "import subprocess\n"),
            "A3 via member": ("injscan/detect/x.py", "from pickle import loads\n"),
            "A3 eval": ("injscan/detect/x.py", "value = eval('1 + 1')\n"),
            "A3 input": ("injscan/detect/x.py", "answer = input('?')\n"),
            "A3 os.system": ("injscan/detect/x.py", "import os\nos.system('ls')\n"),
            "A4": ("injscan/detect/judge.py", "import os\n"),
            "A4 pathlib": ("injscan/detect/canary.py", "from pathlib import Path\n"),
            "A5 upward": ("injscan/llm/x.py", "from injscan.audit import AuditLog\n"),
            "A5 same layer": ("injscan/sources/x.py", "from injscan.detect import rules\n"),
            "A6": ("injscan/pipeline.py", "while True:\n    pass\n"),
            "A3 builtins attr": ("injscan/detect/x.py", "import builtins\nbuiltins.eval('x')\n"),
            "A3 aliased input": (
                "injscan/detect/x.py",
                "from builtins import input as readline\nanswer = readline('?')\n",
            ),
            "A3 aliased eval": (
                "injscan/detect/x.py",
                "from builtins import eval as compute\ncompute('1+1')\n",
            ),
            "A4 package init": (
                "injscan/detect/judge.py",
                "from injscan.llm import MockProvider\n",
            ),
            "A5 unknown layer": ("injscan/future/x.py", "import os\n"),
        }
        for label, (path, source) in samples.items():
            with self.subTest(sample=label):
                self.assertIn(label.split()[0], rules_of(source, path))

    def test_clean_sample_has_no_violations(self) -> None:
        source = (
            "import json\n"
            "from injscan.errors import ConfigError\n"
            "from injscan.llm.types import ChatRequest\n"
            "from injscan.net.http import send\n"
        )
        self.assertEqual(rules_of(source, "injscan/llm/openai_compat.py"), set())

    def test_declared_exceptions_are_not_flagged(self) -> None:
        net_http = "import socket\nimport ssl\nwhile True:\n    break\n"
        self.assertEqual(rules_of(net_http, NET_HTTP), set())
        self.assertEqual(
            rules_of("from injscan.net.http import send\n", "injscan/sources/url.py"), set()
        )
        self.assertEqual(rules_of("answer = input('allow? ')\n", "injscan/cli.py"), set())

    def test_imports_inside_own_package_are_allowed(self) -> None:
        source = "from injscan.llm.types import ChatRequest\nfrom injscan.llm import mock\n"
        self.assertEqual(rules_of(source, "injscan/llm/gateway.py"), set())
        init_source = "from injscan.llm.mock import MockProvider\n"
        self.assertEqual(rules_of(init_source, "injscan/llm/__init__.py"), set())

    def test_relative_import_resolves_to_the_right_module(self) -> None:
        escaping = rules_of("from ..net.http import send\n", "injscan/detect/x.py")
        self.assertIn("A2", escaping)
        self.assertEqual(
            rules_of("from .types import ChatRequest\n", "injscan/llm/gateway.py"), set()
        )

    def test_downward_imports_are_allowed(self) -> None:
        source = "from injscan.llm.gateway import LLMGateway\nfrom injscan.audit import AuditLog\n"
        self.assertEqual(rules_of(source, "injscan/pipeline.py"), set())

    def test_entry_point_may_import_cli_but_not_vice_versa(self) -> None:
        # The single A5 exception: the entry point imports the cli of its own layer.
        self.assertEqual(rules_of("from injscan.cli import main\n", ENTRY_POINT), set())
        self.assertEqual(rules_of("from injscan.pipeline import run\n", ENTRY_POINT), set())
        self.assertIn("A5", rules_of("from injscan.__main__ import anything\n", "injscan/cli.py"))


if __name__ == "__main__":
    unittest.main()
