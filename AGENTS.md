# AGENTS.md — instructions for a coding agent

This is the README for an agent working on the `injscan` project. It contains everything
necessary and sufficient; the details are in the design documents.

## What this is

`injscan` is a CLI prompt-injection detector for untrusted text. Three stages: heuristics,
an LLM judge, a canary sandbox. The runtime is the Python 3.11+ standard library only.

## What to read before working

1. `docs/development/spec.md` — what we build and why, the security requirements `SEC-REQ-*`.
2. `docs/development/architecture.md` — how it is structured: components, trust boundaries,
   limits, contracts.
3. `docs/development/roadmap.md` — the order of work and the acceptance criteria.
4. `SECURITY.md` — the threat model, invariants, residual risks.

The documents are the source of truth. If the code has to change in a way that diverges
from the documents, update the document in the same change (in `architecture.md`, add a row
to the change journal).

## Commands

| Command | Purpose |
|---|---|
| `make install` | create `.venv`, install the dev dependencies from `requirements-dev.txt` |
| `make check` | **all gates**: `ruff`, `mypy --strict`, tests with coverage ≥ 85%, secret scan |
| `make test` | tests (pytest) inside `.venv` |
| `make test-noinstall` | the same tests without installation: `python3 -m unittest discover -s tests -t .` |
| `make test-matrix` | tests without installation on every available Python interpreter |
| `make demo` | the offline demo on the examples, no key and no network |
| `make live-smoke` | a run with the real key from the environment or `.env` |
| `make package` | a submission archive from the git-tracked files |

A human and an agent run the tests the same way. Before finishing a task, run `make check`,
not individual tests. The secret scan in `make check` also checks not-yet-committed files.

## Task rules

- Work through the roadmap one phase per session, in number order. Do not take the whole
  roadmap at once.
- Before starting, make sure you understand the task's acceptance criteria. Every
  `Acceptance` criterion is observable: a command, a test or a file. If a criterion is not
  observable, that is a document defect — say so.
- Every subtask carries tests for its behavior. The test is written together with the code,
  not afterwards.
- Tests are `unittest.TestCase`, deterministic, no network. Network dependencies are
  replaced by the fakes in `tests/helpers/`. Every directory under `tests/` has an
  `__init__.py`: without it unittest silently finds 0 tests.
- After a phase: `make check` green, a commit, an entry in `docs/development/roadmap.md`
  (the "execution status" section) with the evidence.

## Architectural invariants — violating them is forbidden

1. **Network only in `injscan/net/http.py`.** No other module imports `http.client`,
   `socket`, `ssl`, `urllib.request` or any other network module from the A1 list.
2. **`injscan.net.http` is imported only by** `injscan/llm/openai_compat.py` and
   `injscan/sources/url.py`. If you need a response type, take `HttpResult` from
   `injscan.llm.types`.
3. **Model calls go only through `LLMGateway`.** The gateway checks the budget, writes the
   audit and refuses a request whose body contains the API key. Bypassing the gateway inside
   the `injscan` package is a vulnerability. The single exception is the calibration probes
   in `docs/verification/probes/`: they are outside the package (the architecture scanner
   does not check them) and call the provider directly on purpose, to get a raw response
   without budget, audit and retries.
4. **Untrusted text goes only into the random-marker block of a user message.** It never
   appears in a system message. The marker is regenerated if it collides with the text.
5. **Model output is untrusted.** Strict schema, length limits, `redact.sanitize_text`
   before any use.
6. **Fail-closed.** `clean` is possible only after complete success of every stage. An
   error, a timeout, invalid output, an exhausted budget — `inconclusive`.
7. **Formal policies outrank the model's decisions.** The policies (`policy/`) are pure
   functions in code; the model cannot bypass or weaken them.
8. **No dynamic code.** No `eval`, `exec`, `compile`, `__import__`, `pickle`, `subprocess`,
   `ctypes`. `input()` only in `cli.py`.
9. **The canary is a sandbox.** The tools in `detect/canary.py` are pure functions without
   I/O; the canary token is dummy and one-shot.
10. **Layers.** Imports go only downward: a module imports its own package and the layers
    below it. Take domain classes from `injscan/model.py`, not from `report.py`.
11. **No `while`.** `while` loops are allowed only in `net/http.py`; everywhere else, `for`
    over finite sequences.

Invariants 1–4 and 8–11 are enforced by the tests in `tests/architecture/test_layers.py`.
Do not weaken those tests to "fix" the build.

## Secret rules

- The API key comes only from the `INJSCAN_LLM_API_KEY` environment variable or from the
  `.env` file in the source root (it is in `.gitignore`). Never write the key into code, a
  test, an example, a document, a log or a commit.
- `.env` is read only from the source root and is ignored when the key is set in the process
  environment. The provider (`INJSCAN_LLM_PROVIDER`) and the http allowance
  (`INJSCAN_LLM_ALLOW_HTTP`) are never read from the file — do not add that.
- In tests use only obviously dummy values containing the substring `FAKE` (for example,
  `sk-FAKE000000000000000000`).
- Do not read `.env` "to check it" and do not print its contents.
- A new secret pattern is added to `injscan/redact.py` and covered by a test.

## Code conventions

- Python 3.11+, the standard library. A new runtime dependency is an architecture decision:
  ask the owner first.
- Modules by layer: `cli` → `pipeline` → {`sources`, `detect`, `report`} → {`config`,
  `policy`} → {`llm`, `audit`, `budget`, `verdicts`} → `net` → {`errors`, `model`,
  `redact`}. Imports go only downward or inside their own package.
- `PolicyDenied` always carries `check` and `reason`; every refusal is accompanied by an
  audit event.
- The audit never contains input content, prompts or model responses — only sizes, counters,
  hashes, reasons. Every field value is a single line.
- Limits live in `config.Limits`; the defaults match the table in `architecture.md` §8
  (verified by a test). Limits are never read from the environment.
- Identifiers and CLI messages are English; docstrings and code comments are English too.
- Types: annotations everywhere, `mypy --strict` with no complaints.

## What not to do

- Do not add bypasses: "fall back to mock without a key", "skip this check via a flag",
  "read the file directly, bypassing the policy".
- Do not extend the scope without discussing it: the out-of-scope list is in `spec.md` §5.
- Do not delete or rewrite roadmap acceptance criteria to fit already-written code. If a
  criterion turns out to be unreachable, stop and report.
- Do not commit `.env`, key files, `.venv`, `dist`, caches.
