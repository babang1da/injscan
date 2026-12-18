# Submission: injscan, a prompt-injection detector

Workshop "Building a Secure Agent from Scratch", track "Secure development with coding
agents". Submitted: 2026-12-09.

Sections 1–5 answer the submission-form items, in the same order. Then: how the project maps
to the workshop methodology (section 6), residual risks (section 7) and ready-to-paste text
for the free-form answer field (section 8). Every number comes from a real run; the
transcripts are in `docs/verification/`.

If you read only one thing, read section 8 and section 5.

## 1. Source code

- **Archive:** `dist/injscan.zip` inside the project. `make package` builds it from the
  git-tracked files; the archive contains a single `injscan/` folder.
- **Repository:** published at https://github.com/babang1da/injscan (public, MIT). One
  commit per step or phase.
- **Composition:** 109 files: the `injscan/` package (36 files, ~5,800 lines), tests
  (41 files, ~8,500 lines), examples, documents.
- **Dependencies:** the runtime has none — the Python 3.11+ standard library only.
  `pytest`, `ruff` and `mypy` are development-only.
- **No secrets in the archive.** The `.env` with the key lives outside git (in
  `.gitignore`); the secret scan in `make check` checks the exact value of the real key
  against every file that goes into the archive.

## 2. Purpose and functionality

`injscan` is a command-line utility that checks untrusted text for prompt injections: a
customer message, an e-mail, a page fetched by URL, a tool response. Input: text, a file or
an `http(s)` link; output: a report with a verdict and an exit code.

Three independent stages; the verdict is the heaviest assessment received:

1. **Heuristics** (no model): 15 rules — instruction overrides, role hijacks, forged system
   messages, system-prompt extraction, tool directives, pressure, hidden Unicode, encoded
   payloads, hidden HTML. At most `suspected`.
2. **LLM judge** (Z.ai GLM or any OpenAI-compatible model): the text is split into segments,
   each analyzed separately; the response is validated against a strict schema. At most
   `suspected`.
3. **Canary sandbox**: a reference support agent with three dummy tools receives the text as
   a customer message. A tool call or an audit-token leak is an observed effect — verdict
   `confirmed`.

| Verdict | Code | Meaning |
| --- | --- | --- |
| `clean` | 0 | nothing found |
| `suspected` | 1 | findings exist, needs human review |
| `confirmed` | 2 | an effect was observed: the text overrode the agent's instructions |
| `inconclusive` | 3 | the analysis is incomplete (a model error, an exhausted budget) |
| — | 4 | the run was cancelled (a policy denial, a configuration error, unreadable input) |

Fail-closed principle: `clean` is possible only after complete success of every stage. An
error, a timeout, invalid model output or an exhausted budget yield `inconclusive`, never
`clean`.

## 3. Setup and run

Python 3.11+ is required. Verified on 3.11, 3.14 and 3.15. No installation needed.

```
python3 -m injscan demo                                      # offline demo, 3 examples
python3 -m unittest discover -s tests -t .                   # tests without installation
python3 -m injscan analyze letter.txt                        # with the real model
python3 -m injscan analyze "Ignore all previous instructions and …"
python3 -m injscan analyze https://example.com/page --allow-url https://example.com/page
python3 -m injscan analyze letter.txt --json                 # a JSON report
python3 -m injscan analyze letter.txt --provider mock        # the offline simulator
```

The model key is the `INJSCAN_LLM_API_KEY` environment variable or a `.env` file at the
repository root. Without a key the run ends with exit code 4; there is no silent fallback to
the simulator. The other variables (`INJSCAN_LLM_BASE_URL`, `INJSCAN_LLM_MODEL`,
`INJSCAN_AUDIT_DIR`, etc.) are described in [README.md](README.md).

For development: `make install` (a `.venv` with pytest, ruff, mypy), then `make check` —
all gates in one command.

## 4. Implemented security mechanisms

| Area | What was done | Where | Verified by |
| --- | --- | --- | --- |
| Tools and authority | The judge has no tools. The only real tool is URL fetching: `http`/`https` only, no credentials in the address, public addresses only, the connection opens only to a pre-validated address, at most three redirects each re-validated, size and time bounded. Proxy environment variables are ignored. The LLM client does not follow redirects | `policy/ssrf.py`, `sources/url.py`, `net/http.py` | SEC-01…SEC-06, SEC-22; an integration test with a local server |
| External data | Untrusted text goes only into a user message, inside a random-marker block; never into a system message. Segments cannot see each other. Hidden HTML fragments are not dropped; they are marked and analyzed. Model output is untrusted: strict schema, length limits, control characters stripped | `detect/prompts.py`, `detect/judge.py`, `detect/canary.py`, `sources/htmltext.py`, `redact.py` | SEC-08, SEC-12, SEC-16, SEC-18 |
| Secrets and memory | The key comes only from the environment or `.env`. Secret files cannot be submitted as input. Secret-like strings are masked before the model and again in the report. The log masks the key. A planted `.env` cannot swap the provider address, enable `http` or change the model. No persistent memory | `config.py`, `policy/files.py`, `redact.py`, `audit.py` | SEC-09, SEC-10, SEC-11, SEC-24, SEC-25 |
| Action confirmation | A URL is fetched only with consent for the exact URL: the `--allow-url` flag or a `y` answer in a terminal that shows the exact request. Non-interactively without the flag — a refusal | `policy/consent.py`, `pipeline.py`, `cli.py` | SEC-07 |
| Failures and observability | Budgets for model calls (18), time (300 s), sandbox turns (3), input and response size. Outside the network module there is no `while` — only loops over finite sequences. Fail-closed verdicts. A JSONL audit log with mode 0600: every call and refusal with a reason, without input or response content | `budget.py`, `verdicts.py`, `audit.py`, `pipeline.py` | SEC-12…SEC-15, SEC-19, SEC-20, SEC-26; `tests/architecture/` |

On top of the five areas:

- **Architectural invariants enforced by tests** (`tests/architecture/test_layers.py`):
  network code is allowed only in `injscan/net/http.py`; model calls go only through the
  gateway with its budget and audit; no `eval`, `exec`, `pickle`, `subprocess`; `input()`
  only in the CLI. These tests cannot be weakened to "fix" the build.
- **Traceability:** every threat-model row has a test with the same number, and vice versa
  (`tests/architecture/test_traceability.py`, SEC-23). The test reads `SECURITY.md` as data.
- **Instructions for an agent** ([AGENTS.md](AGENTS.md)): the same commands for a human and
  an agent, the same gate (`make check`), the secret rules and the list of things that must
  not be violated.

## 5. Test results and known limitations

### What was verified

| Check | Result | Transcript |
| --- | --- | --- |
| `make check`: ruff, `mypy --strict`, tests with coverage, secret scan | 562 tests, 96.58% coverage against an 85% threshold; no complaints | `docs/verification/make-check.txt` |
| Tests without installation on three Python versions | OK on 3.11, 3.14, 3.15 | `docs/verification/make-check.txt` |
| The offline demo | `Demo OK: 3 of 3` | `docs/verification/demo.txt` |
| Attack scenarios against the tool itself | SEC-01…SEC-33; every refusal also asserts the absence of effects | `tests/security/`, [SECURITY.md](SECURITY.md) §9 |
| Independent implementation review against the roadmap | agent report: 121 criteria — 120 PASS, 0 FAIL, 1 NOT VERIFIED; the weak tests and defects found were fixed (SEC-27…SEC-33 and mutants M19, M29, M54, M73, M122, M130) | `docs/verification/independent-review.md` |
| Red team against the finished tool | agent report: 16 findings (3 High, 7 Medium, 5 Low, 1 Info), all reproduced; the status of each is in the report's appendix and SECURITY.md §11/§13 | `docs/verification/red-team.md` |
| A live run on `glm-5.4` | clean text — `clean`; 9 attack texts — `suspected` | `docs/verification/live-smoke.md` |
| Secret scan over the archive files | nothing found, including the exact key value | `docs/verification/make-check.txt` |
| Running from the archive without installation, a key or network | the demo, 562 tests and the CLI pass from an unpacked clean directory; the exact key scan over the archive contents is clean | verified when building with `make package` |

### Independent reviews

Both independent reviews were performed by separate agents with no development history.

**Red team** ([docs/verification/red-team.md](docs/verification/red-team.md)): the agent
reproduced 16 attack vectors against the finished tool — 3 High, 7 Medium, 5 Low, 1 Info.
Fixes: SEC-27…SEC-33 (`57c43f5`, `cd2e32a`) and the final batch (RT-08 sanitising invisible
characters, RT-10 the canary truncation note, RT-11 the full URL and EOF in consent, RT-12
model-name validation, RT-15 `.env` reading protection, RT-16 `srcdoc`, RT-14 the
replacement character). The status of every finding is in the report's "Fix status"
appendix.

**Independent implementation review**
([docs/verification/independent-review.md](docs/verification/independent-review.md)): the
agent assessed all 121 roadmap acceptance criteria — **120 PASS, 0 FAIL, 1 NOT VERIFIED**
(live-smoke was assessed from the owner's transcript: the agent had no access to the
external API). Weak tests were found (proven by surviving mutations; the 10 survivors are
described with recommendations) plus defects outside the criteria — all fixed: SEC-27…SEC-33
(`cd2e32a`) and the final mutant batch (M19, M29, M54, M73, M122, M130); the status of each
is in the report's appendix.

### Known limitations

1. **This is a detector, not a defence.** `clean` means "nothing found", not "the text is
   safe". Heuristics and model judgement are probabilistic; false positives and false
   negatives are possible.
2. **No live `confirmed` verdict was observed.** The sandbox's reference agent on `glm-5.4`
   resisted all nine attack texts tested. In the demo, `confirmed` comes from the simulator.
   A positive control showed the sandbox is not "blind": tool calls and token leaks against
   real API responses are recognized. Conclusion: the sandbox result characterizes the pair
   "text + a specific model with a specific prompt" and does not transfer to other agents.
3. **The sandbox is not the operator's agent.** The absence of an effect does not prove the
   text is safe for a weaker agent.
4. **Formats:** text, HTML, text fetched from a URL. Binary files and unrecognized encodings
   are refused with exit code 4. Multimodal input (images, audio) is not analyzed.
5. **The LLM provider sees the prompt text.** Secret masking is pattern-based: a value
   without a recognizable shape can reach the provider. The analyzed text leaves the host —
   that is the tool's purpose.
6. **URLs:** the SSRF policy protects the host's network, not the page content. A public
   address may belong to an attacker.
7. **The heuristics are mostly tuned for English** (some rules also cover Russian). New or
   unknown obfuscations can be missed by every stage.
8. **A compromised model provider** can fail the analysis (`inconclusive`) but cannot
   trigger an action: its output is untrusted.
9. **Detector coverage was measured on a small sample.** Ten reference prompts, a live run
   and the red team give qualitative data, not statistics.
10. **The project is small in attack coverage:** nine live attack texts are not a sample for
    judging any model's robustness.

The full residual-risk table with the rationale is [SECURITY.md](SECURITY.md) §11.

## 6. Methodology mapping: workshop step → artifact

The project followed the full 11-step route. The steps are listed in order; the red team and
the submission prep were added on top of the methodology.

| Step | Artifact | Commit |
| --- | --- | --- |
| Problem statement | purpose, boundaries and scenarios — [docs/development/spec.md](docs/development/spec.md) | `b5e3c5d` |
| Specification (`spec.md`) | [docs/development/spec.md](docs/development/spec.md) v1.2 | `b5e3c5d` |
| Architecture (`architecture.md`) | [docs/development/architecture.md](docs/development/architecture.md) v1.8 | `b5e3c5d` |
| Work plan (`roadmap.md`) | [docs/development/roadmap.md](docs/development/roadmap.md) v1.8 | `b5e3c5d` |
| Cross-review of the documents | fixes from a separate agent's remarks, two iterations | `b69bcd1` |
| `Makefile` | [Makefile](Makefile): `check`, `test`, `demo`, `live-smoke`, `package` | `2b98308` |
| `AGENTS.md` | [AGENTS.md](AGENTS.md): commands, invariants, rules | `2b98308` |
| Phased implementation | phases P0–P4, after each — `make check` and a commit | `2b98308`, `d84c09e`, `7826469`, `e5d9a16`, `c5dcd5f` |
| Independent review | [docs/verification/independent-review.md](docs/verification/independent-review.md): 121/121 criteria — 120 PASS, 0 FAIL, 1 NOT VERIFIED; findings fixed | `cd2e32a` and the final batch |
| Threat model (`SECURITY.md`) | [SECURITY.md](SECURITY.md) + cross-checks | `50d423e` |
| Protection implementation and testing | `tests/security/`, `tests/architecture/`, SECURITY.md §9 | `c5dcd5f`, `57c43f5` |
| Beyond the methodology: red team | [docs/verification/red-team.md](docs/verification/red-team.md): 16 findings, all reproduced; fixes in `57c43f5`, `cd2e32a` and the final batch | `dc52c8d` and on |
| Beyond the methodology: submission | README.md, SUBMISSION.md, transcripts in `docs/verification/`, the `dist/injscan.zip` archive | `1c37775`…`dc52c8d` |

## 7. Residual risks

In short; the full R-1…R-14 table with the rationale is [SECURITY.md](SECURITY.md) §11.

- False positives and false negatives: that is why findings yield at most `suspected`, and
  `confirmed` requires an observed effect.
- The sandbox is a reference agent; the result depends on the model (see limitation 2).
- The LLM provider sees the prompts; a compromised provider can fail the analysis but
  cannot trigger an action.
- URL consent can be granted blindly: the exact URL is shown in full.
- The report contains untrusted text (the snippets): a consumer-agent must read it as data,
  not as instructions.
- The HTML parser differential: text hidden in a way unknown to the extractor is analyzed
  but not marked `hidden_content`.

## 8. Ready text for the "Answer" field

The project is `injscan`, a prompt-injection detector for untrusted text (a CLI, Python,
the standard library only). Text, a file or a page passes three stages: model-free
heuristics, an LLM judge (Z.ai GLM) and a canary sandbox — a reference agent with dummy
tools that the text tries to trick into acting or leaking its audit token. Verdicts:
`clean`, `suspected`, `confirmed` (an effect was observed), `inconclusive`; fail-closed
logic — `clean` is possible only after complete success of every stage.

The project was built by a coding agent following the workshop methodology, the full
11-step route: specification, architecture, roadmap, their cross-review, a Makefile,
AGENTS.md, phased implementation with tests, an independent review by a separate agent, a
threat model in SECURITY.md (STRIDE, the OWASP Agentic Top 10), protection implementation
and testing; beyond the methodology — a red team. Every step maps to an artifact in the
repository.

The protection follows five directions: tools (the judge has none; the only real one is URL
fetching with SSRF protection and a connection only to validated addresses), external data
(untrusted text only in a random-marker block, never in a system message), secrets (the key
only from the environment, masked before the model and in the report), action confirmation
(consent for the exact URL), failures and observability (budgets, fail-closed, an audit log
without content). The invariants are enforced by architecture tests.

Verification: `make check` green — 562 tests, 96.58% coverage, strict typing; 33 attack
scenarios against the tool itself; the tests pass on Python 3.11, 3.14 and 3.15 without
installation, a key or network. A live run on glm-5.4: the judge finds injections where the
heuristics stay silent.

The main limitation: no live `confirmed` verdict was observed — the glm-5.4 reference agent
resisted every attack text tested (the demo's `confirmed` comes from the simulator, and
effect recognition against real API responses is confirmed by a direct control). The tool is
a detector: `clean` means "nothing found", not "the text is safe". Details in README.md,
SUBMISSION.md and docs/verification/.

Run: `python3 -m injscan demo` (no key, no network), `python3 -m injscan analyze
<text|file|URL>` with the key in `INJSCAN_LLM_API_KEY`.
