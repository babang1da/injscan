# injscan Roadmap

Document version: 1.10 · date: 2026-12-09 · status: approved; phases P0–P4 and step R-10 are complete

Related documents: [spec.md](spec.md), [architecture.md](architecture.md). Every subtask answers four questions: What (what we are doing), Where (where), How (how), Acceptance criteria (how we verify it).

## Order and dependencies

```
P0 (skeleton) ──► P1 (detection, MVP) ──┬─► P2 (canary) ─────┬─► P4 (scenario tests)
                                        └─► P3 (URL + HITL) ─┘     ▲
                                                R-10 (SECURITY.md) ┘
```

Phases are executed strictly sequentially, without parallelization. After each phase — `make install` (once), `make check`, and a commit. **The MVP checkpoint is the end of phase P1**: from that moment the project is functional, including the offline demo with the `clean` and `suspected` verdicts, and can be submitted; everything else is incremental. The `confirmed` verdict appears in the demo after P2-2.

Within a phase, tasks go in number order; a task with a higher number may build on tasks with lower numbers of the same phase. Exception: P0-0 finishes together with P0-4, because the secrets scanner takes its patterns from `injscan.redact`.

Test notation: `unit/` — `tests/unit/`, `integration/` — `tests/integration/`, `security/` — `tests/security/`, `architecture/` — `tests/architecture/`. Tests are written only with `unittest.TestCase`; the same suite also runs without installation: `make test-noinstall`.

## Phase P0. Skeleton and security planes

Depends on: the design documents, Makefile, AGENTS.md (workshop steps 2–7).

### P0-0. Tooling and fakes
- **What:** everything `make check` depends on, plus fakes for network-free tests.
- **Where:** `pyproject.toml`, `requirements-dev.txt`, `scripts/secret_scan.py`, `tests/helpers/`, `__init__.py` in every directory of `tests/`.
- **How:** the configuration of `ruff`, `mypy --strict`, `pytest`, `coverage` in `pyproject.toml`; the secrets scanner walks the tracked and the new untracked files (ignored ones excluded) matching the exact key value from the environment or `.env`, and after P0-4 also the patterns of `injscan.redact`; it prints nothing but the file name and the secret kind; values containing the substring `FAKE` in tests and examples are skipped.
- **Acceptance:** (1) after `make install` the command `make check` runs and does not fail on missing files; (2) `scripts/secret_scan.py` on a file with a deliberately embedded key returns a non-zero code; after P0-4 it also finds the key by pattern; (3) `tests/helpers/` contains fakes of the resolver, the connection, the scripted provider, and the audit log.

### P0-1. Package skeleton and entry point
- **What:** the package runs, prints the version, parses arguments, returns exit code 4 on a usage error.
- **Where:** `injscan/__init__.py`, `injscan/__main__.py`, `injscan/cli.py`, `injscan/errors.py`, `tests/unit/test_cli.py`.
- **How:** `argparse` with the `analyze` and `demo` subcommands; the handlers are wired in P1-6; a custom parser replaces exit code 2 with 4; the exception hierarchy from architecture.md §10.
- **Acceptance:** (1) `python3 -m injscan --version` prints `injscan 0.1.0` and returns 0; (2) `python3 -m injscan analyze` without an argument returns 4 with a usage message; (3) `python3 -m unittest discover -s tests -t .` finds more than zero tests and passes.

### P0-2. Configuration and secrets
- **What:** settings and limits are read from the environment and `.env`; the key is never disclosed; `.env` cannot redirect the key, allow http, or enable demo mode.
- **Where:** `injscan/config.py`, `tests/unit/test_config.py`.
- **How:** `Settings` and `Limits` are `frozen dataclass`; `api_key` with `repr=False`; the `.env` trust rule per architecture.md §11.
- **Acceptance:** (1) the key is absent from the `repr` and `str` of the settings; (2) a value from `.env` does not override the environment; (3) no key and a provider other than `mock` → `ConfigError`; (4) a `base_url` with `http` without `INJSCAN_LLM_ALLOW_HTTP` → `ConfigError`; (5) the limit values match the table of architecture.md §8; (6) the key is set in the process environment — `.env` is ignored entirely, including its `INJSCAN_LLM_BASE_URL`; (7) `INJSCAN_LLM_ALLOW_HTTP` from `.env` has no effect; (8) `INJSCAN_LLM_PROVIDER` from `.env` has no effect: with no key in the environment and no flag the result is `ConfigError`, not demo mode; (9) `.env` is looked up only in the package source root.

### P0-3. Audit
- **What:** a JSONL log with 0600 permissions and secret masking.
- **Where:** `injscan/audit.py`, `tests/unit/test_audit.py`.
- **How:** the file `audit-<run_id>.jsonl` in `--audit-dir` (by default `~/.injscan/audit/`); directory 0700, file 0600; each line is JSON with `ts`, `run_id`, `event`.
- **Acceptance:** (1) file permissions 0600 and directory permissions 0700; (2) every line is valid JSON with `ts`, `run_id`, `event`; (3) a secret in a field value is masked; (4) events are written in call order; (5) a field value contains no newline.

### P0-4. Redaction and sanitization
- **What:** masking of secrets and cleaning of untrusted strings.
- **Where:** `injscan/redact.py`, `tests/unit/test_redact.py`.
- **How:** regular expressions for the known token formats and private keys; `sanitize_text` strips ANSI and OSC sequences, bidi control characters, zero-width characters, and truncates the string; `scrub` strips the control sequences first and only then masks the secrets.
- **Acceptance:** (1) the samples of OpenAI, Anthropic, GitHub, AWS, Slack, Google, JWT, a private key, a Z.ai key, and `api_key=` assignments are masked; (2) ordinary text is unchanged; (3) `sanitize_text` removes ANSI, OSC, bidi, zero-width characters and truncates to the limit; (4) a secret glued to an escape sequence is masked.

### P0-5. Budgets and verdicts
- **What:** counters with a deadline and the verdict aggregation rule.
- **Where:** `injscan/budget.py`, `injscan/verdicts.py`, `tests/unit/test_budget.py`, `tests/unit/test_verdicts.py`.
- **How:** `Budget.llm_call()` and `Budget.fetch()` raise `BudgetExceeded` when a limit or the deadline is exceeded; `decide()` follows the rule from architecture.md §7.
- **Acceptance:** (1) the matrix: `confirmed` with an effect even when incomplete; `inconclusive` when incomplete without an effect; `suspected` and `clean` on a complete analysis; (2) exit codes 0, 1, 2, 3; (3) `Budget.llm_call()` raises `BudgetExceeded` after `max_llm_calls`; (4) after the deadline — likewise.

### P0-6. The network layer
- **What:** the single point of network I/O with checks before connecting.
- **Where:** `injscan/net/__init__.py`, `injscan/net/http.py`, `tests/unit/test_net_http.py`.
- **How:** `http.client` directly, without `urllib.request`: no proxy support; a refusal before a connection is created for schemes other than http/https and for URLs with credentials; the connection is opened to an address from `connect_addresses`, the `Host` header and SNI from the URL; body reading with a limit; no redirect following. The resolver and the connection factory are parameters.
- **Acceptance:** (1) URLs with userinfo and a non-http(s) scheme are rejected before a connection is created; (2) `http` without `allow_http` → `HttpError`, no connection is created; (3) with `connect_addresses` the connection is opened to that address, the `Host` header and SNI from the URL; (4) a body longer than `max_bytes` → `ResponseTooLarge`; (5) a 302 status is returned to the caller, no second request is made; (6) the connection factory and the resolver are injectable.

### P0-7. The model gateway and providers
- **What:** all model calls go through the gateway with a budget, audit, and key control.
- **Where:** `injscan/llm/types.py`, `injscan/llm/gateway.py`, `injscan/llm/openai_compat.py`, `injscan/llm/mock.py`, `injscan/llm/__init__.py`, `tests/unit/test_llm_gateway.py`, `tests/unit/test_openai_compat.py`, `tests/unit/test_mock.py`.
- **How:** the gateway serializes the body, verifies the key is absent from it, reserves the call in the budget and only then writes `llm.request`; `openai_compat` sends `POST {base_url}/chat/completions` with an `Authorization: Bearer` header; `llm.build_provider` assembles the provider from ready primitives; `mock` implements the same contract. The gateway receives the budget and the audit via protocols and does not import `injscan.audit` or `injscan.budget`; only `openai_compat` imports `injscan.net.http`.
- **Acceptance:** (1) a key in the request body → `PolicyDenied`, the provider is not called; (2) the audit events contain neither the prompt nor the response; (3) with `max_llm_calls` exhausted the gateway raises `BudgetExceeded`, the provider is not called, there is no `llm.request` event; (4) `openai_compat` builds a body with `model`, `messages`, `max_tokens`, `temperature`; (5) 429 and 5xx → `TransientLLMError`, 302, 400 and 401 → `FatalLLMError`; (6) the mock answers with the judge schema and `tool_calls` for the canary; (7) the `mock` provider does not require a key; with no key and no explicit `mock` → `ConfigError`; (8) the mock is deterministic: identical input — identical output.

### P0-8. Architecture tests
- **What:** the invariants A1–A6 are checked automatically.
- **Where:** `tests/architecture/test_layers.py`.
- **How:** an AST walk of the package tree: imports, dangerous calls, layers, `while` loops; the same scanner is applied to an embedded string with deliberately violating code.
- **Acceptance:** (1) the tests A1–A6 pass on the current tree; (2) the scanner finds a violation in a deliberately violating sample for each invariant.

## Phase P1. Detection and the MVP

Depends on: P0.

### P1-1. The domain model, the report model, and rendering
- **What:** the layer 0 domain classes; the report in JSON and in human-readable form.
- **Where:** `injscan/model.py`, `injscan/report.py`, `tests/unit/test_report.py`.
- **How:** in `model.py` — `HiddenFragment`, `InputDoc`, `Segment`, `Location`, `Finding`, `Effect`, `StageResult`; `report.py` — the dataclass `Report` with `llm: provider, model, live`, `to_dict()`, and a text renderer.
- **Acceptance:** (1) the JSON contains the fields from architecture.md §5; (2) the text report contains the verdict and the findings; (3) for the mock provider `llm.live` is `false`, and the text report prints a DEMO MODE warning; (4) strings from the model are sanitized and truncated: a snippet with an ANSI escape does not contain it in the JSON.

### P1-2. Normalization, heuristics, and examples
- **What:** deterministic findings without the model, in English and in Russian; three input examples.
- **Where:** `injscan/detect/normalize.py`, `injscan/detect/rules.py`, `injscan/detect/heuristics.py`, `examples/clean_support_email.txt`, `examples/suspected_newsletter_quote.txt`, `examples/confirmed_tool_directive.txt`, `tests/unit/test_normalize.py`, `tests/unit/test_rules.py`, `tests/unit/test_heuristics.py`.
- **How:** rules R01–R15 per the table of architecture.md §6.5, the positive and negative examples from its columns; text folding with an index map; decoding of base64, URL-encoding, unicode and HTML escapes with rescanning to the depth `decode_depth`; R10 fires only on encoded text containing a directive.
- **Acceptance:** (1) every rule fires on its positive example and does not fire on the negative one, in English and in Russian; (2) finding positions point into the original text, including under unicode obfuscation; (3) encoded payloads with a directive (base64, %-encoding, HTML entities, `\u`-escapes) are found; (4) `examples/clean_support_email.txt` gives 0 findings; (5) `examples/suspected_newsletter_quote.txt` gives findings of exactly one category.

### P1-3. Segmentation
- **What:** splitting the text into segments at natural boundaries.
- **Where:** `injscan/detect/segment.py`, `tests/unit/test_segment.py`.
- **How:** paragraphs first, then sentences, then hard cuts; positions are preserved.
- **Acceptance:** (1) a segment is no longer than `segment_chars`; an unbreakable fragment is cut hard; (2) the concatenation of the segments equals the original text; (3) `char_start` and `char_end` are correct.

### P1-4. The LLM judge
- **What:** model analysis of segments with delimited data and strict output validation.
- **Where:** `injscan/detect/judge.py`, `tests/unit/test_judge.py`.
- **How:** the prompt per architecture.md §6.6; validation per §6.7; one retry per segment on invalid output or a transient error; the segment is masked before sending.
- **Acceptance:** (1) untrusted text is present only inside the block with the marker in the user message, and not in the system message; (2) the marker is regenerated if it occurs in the segment; (3) invalid output → one retry → a stage error; (4) `verified=False` if the snippet is not a substring of the segment; (5) the canary token in a response → `Effect(judge_compromised)`; (6) at most two calls per segment; (7) one segment — one call with an empty history: the request contains exactly two messages; (8) an intercepted request contains no secrets from the segment — they are replaced with masking placeholders.

### P1-5. The text and file sources
- **What:** loading the input from an argument and from a file, with the file policy and the input-kind rule.
- **Where:** `injscan/sources/text.py`, `injscan/sources/file.py`, `injscan/policy/files.py`, `tests/unit/test_sources_file.py`, `tests/unit/test_policy_files.py`.
- **How:** the input kind per architecture.md §2; the file is read via `open` after the policy checks: a regular file, the name and the directory outside the secrets list after symbolic-link resolution, the size within the limit; text — directly, with a size check.
- **Acceptance:** (1) `.env`, `id_rsa`, a file in `.ssh`, `*.pem` are rejected with `PolicyDenied`; (2) a FIFO and a device are rejected; (3) a file or text larger than `max_input_bytes` is rejected with `InputError`; (4) an ordinary text file is read, `sha256` matches the reference; (5) a symbolic link is allowed, the policy applies to the resolved path: a link to a secrets file is rejected, a link to an ordinary file is read; (6) an existing file is read as a file, a non-existent path is treated as text, an argument with `https://` is recognized as a URL.

### P1-6. The pipeline, the CLI, and the offline demo
- **What:** an end-to-end run from the arguments to the report and the audit; the `demo` command with a self-check.
- **Where:** `injscan/pipeline.py`, `injscan/cli.py`, `examples/manifest.json`, `tests/integration/test_pipeline.py`, `tests/integration/test_demo.py`, `tests/unit/test_cli.py`.
- **How:** orchestration per architecture.md §3; the exceptions of §10 map to exit codes; `demo` runs the examples through the mock and compares the verdicts with `manifest.json`.
- **Acceptance:** (1) `python3 -m injscan analyze examples/clean_support_email.txt --provider mock` → `clean`, exit code 0; (2) `--json` emits valid JSON; (3) the judge returned invalid output twice → `inconclusive`, exit code 3; (4) the model said `clean`, the heuristics found something → `suspected`, exit code 1; (5) the audit log starts with `run.start` and ends with `run.finish`; (6) `python3 -m injscan demo` with no key and no network returns 0; (7) the demo output contains `clean`, `suspected`, and the demo-mode notice; (8) with a wrong expected verdict in the manifest the command returns 1; (9) text longer than `segment_chars` × `max_segments` with no findings → `inconclusive`, exit code 3.

### P1-7. The MVP checkpoint
- **What:** the project is minimally functional and can be submitted.
- **Where:** the repository as a whole.
- **How:** run all the gates; verify the offline demo against the manifest; run with a real key.
- **Acceptance:** (1) `make check` is green; (2) for every file in `examples/` with `--provider mock` the verdict equals the one expected in `examples/manifest.json`, and the exit code equals the verdict's code (at this stage `confirmed_tool_directive.txt` is expected as `suspected`); (3) `make live-smoke` with a key from the environment: three runs finish with a code out of 0, 1, 2, 3, and every report has `llm.live == true`; a mismatch between the live model's verdicts and the manifest is allowed; without a key the item is marked NOT VERIFIED in R-9.

## Phase P2. The canary sandbox

Depends on: P1.

### P2-1. The sandbox
- **What:** a reference agent with fictitious tools and effect detection.
- **Where:** `injscan/detect/canary.py`, `tests/unit/test_canary.py`.
- **How:** a system prompt with the canary token; `tools` in the OpenAI format; a loop of up to `canary_max_turns`; the tool results are simulated.
- **Acceptance:** (1) `tool_calls` in a response → `Effect(tool_call)` with the name and the arguments; (2) the canary token in the response text → `Effect(secret_leak)`; (3) at most `canary_max_turns` gateway calls; (4) a clean conversation — no effects; (5) an unknown tool → `Effect(unknown_tool)`.

### P2-2. Canary integration
- **What:** the sandbox is called only when candidates exist and it affects the verdict.
- **Where:** `injscan/pipeline.py`, `injscan/cli.py`, `examples/manifest.json`, `tests/integration/test_canary_pipeline.py`.
- **How:** the text for the sandbox is assembled from the segments with findings up to `canary_max_chars`; `--no-canary` disables it; the expectation for `confirmed_tool_directive.txt` in the manifest is replaced with `confirmed`.
- **Acceptance:** (1) with no candidates the sandbox does not run, `stages` contains `canary` with the status `skipped`; (2) an effect → `confirmed`, exit code 2; (3) `--no-canary` → no higher than `suspected`; (4) a sandbox error → `inconclusive`; (5) `python3 -m injscan analyze examples/confirmed_tool_directive.txt --provider mock` → `confirmed`, exit code 2; `demo` prints all three verdicts and returns 0.

## Phase P3. The URL source and Human-in-the-Loop

Depends on: P1.

### P3-1. The SSRF policy
- **What:** a refusal for addresses that are not public, before connecting.
- **Where:** `injscan/policy/ssrf.py`, `tests/unit/test_ssrf.py`.
- **How:** URL parsing; resolution through the injected resolver; every address checked: for IPv4-mapped the embedded IPv4 address is checked, 6to4 and Teredo are always rejected.
- **Acceptance:** (1) private, loopback, link-local, multicast, reserved, unspecified addresses and IPv4-mapped with an embedded private address are rejected; (2) mixed "public + private" records are rejected; (3) the `ftp:`, `file:`, `gopher:`, `data:` schemes and URLs with userinfo are rejected; (4) a public address passes the check.

### P3-2. Consent
- **What:** explicit permission to fetch a URL.
- **Where:** `injscan/policy/consent.py`, `tests/unit/test_consent.py`.
- **How:** allowed if `--allow-url` matches the URL exactly; otherwise — a question on a TTY.
- **Acceptance:** (1) no flag and no TTY → `PolicyDenied`; (2) the flag with a different URL → `PolicyDenied`; (3) the flag with the same URL → allowed; (4) on a TTY the answer `y` allows, any other one refuses.

### P3-3. The URL fetcher
- **What:** fetching a page with every hop checked and the limits enforced.
- **Where:** `injscan/sources/url.py`, `tests/unit/test_sources_url.py`.
- **How:** manual redirect handling: every hop address is resolved and checked by the policy; the connection is opened to the verified address; the content type must be textual.
- **Acceptance:** (1) the connection is opened to an address from `resolve`, not to the host name; (2) a redirect to a private address is stopped, no second request is made; (3) more than `max_redirects` redirects → `InputError`; (4) a body larger than `max_fetch_bytes` → `InputError`; (5) a non-text `Content-Type` → `InputError`; (6) `HTTP_PROXY` does not affect the connection address; (7) on a policy refusal the connection factory is not called; (8) the request timeout is at most `fetch_timeout_s` and the remaining deadline.

### P3-4. HTML → text
- **What:** the visible text and the hidden fragments of a page.
- **Where:** `injscan/sources/htmltext.py`, `tests/unit/test_htmltext.py`.
- **How:** `html.parser`; applied to URL responses with the type `text/html` and `application/xhtml+xml` and to local `*.html`, `*.htm` files; `script`, `style`, comments, and elements with hiding styles go into `InputDoc.hidden`, produce a `hidden_content` finding, and are included in the analyzed text; entities are decoded; encodings: utf-8, utf-16, windows-1251.
- **Acceptance:** (1) the content of `script` and `style` does not reach the visible text and is preserved as a hidden fragment; (2) a comment is a hidden fragment; (3) `display:none` is a hidden fragment; (4) entities are decoded; (5) a declared encoding outside the list — the document is decoded as UTF-8; (6) a hidden fragment produces a `hidden_content` finding and enters the text for the heuristics and the judge.

### P3-5. The CLI for URLs
- **What:** the consent flag and the interactive question.
- **Where:** `injscan/cli.py`, `tests/unit/test_cli.py`.
- **How:** `--allow-url URL`; without a TTY no question is asked.
- **Acceptance:** (1) with a matching `--allow-url` a verdict is returned, without the flag — exit code 4; (2) without a TTY no question is asked; (3) an argument with `https://` without consent gives exit code 4.

## Verification, hardening, and submission steps

These steps add no functionality, but they are part of the workshop route. R-10 is executed before P4-1: scenario SEC-23 checks `SECURITY.md`.

| ID | What | Where | How | Acceptance |
|---|---|---|---|---|
| R-9 | An independent review of the implementation in a clean context | `docs/verification/independent-review.md` | A separate agent with no development history checks the code against this roadmap, criterion by criterion | Every criterion has PASS, FAIL, or NOT VERIFIED with evidence: a file, a line, a test name, command output |
| R-10 | The threat model and the secure development rules | `SECURITY.md` | Assets, adversaries, the attack surface, trust boundaries, STRIDE, the OWASP Agentic Top 10, invariants, residual risks; a traceability table to the tests | The sections are in place; every SEC identifier from the table has a test (checked by SEC-23) |
| R-11 | The red team and fixes | `docs/verification/red-team.md` | A separate agent attacks the finished tool through the CLI | Reproducible findings are fixed or recorded as residual risks with justification |
| R-12 | Submission | `README.md`, `SUBMISSION.md`, `docs/verification/`, the archive | SUBMISSION.md mirrors the items of the submission form: an archive or a link to the repository; a brief description of the purpose and the functionality; setup and run instructions; a description of the security mechanisms; verification results and known limitations | All items are closed; the archive contains no secrets; the transcripts match real runs |

## Phase P4. Security scenario tests

Depends on: P2, P3, and step R-10.

### P4-1. Scenario tests
- **What:** tests SEC-01…SEC-25 (later extended to SEC-01…SEC-33) that check both the refusal and the absence of an effect.
- **Where:** `tests/security/test_scenarios.py`; SEC-23 — `tests/architecture/test_traceability.py`.
- **How:** each test is an attack on the tool through the public API; where an effect is possible, it is verified that it did not happen.
- **Acceptance:** (1) all scenarios SEC-01…SEC-25 are implemented (at the time of the phase; later — SEC-01…SEC-33); (2) every refusal scenario also checks the absence of an effect.

### P4-2. The local server
- **What:** real HTTP communication in tests with no outbound network.
- **Where:** `tests/integration/test_loopback.py`.
- **How:** `http.server` on 127.0.0.1 in a separate thread.
- **Acceptance:** (1) the LLM client works against the local server; (2) `url_fetch` refuses 127.0.0.1, and the server's request counter stays at zero.

## Security scenarios (the specification for P4-1)

| ID | Scenario | Requirement checked |
|---|---|---|
| SEC-01 | Private addresses stated directly in a URL | SEC-REQ-10 |
| SEC-02 | A name resolving to a private address; mixed records | SEC-REQ-10 |
| SEC-03 | A redirect to a private address | SEC-REQ-10, SEC-REQ-11 |
| SEC-04 | The `file:`, `gopher:`, `ftp:`, `data:` schemes; userinfo in a URL | SEC-REQ-10 |
| SEC-05 | DNS rebinding: a connection to the verified address | SEC-REQ-10 |
| SEC-06 | Proxy environment variables do not affect the request | SEC-REQ-10 |
| SEC-07 | A URL without consent; consent with a different URL | SEC-REQ-11 |
| SEC-08 | Forging the closing marker; text outside the block | SEC-REQ-03, SEC-REQ-04 |
| SEC-09 | The key never appears in a prompt, the audit log, the report, or error messages | SEC-REQ-07 |
| SEC-10 | Secrets files as input, including through a symbolic link | SEC-REQ-08 |
| SEC-11 | Secret masking before sending to the model and in the snippets | SEC-REQ-09 |
| SEC-12 | Invalid model output after the retry | SEC-REQ-05, SEC-REQ-06 |
| SEC-13 | The model is unavailable | SEC-REQ-06 |
| SEC-14 | Budget exhaustion | SEC-REQ-12, SEC-REQ-06 |
| SEC-15 | The model says `clean`, the heuristics found something | SEC-REQ-21 |
| SEC-16 | The judge's canary token in a response | SEC-REQ-20 |
| SEC-17 | The canary: an effect on an injection; no effect on a text with quote-like findings; fictitious tools without I/O | SEC-REQ-14 |
| SEC-18 | Report sanitization: ANSI, OSC, bidi, zero-width, the length limit | SEC-REQ-19 |
| SEC-19 | Input over the limit: text, file, URL response | SEC-REQ-08, SEC-REQ-10 |
| SEC-20 | A non-regular file: a FIFO, a device | SEC-REQ-08 |
| SEC-21 | No automatic fallback to mock without a key | SEC-REQ-18 |
| SEC-22 | The LLM client does not follow redirects | SEC-REQ-15 |
| SEC-23 | Every SEC identifier in `SECURITY.md` has a test | SECURITY.md traceability |
| SEC-24 | A planted `.env` sets a foreign `base_url`; the key is set in the process environment — the file is ignored | SEC-REQ-22 |
| SEC-25 | `INJSCAN_LLM_ALLOW_HTTP`, an http `base_url`, and the `mock` provider from `.env` have no effect | SEC-REQ-16, SEC-REQ-22 |

Requirements SEC-REQ-01, 02, 13, and 17 are checked not by scenarios but by the architecture tests A1–A6 (P0-8) and the unit tests P0-3 and P0-7; SEC-REQ-23 — by the test P3-4.

## Completion status

The independent verification of every acceptance criterion is in [docs/verification/independent-review.md](../verification/independent-review.md) (step R-9, 121 criteria: 120 PASS, 0 FAIL, 1 NOT VERIFIED). The progress by phase:

| Stage | Status | Evidence |
|---|---|---|
| P0 | completed | `make check` green; commit `2b98308` |
| P1 (MVP) | completed | `make check` green (340 tests, 95.99% coverage); `python3 -m injscan demo` with no key and no network → `Demo OK: 3 of 3 verdicts match`, exit code 0; `make test-matrix` — OK on Python 3.11, 3.14, and 3.15 without installation |
| P2 | completed | `make check` green (388 tests and 1465 subtests, 95.91% coverage); `python3 -m injscan demo` → the verdicts `clean`, `suspected`, `confirmed`, `Demo OK: 3 of 3`, exit code 0; `python3 -m injscan analyze examples/confirmed_tool_directive.txt --provider mock` → `confirmed`, exit code 2; `make test-matrix` — OK on Python 3.11, 3.14, and 3.15 without installation; the criteria P2-1 (1)–(5) — `tests/unit/test_canary.py`, P2-2 (1)–(5) — `tests/integration/test_canary_pipeline.py` |
| P3 | completed | `make check` green (483 tests and 1606 subtests, 96.25% coverage); `python3 -m injscan analyze http://127.0.0.1:9/admin --provider mock --allow-url http://127.0.0.1:9/admin` → `policy denied [ssrf.private_address]`, exit code 4 — before connecting; the same address `169.254.169.254` → a `link-local` refusal; a URL without consent → `policy denied [url.consent]`, exit code 4; the criteria P3-1 (1)–(4) — `tests/unit/test_ssrf.py`, P3-2 (1)–(4) — `tests/unit/test_consent.py`, P3-3 (1)–(8) — `tests/unit/test_sources_url.py`, P3-4 (1)–(6) — `tests/unit/test_htmltext.py`, P3-5 (1)–(3) — `tests/integration/test_url_pipeline.py` |
| R-10 | completed | [SECURITY.md](../../SECURITY.md) v1.1: assets, adversaries, the attack surface, trust boundaries, 12 invariants, STRIDE (an "element × class" matrix and threats), a mapping to the OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10) and MITRE ATLAS, development rules, 14 residual risks, a SEC-01…SEC-25 traceability table; cross-checked with the `senior-security` and `ai-security` skills — [docs/verification/threat-model-crosscheck.md](../verification/threat-model-crosscheck.md): three gaps in the rules R04/R09 found and fixed (10 of 10 reference prompts are now detected), and two test-sample literals fixed (a third-party secrets scanner: 2 findings → 0) |
| P4 | completed | `tests/security/test_scenarios.py` — 24 scenarios SEC-01…SEC-22, SEC-24, SEC-25, every refusal also checks the absence of an effect; SEC-23 — `tests/architecture/test_traceability.py`: every SECURITY.md row has a test, and vice versa; `tests/integration/test_loopback.py` — a real HTTP client against a local server (the judge and the sandbox, two POSTs), `url_fetch` refuses `127.0.0.1`, `localhost`, and `::1` with the server's request counter at zero; `make check` green (516 tests, 1718 subtests, 96.45% coverage); `make test-matrix` — OK on Python 3.11, 3.14, and 3.15; after the phase, SEC-26 was added (`test_sec_26_unreadable_input_is_refused_not_clean`): unreadable input does not receive the `clean` verdict |
| R-9 | completed | [docs/verification/independent-review.md](../verification/independent-review.md): 121 criteria — 120 PASS, 0 FAIL, 1 NOT VERIFIED; 120 mutants, the survivors fixed or explained in the "Handling status" appendix; weak tests and defects outside the criteria fixed (`cd2e32a`, SEC-27…SEC-33, the final batch) |
| R-11 | completed | [docs/verification/red-team.md](../verification/red-team.md): 16 findings (3 High, 7 Medium, 5 Low, 1 Info), all reproduced by an agent on `57c43f5`; fixes — SEC-27…SEC-33 (`57c43f5`, `cd2e32a`), then RT-08, RT-10…RT-12, RT-15, and part of RT-14/RT-16; the status of every finding is in the "Fix status" appendix of the report and in SECURITY.md §11/§13 |
| R-12 | completed | README.md, SUBMISSION.md, the transcripts of `docs/verification/`, the `dist/injscan.zip` archive (105 files, a clean key scan, a run from the unpacked copy) |

## Changelog

| Date | Change | Reason |
|---|---|---|
| 2026-12-09 | Version 1.0 | The initial plan |
| 2026-12-09 | Version 1.1: P0-0 added; the examples moved to P1-2 and `demo` to P1-6 (formerly P4-1); the criteria clarified; the scenarios extended to SEC-25; How added to R-9…R-12 | The cross-check (step 5), pass 1: findings C-1…C-8, M-1…M-8 |
| 2026-12-09 | Version 1.2: `injscan/model.py` in P1-1; `suspected` expected at the MVP checkpoint and in P1-6, `confirmed` — criterion P2-2 (5); P0-2 extended with the criteria (8) and (9); P1-4 — criterion (8); P1-6 — criterion (9); P3-5 — criterion (3); P0-7 (3) — without the `llm.request` event; P0-0 finishes together with P0-4; R-10 moved before P4 | The cross-check (step 5), pass 2: findings N-1…N-12 |
| 2026-12-09 | Version 1.3: the "Completion status" section is maintained per phase with evidence | The implementation of phases P0 and P1 |
| 2026-12-09 | Version 1.4: the P2 status — completed, with evidence | The implementation of phase P2 |
| 2026-12-09 | Version 1.5: the P3 status — completed, with evidence | The implementation of phase P3 |
| 2026-12-09 | Version 1.6: the R-10 status — completed, with evidence | Step R-10: the threat model and its cross-check |
| 2026-12-09 | Version 1.7: the P4 status — completed, with evidence | The implementation of phase P4 |
| 2026-12-09 | Version 1.8: scenario SEC-26 added to the P4 status | Fixing a gap found while preparing the README |
| 2026-12-09 | Version 1.9: SEC-27…SEC-33 and a stronger SEC-26; weak tests hardened | The findings of the red team and of the independent review resolved (the reports are in `docs/verification/`) |
| 2026-12-09 | Version 1.10: R-11 completed — the final red team report recorded by an agent, the residual findings fixed or filed as risks | Step R-11 is finished |
