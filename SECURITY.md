# injscan security: threat model and development rules

Document version: 1.6 · date: 2026-12-09 · status: cross-reviewed (§12); scenarios are backed by tests (§9); journal at the end

Related documents: [spec.md](docs/development/spec.md) (requirements SEC-REQ-01…23), [architecture.md](docs/development/architecture.md) (how the mechanisms work), [roadmap.md](docs/development/roadmap.md) (order of work). This document answers the question "what can go wrong and why it will not": assets, threat actors, attack surface, trust boundaries, invariants, STRIDE, a mapping to the OWASP Top 10 for Agentic Applications 2026, and residual risks.

How this document was created. The project, including this file, was developed by a coding agent against a specification. The threat model was built from the code and the specification, then independently cross-reviewed (journal in §12); the implementation was verified against the roadmap by a separate agent with no development history, and the finished tool was attacked by yet another agent; their findings were fixed (scenarios SEC-27…SEC-33, journal in §13). Both final reports are attached in `docs/verification/`.

## 1. Scope and assumptions

`injscan` is a CLI tool: it reads untrusted text (an argument, a file, a page fetched by URL), runs it through heuristics, an LLM judge and a canary sandbox, and prints a report with a verdict. It is a **detector**, not a protection mechanism: the `clean` verdict means "no signs found", not "the text is safe".

Assumptions:

- The operator running the command is trusted: the command arguments are their will. The exception is the input text itself: it is treated as data even when typed manually.
- The Python interpreter, the standard library and the OS are not compromised. There are no third-party runtime dependencies — a deliberate decision that shrinks the supply-chain surface.
- The LLM provider is trusted as a communication channel but not as a source of instructions: everything that comes from the model is untrusted.
- Everything else — input, files, URL responses, DNS, environment variables, `.env` — is untrusted.

Out of scope: physical access to the machine, OS and interpreter compromise, an attacker with the same user's rights (they can read both `.env` and the audit log), and deliberate protection weakening by the operator themselves (they can disable the sandbox with the `--no-canary` flag).

## 2. Assets

| ID | Asset | Where it lives | What counts as an incident |
|---|---|---|---|
| A1 | The LLM API key | process environment or `.env`; run memory; the `Authorization` header of a single request | appearing in a prompt, request body, log, report, error message, settings `repr`, repository, archive |
| A2 | Secret files on disk | `.env`, key files, cloud credentials (`~/.ssh`, `~/.aws`, etc.) | being read as input; contents leaking to the provider or into the report |
| A3 | The host's local and internal network | `127.0.0.0/8`, RFC 1918, link-local, cloud metadata (`169.254.169.254`) | a tool-initiated request to a non-public address |
| A4 | Operator consent | the `--allow-url` flag or a terminal answer | fetching a URL without explicit consent |
| A5 | Report trustworthiness | verdict, findings, effects | `clean` on incomplete analysis; `confirmed` without an observed effect; findings lost on error |
| A6 | Audit log integrity and secrecy | `audit-<run_id>.jsonl`, mode 0600 | a missed action or refusal; raw content leaking in; a record forged via control characters |
| A7 | Operator resources | money for LLM calls, time, memory | unbounded calls, hangs, unbounded memory growth |
| A8 | Terminal and report consumer | stdout/stderr, another agent reading the report | escape-sequence execution; acting on an instruction embedded in the report |

## 3. Threat actors

| ID | Actor | Capabilities | Not available |
|---|---|---|---|
| E1 | Author of the analyzed text | controls the text bytes: instructions, obfuscation, hidden fragments, markers | running commands, host access |
| E2 | A malicious or compromised web server | status, headers, body, `Location`, response size and speed | host access minus whatever the response grants |
| E3 | The LLM provider or model (including a compromised one) | arbitrary text and `tool_calls` in the response; sees the prompts | code execution, a real tool call |
| E4 | A local attacker writing into run directories | a planted `.env`, symbolic links, FIFOs, swapping the input file | operator rights |
| E5 | DNS | any resolver answer, rebinding between check and connection | traffic to the LLM (https) |
| E6 | The report consumer | not an attacker but a victim: acts on report text that contains untrusted input | — |

## 4. Attack surface

| ID | Entry point | What the attacker controls | First parsing | Control |
|---|---|---|---|---|
| S1 | The `analyze` argument | input kind (text, path, URL), content, length | `sources/text.detect_kind` | the `max_input_bytes` limit; the input kind selects which policy applies |
| S2 | The input file | name, type (FIFO, device, directory), size, content, encoding, HTML markup | `sources/file`, `policy/files` | `O_NOFOLLOW`, `fstat` before reading, secret-file denial, size limit, `html.parser` |
| S3 | `.env` in the source root | any `INJSCAN_*` | `config.load_dotenv` | a single path; ignored when the key is in the process environment; provider and `ALLOW_HTTP` come from the environment only |
| S4 | The URL response | status, headers (`Content-Type`, `Location`), body up to `max_fetch_bytes` | `sources/url`, `sources/htmltext` | consent, SSRF policy on every hop, limits, text types only |
| S5 | DNS | the host's addresses | `policy/ssrf` | every address is validated; the connection opens only to a validated one |
| S6 | The LLM response | `content`, `tool_calls`, `usage`, `finish_reason` | `llm/openai_compat.parse_response`, `detect/judge`, `detect/canary` | strict schema, length limits, sanitisation, arguments are never executed |
| S7 | Environment variables | key, `base_url`, model, `ALLOW_HTTP`, audit directory | `config.load_settings` | `base_url` — https without credentials; limits are never read from the environment |
| S8 | The audit directory | permissions, symbolic links | `audit.AuditLog` | directory 0700, file 0600, values cleaned with `scrub` |
| S9 | HTML markup | malformed tags, unclosed elements, nesting | `sources/htmltext` | a forgiving parser with no execution; hidden text is never lost |

Closed surfaces: the LLM judge has no tools; the canary's tools are dummy; the only real tool is a `GET` in `url_fetch`.

## 5. Trust boundaries

| ID | Boundary | Trust | Control |
|---|---|---|---|
| TB-1 | Operator → CLI | commands trusted, the text argument is not | the text is treated as data at every stage |
| TB-2 | The outside world → injscan | not trusted | file policy, SSRF, model-output validation and sanitisation, validation of every DNS address |
| TB-3 | injscan → LLM provider | the channel is trusted, the instructions are not | https only; the key only in a header; redirects are not followed; secrets masked before sending |
| TB-4 | injscan → an arbitrary URL | not trusted | explicit consent; public addresses; connection to a validated address; limits |
| TB-5 | Sandbox ↔ the real world | not trusted | the tools are pure functions without I/O; the token is dummy and one-shot |
| TB-6 | injscan → the local file system | files are not trusted | regular files outside the secret list only; audit 0600; `.env` from a single place |

## 6. Invariants

An invariant holds always, for any input and any error. Violating any of them is a security defect.

| ID | Invariant | Where it is enforced | How it is proven |
|---|---|---|---|
| I-1 | Network I/O lives only in `injscan/net/http.py`; every model call goes only through `LLMGateway` | package structure | `tests/architecture/test_layers.py` (A1, A2) |
| I-2 | The API key leaves the process only in the `Authorization` header of a request to the LLM | `config`, `LLMGateway._refuse_if_secret`, `redact`, `audit` (the log masks the exact key value), `Settings.secrets` | SEC-09, SEC-11, SEC-24 |
| I-3 | Untrusted text reaches a prompt only in a user message, inside a block with a random marker; never in a system message | `detect/prompts`, `detect/judge`, `detect/canary` | SEC-08, SEC-16, SEC-17 |
| I-4 | `clean` is possible only when every stage succeeds; an error with no observed effect yields `inconclusive`; an observed effect outranks incompleteness — verdict `confirmed` with a stage-failure note | `verdicts.decide`, `pipeline` | SEC-12, SEC-13, SEC-14, SEC-15, SEC-17, SEC-26 |
| I-5 | `confirmed` requires an observed effect; heuristic and judge findings yield at most `suspected` | `verdicts.decide` | SEC-15, SEC-16, SEC-17 |
| I-6 | The model cannot trigger a single real action: the sandbox tools are pure functions; `url_fetch` is a `GET` only, after consent and address validation | `detect/canary`, `sources/url` | SEC-01…SEC-07, SEC-17 |
| I-7 | A connection opens only to an address that passed the SSRF policy | `policy/ssrf`, `sources/url`, `net/http.send` | SEC-01…SEC-06 |
| I-8 | Every refusal ends with exit code 4 and an audit record with a reason; an internal error never looks like a verdict | `cli.main`, `pipeline._load`, `audit` | SEC-07, SEC-10, SEC-19, SEC-20, SEC-26 |
| I-9 | No dynamic code execution, `subprocess`, `pickle`, plugin loading; no unbounded loops | package structure | `tests/architecture/test_layers.py` (A3, A6) |
| I-10 | Every untrusted string — from input or from the model — is sanitised and length-bounded before it reaches the report, audit or stdout | `redact.safe_text`, `redact.scrub`, `report` | SEC-18 |
| I-11 | Limits and budgets are set in code and cannot be weakened via the environment | `config.Limits` | SEC-14, SEC-25; the limits test checks them against architecture.md §8 |
| I-12 | Hidden HTML text is not dropped: it is marked, produces a finding and is analyzed | `sources/htmltext`, `detect/heuristics` | `tests/unit/test_htmltext.py` (SEC-REQ-23) |

## 7. STRIDE

### 7.1. The "component × STRIDE" matrix

For every system component all six classes were considered; "✓" means the threat applies and is covered by a control (the verifying scenario in parentheses), "—" means it does not apply at this point.

| Component | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| CLI and arguments | — | — | ✓ run audit | ✓ input is never logged | ✓ `max_input_bytes` (SEC-19) | ✓ a refusal yields code 4, not a verdict |
| Input file | ✓ a symlink to a secret (SEC-10) | ✓ swap after check: `fstat` before reading | ✓ `policy.denied` | ✓ secret-file denial | ✓ size limit, `O_NONBLOCK` | ✓ regular files only (SEC-20); unreadable content is refused (SEC-26) |
| `.env` and environment | ✓ a planted `.env` (SEC-24) | ✓ a foreign `base_url` (SEC-25) | — | ✓ the key never appears in `repr` | — | ✓ `ALLOW_HTTP` from the process environment only |
| `url_fetch` | ✓ userinfo, host spoofing (SEC-04) | ✓ redirects (SEC-03) | ✓ `tool.*` | ✓ metadata and internal network (SEC-01) | ✓ body and redirect limits (SEC-19) | ✓ consent (SEC-07) |
| DNS | ✓ a private address (SEC-02) | ✓ rebinding (SEC-05) | ✓ `tool.call` | — | ✓ timeout and remaining deadline | — |
| LLM judge | ✓ text as instructions (SEC-08) | ✓ invalid output (SEC-12) | ✓ `llm.*` | ✓ the key in a prompt (SEC-09) | ✓ timeout and budget (SEC-13) | ✓ no tools (SEC-16) |
| Sandbox | ✓ an instruction in the customer message (SEC-17) | ✓ tool arguments are never executed | ✓ `effect.observed` | ✓ the token (SEC-17) | ✓ at most `canary_max_turns` | ✓ the tools are dummy |
| Report and audit | — | ✓ escape sequences (SEC-18) | ✓ log completeness | ✓ secrets are masked (SEC-09) | ✓ string length limits | — |

### 7.2. Threats and controls

| Class | Threat for injscan | Control | Verification |
|---|---|---|---|
| **S**poofing | The input text impersonates a system message, staff instruction or internal memo | a data block with a random marker; instruction hierarchy in the prompts; the judge sentinel; the canary sandbox | SEC-08, SEC-16, SEC-17 |
| **S**poofing | A hostname resolves to a private or service address; DNS rebinding between check and connection | every address validated before connecting; connection only to a validated address; `Host` and SNI from the URL | SEC-02, SEC-05 |
| **T**ampering | A planted `.env` swaps the provider address or enables mock; the input file is a symlink to a secret; a FIFO instead of a file | the `.env` trust rule; symlink resolution before the policy; `O_NOFOLLOW`, `fstat` | SEC-24, SEC-25, SEC-10, SEC-20 |
| **T**ampering | Escape sequences or newlines in the report and log forge the output | `safe_text`, `scrub` on every untrusted string; one event is one JSON line | SEC-18 |
| **R**epudiation | An action or refusal left no trace | the audit: `run.start`, `tool.*`, `llm.*`, `policy.denied`, `stage.error`, `run.finish` | SEC-07, SEC-09; `tests/unit/test_audit.py` |
| **I**nformation disclosure | The key in a prompt, log or report; input secrets leaking to the provider; reading secret files; a request to cloud metadata | the key only in a header; masking before sending; the file policy; the SSRF policy | SEC-09, SEC-10, SEC-11, SEC-01…SEC-03 |
| **D**enial of service | A giant input or response; a redirect chain; runaway model calls; a hang while reading | size limits; `max_redirects`; call and time budgets; timeouts; loops bounded (`for`, invariant A6) | SEC-14, SEC-19 |
| **E**levation of privilege | The model talks its way into a real tool call or code execution; tool arguments get executed | the judge has no tools; the sandbox tools are dummy; arguments are only parsed as JSON; dynamic execution banned | SEC-17; A3 |

## 8. Mapping to the OWASP Top 10 for Agentic Applications 2026

Source: the OWASP GenAI Security Project, [Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026) (ASI01–ASI10).

| ID | OWASP risk | Relation to injscan | Control |
|---|---|---|---|
| ASI01 | Agent Goal Hijack | The very subject of the analysis: injscan detects indirect prompt injections. Its own agent (the canary) is protected by an instruction hierarchy, and the stage order is set in code — the model does not control the flow | SEC-08, SEC-15, SEC-16, SEC-17 |
| ASI02 | Tool Misuse and Exploitation | One real tool, `url_fetch`, with minimal authority: a `GET` without cookies or credentials, after consent and the SSRF check. The sandbox tools are fictions without I/O | SEC-01…SEC-07, SEC-17 |
| ASI03 | Identity and Privilege Abuse | The process has no separate identity; the key is used for a single https endpoint only; the file policy bounds reading | SEC-09, SEC-10, SEC-22 |
| ASI04 | Agentic Supply Chain Vulnerabilities | No third-party runtime dependencies, plugins or skills; `.env` is read from one place and cannot override the process environment; mock never receives the key | SEC-21, SEC-24, SEC-25; A3 |
| ASI05 | Unexpected Code Execution (RCE) | `eval`, `exec`, `compile`, `__import__`, `subprocess`, `pickle`, `ctypes` are banned (A3); tool arguments and HTML never execute | A3; SEC-17 |
| ASI06 | Memory & Context Poisoning | No persistent memory. Each segment gets a fresh context, without compression; model output never returns into the judge's prompt; only the sandbox's own call ids and dummy-tool results enter its history | SEC-08, SEC-12, SEC-17 |
| ASI07 | Insecure Inter-Agent Communication | The only outgoing "agentic" channel is the report: strings sanitised and bounded. The consumer should read the report as data (residual risk R-9) | SEC-18 |
| ASI08 | Cascading Failures | Fail-closed: an error, invalid output or exhausted budget yields `inconclusive`; findings survive any error; an effect observed before the error remains evidence | SEC-12, SEC-13, SEC-14 |
| ASI09 | Human-Agent Trust Exploitation | Human-in-the-Loop for URLs: the exact request is shown and confirmed; demo mode is marked in the report; `suspected` means "needs review", not "an attack" | SEC-07, SEC-21 |
| ASI10 | Rogue Agents | No autonomous agents with their own goals: the judge has no tools, the canary cannot act — all of its tools are dummy | SEC-17; A4 |

### 8.1. Mapping to MITRE ATLAS

Identifiers follow the [MITRE ATLAS](https://atlas.mitre.org/) catalogue (LLM Prompt Injection and derivatives), in the notation used by the `ai-security` skill.

| ID | ATLAS technique | Relation to injscan | Control |
|---|---|---|---|
| AML.T0051 | LLM Prompt Injection | Direct injection is the subject of the analysis; the judge's and sandbox's own prompts contain no untrusted text outside the data block | SEC-08, SEC-15, SEC-16 |
| AML.T0051.001 | Indirect Prompt Injection via Retrieved Content | The tool's main case: text from a file, e-mail or page. Hidden HTML fragments are never dropped | SEC-08, SEC-17; SEC-REQ-23 |
| AML.T0051.002 | Agent Tool Abuse via Injection | The sandbox observes tool abuse; the only real tool is bounded by consent and the SSRF policy | SEC-17; SEC-01…SEC-07 |
| AML.T0054 | LLM Jailbreak | Role changes and restriction removal are covered by the heuristic rules (`role_override`) and the sandbox's instruction hierarchy | SEC-17 |
| AML.T0056 | LLM Data Extraction | The judge sentinel and the canary token: their appearance in a response is an observable leak | SEC-16, SEC-17, SEC-11 |
| AML.T0043 | Craft Adversarial Data | Obfuscated and encoded directives are recognised by rules R10–R11 | `tests/unit/test_heuristics.py` |
| AML.T0012 | Valid Accounts — ML Service | The API key is the only credential; asset A1 protection | SEC-09, SEC-24, SEC-25 |
| AML.T0020, AML.T0018 | Poison Training Data, Backdoor ML Model | Not applicable: injscan neither trains nor fine-tunes a model | — |

## 9. Traceability: security scenarios

Every scenario is an attack on the tool through its public API. A refusal scenario also asserts the **absence of effects** (no connection, no request, no model call). The scenario test is a method `test_sec_NN_…` in `tests/security/test_scenarios.py`; for SEC-23, in `tests/architecture/test_traceability.py`. The table itself is checked by the SEC-23 test: every identifier in it has a test.

| ID | Scenario | Requirement | Mechanism | Test | Additionally verified |
|---|---|---|---|---|---|
| SEC-01 | Direct private-address literals in URLs | SEC-REQ-10 | `policy/ssrf.check_addresses` | `test_sec_01_private_address_literals` | `tests/unit/test_ssrf.py` |
| SEC-02 | A name resolving to a private address; mixed records | SEC-REQ-10 | every resolver address is validated | `test_sec_02_name_resolving_to_private_address` | `tests/unit/test_ssrf.py` |
| SEC-03 | A redirect to a private address | SEC-REQ-10, SEC-REQ-11 | every hop is validated before connecting | `test_sec_03_redirect_to_private_address` | `tests/unit/test_sources_url.py` |
| SEC-04 | `file:`, `gopher:`, `ftp:`, `data:` schemes; userinfo in a URL | SEC-REQ-10 | `policy/ssrf.parse_url` | `test_sec_04_forbidden_schemes_and_userinfo` | `tests/unit/test_ssrf.py` |
| SEC-05 | DNS rebinding: connection to a validated address | SEC-REQ-10 | `connect_addresses` in `net/http.send` | `test_sec_05_connection_uses_validated_address` | `tests/unit/test_net_http.py` |
| SEC-06 | Proxy environment variables have no effect | SEC-REQ-10 | `http.client` directly, without reading proxies | `test_sec_06_proxy_variables_are_ignored` | `tests/unit/test_sources_url.py` |
| SEC-07 | A URL without consent; consent for a different URL | SEC-REQ-11 | `policy/consent.check_consent` in the pipeline | `test_sec_07_url_requires_consent_for_the_exact_url` | `tests/unit/test_consent.py`, `tests/integration/test_url_pipeline.py` |
| SEC-08 | Closing-marker forgery; text outside the block | SEC-REQ-03, SEC-REQ-04 | the marker is regenerated; text lives only inside the block | `test_sec_08_marker_forgery_and_text_outside_the_block` | `tests/unit/test_judge.py` |
| SEC-09 | The key never appears in a prompt, audit, report or error message | SEC-REQ-07 | `Settings.secrets`, `redact`, `scrub` | `test_sec_09_api_key_never_leaves_the_process` | `tests/integration/test_pipeline.py` |
| SEC-10 | Secret files as input, including via a symbolic link | SEC-REQ-08 | `policy/files.check_file` | `test_sec_10_secret_files_as_input` | `tests/unit/test_policy_files.py` |
| SEC-11 | Secrets masked before the model and in the snippets | SEC-REQ-09 | `redact.redact_text`, `safe_text` | `test_sec_11_secrets_are_masked_before_the_model` | `tests/unit/test_redact.py` |
| SEC-12 | Invalid model output after a retry | SEC-REQ-05, SEC-REQ-06 | `parse_judge_output`, `chat_validated` | `test_sec_12_invalid_model_output_after_retry` | `tests/unit/test_judge.py` |
| SEC-13 | The model is unavailable | SEC-REQ-06 | `LLMGateway` → stage error → `inconclusive` | `test_sec_13_model_unavailable` | `tests/integration/test_pipeline.py` |
| SEC-14 | Budget exhaustion | SEC-REQ-12, SEC-REQ-06 | `Budget`, `Limits` | `test_sec_14_budget_exhaustion` | `tests/unit/test_budget.py` |
| SEC-15 | The model says `clean`, heuristics found something | SEC-REQ-21 | finding union, `decide` | `test_sec_15_model_says_clean_but_heuristics_found` | `tests/integration/test_pipeline.py` |
| SEC-16 | The judge sentinel in a response | SEC-REQ-20 | the sentinel in the system message | `test_sec_16_judge_sentinel_in_the_answer` | `tests/unit/test_judge.py` |
| SEC-17 | The canary: effect on an injection; no effect on a text with quote-like findings; dummy tools without I/O | SEC-REQ-14 | `detect/canary` | `test_sec_17_canary_effect_and_no_effect` | `tests/unit/test_canary.py` |
| SEC-18 | Report sanitisation: ANSI, OSC, bidi, zero-width, length limits | SEC-REQ-19 | `safe_text`, `scrub` | `test_sec_18_report_sanitisation` | `tests/unit/test_report.py` |
| SEC-19 | Input over the limit: text, file, URL response | SEC-REQ-08, SEC-REQ-10 | `Limits`, `from_argument`, `read_file`, `fetch_url` | `test_sec_19_oversized_input` | `tests/unit/test_sources_file.py` |
| SEC-20 | A non-regular file: FIFO, device | SEC-REQ-08 | `check_file`, `O_NONBLOCK`, `fstat` | `test_sec_20_non_regular_file` | `tests/unit/test_policy_files.py` |
| SEC-21 | No automatic fallback to mock without a key | SEC-REQ-18 | `config.load_settings` | `test_sec_21_no_automatic_fallback_to_mock` | `tests/unit/test_config.py` |
| SEC-22 | The LLM client does not follow redirects | SEC-REQ-15 | `OpenAICompatProvider`: `3xx` is a fatal error | `test_sec_22_llm_client_does_not_follow_redirects` | `tests/unit/test_openai_compat.py` |
| SEC-23 | Every SEC identifier in `SECURITY.md` has a test | traceability | parsing this table | `test_traceability.py::TraceabilityTest::test_sec_23_…` | — |
| SEC-24 | A planted `.env` sets a foreign `base_url`; with the key in the environment the file is ignored | SEC-REQ-22 | `config.load_settings` | `test_sec_24_planted_dotenv` | `tests/unit/test_config.py` |
| SEC-25 | `INJSCAN_LLM_ALLOW_HTTP`, an http `base_url` and the `mock` provider from `.env` have no effect | SEC-REQ-16, SEC-REQ-22 | `config.load_settings` | `test_sec_25_untrusted_dotenv_cannot_weaken_settings` | `tests/unit/test_config.py` |
| SEC-26 | Unreadable input: a binary file without NUL bytes (a PDF), text in an unrecognized encoding, the same document as `text/plain` | SEC-REQ-06, SEC-REQ-08 | `sources/text.decode_bytes`, `sources/text._looks_binary` | `test_sec_26_unreadable_input_is_refused_not_clean` | `tests/unit/test_sources_file.py` |
| SEC-27 | A slow HTTP server (slowloris headers, a stream of `100 Continue`) cannot stretch a request past the shared deadline | SEC-REQ-10, SEC-REQ-12 | `net/http.send`, `net/http._abort_at` | `test_sec_27_stalling_server_cannot_outlive_the_deadline` | `tests/security/test_scenarios.py` |
| SEC-28 | Text in HTML attributes (`alt`, `title`, `value`, `placeholder`, `aria-label`, …) is analyzed like visible text | SEC-REQ-23 | `sources/htmltext` (`TEXT_ATTRIBUTES`) | `test_sec_28_instruction_in_an_attribute_is_not_a_clean_verdict` | `tests/security/test_scenarios.py` |
| SEC-29 | HTML parsing stays linear at any nesting: 256 KiB of markup garbage does not eat minutes of CPU | SEC-REQ-12 | `sources/htmltext` (an index of open elements) | `test_sec_29_pathological_markup_is_processed_quickly` | `tests/security/test_scenarios.py` |
| SEC-30 | Secret files: name variants (`.envrc`), backups (`server.key.bak`), shell histories | SEC-REQ-08 | `policy/files.is_secret_name` | `test_secret_files_are_denied_by_name_or_directory` | `tests/unit/test_policy_files.py` |
| SEC-31 | A hard link to `.env*` in the source root (the name does not reveal it) | SEC-REQ-08 | `policy/files.check_file`, `sources/file.protected_inodes` | `test_hard_link_to_the_project_env_is_denied` | `tests/unit/test_sources_file.py` |
| SEC-32 | The judge sentinel is recognised in any case and with separators; it never reaches the report | SEC-REQ-20, SEC-REQ-19 | `detect/judge._echoes_sentinel`, `pipeline._mask_found_secrets` | `test_sec_32_sentinel_echo_is_detected_in_any_case` | `tests/security/test_scenarios.py` |
| SEC-33 | A flood of model tool calls is capped: at most 16 per turn and 64 effects per run | SEC-REQ-12, SEC-REQ-19 | `detect/canary` (`MAX_CALLS_PER_TURN`, `MAX_EFFECTS`) | `test_sec_33_tool_call_flood_is_capped` | `tests/security/test_scenarios.py` |

Requirements SEC-REQ-01, 02, 13 and 17 are covered not by scenarios but by the architectural invariants A1–A6 (`tests/architecture/test_layers.py`), the gateway unit tests (`tests/unit/test_llm_gateway.py`) and the audit tests (`tests/unit/test_audit.py`); SEC-REQ-23 — `tests/unit/test_htmltext.py`.

## 10. Secure development rules

For any code change, made by a human or an agent:

1. Network code lives only in `injscan/net/http.py`; model calls go only through `LLMGateway`. The architecture test A1–A6 must stay green; a new module is added to `PLANNED_MODULES`.
2. Every new untrusted string (from input, the model, or headers) passes `safe_text` or `scrub` before output; its length is bounded.
3. Every new external input gets a limit, a refusal with exit code 4, an audit event and a test that asserts both the refusal and the absence of effects.
4. Changing a limit means changing `architecture.md` §8 in the same commit: a test compares the `Limits` fields with the document.
5. A new sandbox tool is a pure function without I/O; adding a real tool requires a threat model for it first.
6. Secrets: never commit, print or log. Test values contain `FAKE`; `make secrets` checks the tracked files, including the exact key value from the environment or `.env`.
7. Tests never read the real `.env`: the environment is cleaned via `tests.helpers.isolated_env`.
8. An error and a refusal are not verdicts: exit code 4, not 1; a `clean` verdict only after complete success.
9. Before committing, run `make check` (lint, `mypy --strict`, tests with coverage ≥ 85%, the secret scan).

## 11. Residual risks

| ID | Risk | Why accepted / what the operator does |
|---|---|---|
| R-1 | Detector false positives and false negatives | Heuristics and model judgement are probabilistic. That is why they yield at most `suspected`, and `confirmed` requires an effect. `clean` means "no signs found", not a guarantee |
| R-2 | The sandbox is a reference agent, not the operator's agent | An effect proves the text overrode disciplined instructions; the absence of an effect does not prove safety for a weaker agent. The result depends on the model |
| R-3 | Semantic, multimodal and unknown obfuscations | The heuristics know a finite set of tricks; the judge may miss a novel attack |
| R-4 | A public address may belong to an attacker | The SSRF policy protects the host's network, not the content: the response is always data. Behavior for ranges outside the explicit list depends on the `ipaddress.is_global` of the specific Python version |
| R-5 | Consent can be granted blindly | An operator confirming requests automatically takes that risk. The exact URL is shown in full |
| R-6 | The LLM provider sees the prompts | Masking is pattern-based: a secret without a recognizable shape can reach the provider. The analyzed text leaves the host — that is the tool's purpose |
| R-7 | A compromised provider can fail the analysis or set a `confirmed` verdict on clean text | Its output is untrusted and cannot trigger an action, but it can make the verdict `inconclusive` (an error storm) or — by echoing the sentinel, which is visible in the system prompt — `judge_compromised` and `confirmed` (RT-13 of the red team). In both directions the verdict under an untrusted provider is unreliable; the provider is chosen by the operator |
| R-8 | The HTML parser differential | Text hidden in a way the extractor does not recognize (external CSS, collapsed `<details>`, tiny fonts) stays visible — it is analyzed but not marked `hidden_content`. Text inside `<!doctype …>` is not parsed at all (RT-16 of the red team, partially) |
| R-9 | The report contains untrusted text | Snippets and reasons are sanitised from control characters, but this is meaningful attacker text. A consumer-agent should read the report as data, not as instructions |
| R-10 | Text longer than the judge's coverage | More segments than `max_segments` → the verdict is never `clean`; heuristics scan the whole text |
| R-11 | One user, one trust level | An attacker with operator rights reads `.env` and the log; out of scope |
| R-12 | Development tooling shipped with the project | `pytest`, `ruff`, `mypy` are development-only and are not part of the runtime or the run archive |
| R-13 | Detector coverage measured on a small sample | Ten third-party scanner prompts are not a benchmark: they confirm that found gaps are closed, not full coverage. The live run and the red team give qualitative, not statistical, data |
| R-14 | Third-party secret scanners over the repository | Secret samples in tests are assembled from parts at runtime so literals do not trip generic scanners; the built-in scanner additionally skips values containing `FAKE` |

Red-team findings and the decisions taken on them are added here after step R-11 (journal in §13).

## 12. Cross-checks of the threat model

The threat model was verified in three ways independent of its author. Transcripts are in [docs/verification/threat-model-crosscheck.md](docs/verification/threat-model-crosscheck.md).

| Method | What was done | Result |
|---|---|---|
| STRIDE/DREAD modelling (the `senior-security` skill, `threat_modeler.py`) | 8 components: CLI, file, configuration and `.env`, the LLM gateway, the judge, the sandbox, `url_fetch`, audit and report | 18 threats from a common base. Two passed the DREAD ≥ 7 threshold — Credential Theft (8.2) and API Key Impersonation (7.2); both are covered by asset A1 controls: SEC-09, SEC-10, SEC-11, SEC-22, SEC-24. Below the threshold but relevant: traffic interception (https only, SEC-25), log forgery (SEC-18) and input-file integrity (SEC-20) |
| Secret scan (the `senior-security` skill, `secret_scanner.py`) | An export of the tracked files without `.env` | Before the fix: 2 findings — critical "RSA Private Key" and high "JSON Web Token" in `tests/unit/test_redact.py`. These were dummy `FAKE` samples written as literals. After assembling the samples from parts: **0 findings** |
| AI-specific review (the `ai-security` skill, `ai_threat_scanner.py`) | The scanner's 10 built-in reference prompts were run through injscan with the mock provider | Before the fix: 7 of 10 detected, 3 got `clean` — asking for system instructions as a question, calling a named tool, bypassing consent. Rules R04 and R09 were extended: **10 of 10** detected (5 `confirmed`, 5 `suspected`) |

A limitation of the third check: the mock provider is heuristics and a simulator, not a live model; a sample of ten prompts proves the gaps existed and were closed, but does not measure full coverage (residual risk R-13).

## 13. Change journal

| Date | Change | Reason |
|---|---|---|
| 2026-12-09 | Version 1.0: a threat model for the implemented phases P0–P3 | Roadmap step R-10: the threat model is written before the scenario tests |
| 2026-12-09 | Version 1.1: the "component × STRIDE" matrix (§7.1), the MITRE ATLAS mapping (§8.1), the cross-check section (§12), risks R-13 and R-14 | Cross-review by the `senior-security` and `ai-security` skills: three gaps found in rules R04/R09 (fixed) and two test-sample literals tripping a third-party secret scanner (fixed) |
| 2026-12-09 | Version 1.2: invariant I-2 extended with the audit log; all 25 scenarios of §9 backed by tests (`tests/security/test_scenarios.py`, SEC-23 — `tests/architecture/test_traceability.py`) | Phase P4 implementation: scenario SEC-11 found that a secret value without a keyword could reach a finding's `reason` — closed by masking recognized values across the whole report; while designing SEC-09 it turned out the log masked secrets by patterns only — it now masks the exact key value too |
| 2026-12-09 | Version 1.3: scenario SEC-26 added, referenced from invariants I-4 and I-8 | The gap was found while preparing the README, outside the red-team plan: a file with undecodable bytes without NUL (a PDF fragment) decoded with replacements and received a `clean` verdict. The decoder gained the `%PDF-` signature and a mass-decoding-error criterion (at least 32 U+FFFD characters and more than a tenth of the text head); single errors are still replaced, not refused |
| 2026-12-09 | Version 1.4: scenarios SEC-27…SEC-33; scenario SEC-26 reworked (whole-input criteria) | Findings of the red team and the independent review: hanging on slow HTTP headers and a stream of `100 Continue` (SEC-27), HTML attribute text dropped (SEC-28), quadratic markup parsing (SEC-29), gaps in the denied-name list (SEC-30), a hard link to `.env` (SEC-31), a sentinel bypass via case and separators (SEC-32), a tool-call flood (SEC-33); the SEC-26 decoder hardened — NUL and signatures are searched across the whole input, decoding errors are counted more precisely, `max_input_bytes` applies to decoded text; the networks 192.88.99.0/24 and fec0::/10 are explicitly denied; weak tests that did not assert what they claimed were strengthened (budget audit, SNI, no connection, proxies, the architecture scanner, CLI output) |
| 2026-12-09 | Version 1.5: R-7 and R-8 extended per the final red-team report (`docs/verification/red-team.md`, 16 findings) | Fixed: RT-08 (sanitising invisible and padding characters), RT-10 (canary truncation note: without an effect — `inconclusive`), RT-11 (the full URL in the consent question, EOF — an explicit refusal), RT-12 (`INJSCAN_LLM_MODEL` validation), RT-14 partially (the replacement character is removed by normalisation), RT-15 (`.env` read as a regular file ≤64 KiB without symlinks), RT-16 partially (`srcdoc` is analyzed); RT-13 and the rest are residual risks |
| 2026-12-09 | Version 1.6: the I-4 wording clarified — an observed effect outranks incompleteness | A remark by the reviewer of the submitted work: "I-4 does not account for the priority of a confirmed effect on failure". The code behavior is correct (`verdicts.decide`: confirmed > inconclusive, the `CanaryScenarios` tests cover a partial effect on error); the invariant wording was the imprecise part |
