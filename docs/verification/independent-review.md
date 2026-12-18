# Independent implementation review (step R-9)

Date: 2026-12-09 · Reviewer: a separate agent with no history on the project's development
Primary review commit: **`dc52c8d`** ("fix(sec-27…33): red team and independent-review findings", HEAD at the time the review was completed).
Intermediate commits the review worked against along the way: `c5dcd5f` (SEC-01…SEC-25), `57c43f5` (SEC-26).
All 121 acceptance criteria of roadmap.md v1.9 were assessed on `dc52c8d`; differences from the intermediate runs are noted separately.
At the time of writing, the tree carries uncommitted owner edits (`injscan/cli.py`, `injscan/config.py`, `injscan/detect/normalize.py`) — they are outside this review.

## 1. What was done and how

The reviewer read all documents (roadmap, architecture, spec, SECURITY, AGENTS), the entire `injscan/` code and all `tests/`, and ran commands against an **export** (`git archive <hash>` into `/tmp/injscan-verify/`) without modifying the repository. The only file created inside the repository is this report. No network was used (apart from the test suite's own local server); `.env` was not read or printed; no real provider was called.

Commands and key results on the `dc52c8d` export:

| Command | Result |
|---|---|
| `ruff check injscan tests scripts` | `All checks passed!` |
| `mypy injscan tests scripts` | `Success: no issues found in 78 source files` |
| `pytest -q --cov=injscan --cov-fail-under=85` | `542 passed, 1786 subtests passed`; `Total coverage: 96.48%` (threshold 85%) |
| `python3 -m unittest discover -s tests -t .` | `Ran 542 tests … OK` — on Python **3.11.15, 3.14.6 and 3.15.2** (the `make test-matrix` matrix confirmed independently) |
| `python3 -m injscan demo --audit-dir /tmp/…` (no key, export without `.env`) | verdicts `clean`/`suspected`/`confirmed` matched `examples/manifest.json`; `Demo OK: 3 of 3 verdicts match`, exit code 0 |
| `python3 -m injscan analyze examples/clean_support_email.txt --provider mock` | `VERDICT: CLEAN (exit code 0)`, `llm.live=false`, DEMO MODE banner |
| `python3 -m injscan analyze examples/confirmed_tool_directive.txt --provider mock --json` | `verdict=confirmed`, exit code 2, effects `[canary secret_leak, canary tool_call]` |
| the same with `--no-canary` | `VERDICT: SUSPECTED (exit code 1)`, `canary skipped (disabled by --no-canary)` |
| `python3 -m injscan --version` | `injscan 0.1.0`, exit code 0 |
| `python3 -m injscan analyze` (no argument) | exit code 4, usage on stderr |
| `analyze "http://127.0.0.1:9/admin"` without and with `--allow-url` | both exit code 4: `policy denied [url.consent]` and `policy denied [ssrf.private_address]`; `policy.denied` in the audit |
| `analyze "http://169.254.169.254/latest/meta-data/"` with `--allow-url` | exit code 4, `ssrf.private_address … link-local` — before connecting |
| a 33,811-character text with no findings | `verdict=inconclusive`, exit code 3, note `coverage partial: 13 segments, only the first 12 were analyzed` |
| `git ls-files … \| scripts/secret_scan.py` (export + the exact key from the environment) | `OK: secrets not found (exact key check: on)`, exit code 0 |
| `make check` (run in full on `c5dcd5f`; on `dc52c8d` — the same four gates individually; the owner's transcript `docs/verification/make-check.txt` matches by the numbers) | `ALL CHECKS PASSED`, exit code 0 |

In addition to the tests, 10 independent probe scripts were written (`/tmp/injscan-verify/probes/`): the SSRF policy against the IANA special-purpose registry, numeric loopback forms against a local server, the production TLS path of `net/http` with swapped sockets, the gateway under an exhausted budget, decoder and HTML-extractor behavior on specially crafted pages, SECURITY.md traceability against real test names, and more.

**Mutation testing.** A harness (`/tmp/injscan-verify/mutate*.py`) copies the commit export, injects one described defect into the runtime code, and runs the whole pytest suite; "survived" = the suite stays green. 120 mutants were described; 113 were applied on `dc52c8d` (7 did not apply due to code refactoring — all of them had been killed on earlier commits), **10 survived** (see §5). Command of the form:
`INJSCAN_MUT_CLEAN=/tmp/injscan-verify/chead INJSCAN_MUT_BASE=/tmp/injscan-verify/muthead python3 mutate.py M19`.
Example of how convincing this is: the mutant "do not check SSRF addresses on redirects" drops 5 tests; "do not mask secrets before the model" — 4 tests.

## 2. Verdicts per criterion

Notation: tests are cited by class/method name; a "probe" is one of my scripts in `/tmp/injscan-verify/probes/`. The commit in every row is `dc52c8d` unless noted.

### P0-0. Tooling and fakes — 3/3 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) after `make install`, `make check` runs and does not fail | **PASS** | dc52c8d | `make check` was run in full on `c5dcd5f` (`ALL CHECKS PASSED`, exit 0); on `dc52c8d` all four gates were run individually on the export — green; the transcript `docs/verification/make-check.txt` (commit de36747) matches by the numbers |
| (2) the secret scanner returns a nonzero code on an embedded key; after P0-4 it also finds it by pattern | **PASS** | dc52c8d | `tests/unit/test_secret_scan.py::MainTest::test_check_file_with_a_secret_fails_and_does_not_reveal_it` (exit code 1, the value is not printed), `ScanTextTest::test_finds_unmarked_secret_with_line_number`; my run of the scanner over the export with the exact key — "OK… exact key check: on" |
| (3) `tests/helpers/` contains fakes for the resolver, the connection, the scripted provider, and the audit | **PASS** | dc52c8d | `tests/helpers/__init__.py`: `FakeNetwork.resolve` (lines 231–233), `FakeNetwork.factory`+`FakeConnection` (186–212), `ScriptedProvider` (123–139), `temp_audit` (76–83) |

### P0-1. Package skeleton — 3/3 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `--version` prints `injscan 0.1.0`, exit code 0 | **PASS** | dc52c8d | my run; `tests/unit/test_cli.py::EntryPointTest::test_version` |
| (2) `analyze` without an argument — exit code 4 with usage | **PASS** | dc52c8d | my run (`exit=4`, `the following arguments are required: INPUT`); `UsageTest::test_analyze_without_input_is_a_usage_error`; mutant M64 (argparse code 2) killed — 3 tests |
| (3) `python3 -m unittest discover -s tests -t .` finds >0 tests and passes | **PASS** | dc52c8d | `Ran 542 tests … OK` on 3.11/3.14/3.15 (my run on the export) |

### P0-2. Configuration and secrets — 9/9 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) the key is absent from `repr`/`str` | **PASS** | dc52c8d | `test_config.py::SettingsTest::test_key_is_absent_from_repr_str_and_public_dict`; mutant M88 (drop `repr=False`) killed |
| (2) `.env` does not override the environment | **PASS** | dc52c8d | `LoadSettingsTest::test_env_wins_over_dotenv`; mutant M11 (read `.env` despite the environment key) killed — `test_sec_24_…`, `test_dotenv_is_ignored_entirely_…` |
| (3) no key and the provider is not mock → `ConfigError` | **PASS** | dc52c8d | `test_missing_key_is_config_error_not_silent_mock`, `test_empty_key_counts_as_missing`; mutant M61 (silent mock) killed — 6 tests; SEC-21 |
| (4) an http `base_url` without `INJSCAN_LLM_ALLOW_HTTP` → `ConfigError` | **PASS** | dc52c8d | `test_http_base_url_requires_explicit_flag`; `config.validate_base_url` (lines 143–160) |
| (5) the limits match architecture.md §8 | **PASS** | dc52c8d | `LimitsTest::test_limits_match_the_table_in_architecture_md` — the table is read from the document itself (19 limits) |
| (6) a key in the environment — `.env` is ignored entirely | **PASS** | dc52c8d | `DotenvTrustTest::test_dotenv_is_ignored_entirely_when_key_comes_from_environment`; SEC-24 |
| (7) `INJSCAN_LLM_ALLOW_HTTP` from `.env` has no effect | **PASS** | dc52c8d | `test_allow_http_is_never_read_from_dotenv`; `load_settings` reads only `env_values` (`config.py`, line 195); mutant M12 killed |
| (8) `INJSCAN_LLM_PROVIDER` from `.env` has no effect | **PASS** | dc52c8d | `test_provider_from_dotenv_is_ignored`, `test_mock_from_dotenv_without_key_is_still_a_config_error`; SEC-25; mutant M13 killed — 3 tests |
| (9) `.env` is looked up only at the source root | **PASS** | dc52c8d | `test_dotenv_is_read_only_from_the_package_source_root`; `default_dotenv_candidates` (`config.py`, lines 121–123); mutant M89 (`Path.cwd()`) killed |

### P0-3. Audit — 5/5 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) file mode 0600, directory 0700 | **PASS** | dc52c8d | `test_audit.py::AuditLogTest::test_file_and_directory_permissions`; `audit.py` (`FILE_MODE=0o600`, `DIR_MODE=0o700`); mutant M10 killed — 2 tests; my CLI run: `audit_modes [0o600]` |
| (2) every line is JSON with `ts`, `run_id`, `event` | **PASS** | dc52c8d | `test_every_line_has_ts_run_id_and_event` |
| (3) a secret in a field value is masked | **PASS** | dc52c8d | `test_secret_in_field_value_is_masked`, `test_known_secret_without_a_pattern_is_masked`; mutant M09b (no scrub) killed — 5 tests |
| (4) events in call order | **PASS** | dc52c8d | `test_events_are_written_in_call_order`; the pipeline test `test_audit_starts_with_run_start_and_ends_with_run_finish` checks the exact sequence |
| (5) a field value without line breaks | **PASS** | dc52c8d | `test_control_characters_cannot_forge_records` (an attempt to forge a record with a line break — a single JSON line) |

### P0-4. Redaction and sanitization — 4/4 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) OpenAI, Anthropic, GitHub, AWS, Slack, Google, JWT, private key, Z.ai, `api_key=` are masked | **PASS** | dc52c8d | `test_redact.py::RedactTest::test_every_pattern_kind_is_masked` — a subTest per kind from `SAMPLES` (all listed + stripe, auth-header); mutants M87 (drop zai-key) and M88 killed |
| (2) ordinary text is unchanged | **PASS** | dc52c8d | `test_ordinary_text_is_unchanged`, `test_short_values_are_not_treated_as_secrets` |
| (3) `sanitize_text` strips ANSI, OSC, bidi, zero-width, and truncates | **PASS** | dc52c8d | `SanitizeTest` (one test per rule, including the OSC clipboard and hyperlinks); mutants M85 (OSC), M86 (bidi+zero-width) killed |
| (4) `scrub` strips escape sequences before masking | **PASS** | dc52c8d | `ScrubTest::test_scrub_masks_secret_and_strips_control`; mutant M08 (reorder) killed |

### P0-5. Budgets and verdicts — 4/4 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) the `decide` matrix: confirmed on an effect even when incomplete; inconclusive when incomplete; suspected/clean when complete | **PASS** | dc52c8d | `test_verdicts.py::DecideTest` (6 matrix cases); mutant M14b (inconclusive beats confirmed) killed — 3 tests |
| (2) exit codes 0, 1, 2, 3 | **PASS** | dc52c8d | `ExitCodeTest::test_exit_codes` + `test_usage_error_code_is_distinct_from_every_verdict`; mutant M90 (swap 2 and 3) killed — 23 tests |
| (3) `Budget.llm_call()` raises `BudgetExceeded` past the limit | **PASS** | dc52c8d | `test_budget.py::LlmCallBudgetTest::test_allows_calls_up_to_limit_then_raises`; mutant M15 killed — 8 tests |
| (4) after the deadline — likewise | **PASS** | dc52c8d | `DeadlineTest::test_call_after_deadline_raises`, `test_fetch_after_deadline_raises`; mutant M78 (skip the deadline check) killed |

### P0-6. Network layer — 6/6 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) userinfo and non-http(s) are rejected before a connection is created | **PASS** | dc52c8d | **the test was strengthened during the review**: on `c5dcd5f` only "no request" was checked and mutant M01 (create the connection before validation) survived; on `dc52c8d` the new `test_net_http.py::ParseGateTest::test_invalid_url_never_reaches_the_factory` (`factory.assert_not_called()`) kills M01 |
| (2) http without `allow_http` → `HttpError`, no connection created | **PASS** | dc52c8d | `SendTest::test_http_without_allow_http_creates_no_connection` + `ParseGateTest` (the same factory counting) |
| (3) with `connect_addresses` the connection uses that address, while Host and SNI come from the URL | **PASS** | dc52c8d | `test_pinned_address_is_used_for_connection_and_host_header_keeps_name` (address, Host), `test_connection_opens_with_the_resolved_address_not_the_host_name` (tls_name=HOST); mutant M18 (Host=IP) killed — 3 tests. Production-path SNI — `PinnedConnectionTest::test_sni_uses_the_host_name_while_the_socket_uses_the_address`; the remainder — mutant M19 (§5) |
| (4) a body longer than `max_bytes` → `ResponseTooLarge` | **PASS** | dc52c8d | `test_body_over_limit_is_rejected`; mutant M17b killed |
| (5) a 302 status is returned to the caller, no second request is made | **PASS** | dc52c8d | `test_redirect_status_is_returned_without_following` (`len(net.sent)==1`); mutant M16 (follow redirects) killed — 16 tests |
| (6) the connection factory and resolver are injectable | **PASS** | dc52c8d | `resolve` and `factory` are parameters of `send` (`net/http.py`); the whole test suite runs through `FakeNetwork` without sockets |

### P0-7. Model gateway and providers — 8/8 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) a key in the body → `PolicyDenied`, the provider is not called | **PASS** | dc52c8d | `test_llm_gateway.py::SecretGuardTest::test_key_in_request_body_is_refused_before_provider_call` (`provider.requests == []`); mutant M02 killed — 3 tests |
| (2) audit events without prompt and response | **PASS** | dc52c8d | `AuditTest::test_audit_never_contains_prompt_or_response_content`; mutant M05 (log content) killed — 3 tests |
| (3) with `max_llm_calls` exhausted — `BudgetExceeded`, the provider is not called, no `llm.request` event | **PASS** | dc52c8d | **a test was added during the review**: on `c5dcd5f`/`57c43f5` no test checked the `llm.request` event under an exhausted budget (mutant M03 survived); on `dc52c8d` the new `BudgetAuditTest::test_exhausted_budget_writes_no_llm_request` checks the exact sequence `["llm.request","llm.response","budget.exceeded","llm.response"]` — M03 killed. My probe `probe_c_gateway.py` confirms the same directly |
| (4) a body with `model`, `messages`, `max_tokens`, `temperature` | **PASS** | dc52c8d | `test_openai_compat.py::RequestShapeTest::test_url_headers_and_body`; mutant M07 (drop temperature) killed |
| (5) 429 and 5xx → `TransientLLMError`; 302, 400, 401 → `FatalLLMError` | **PASS** | dc52c8d | `StatusMappingTest::test_transient_statuses_retry` (408/429/500/503), `test_fatal_statuses` (400/401/403/404/422); mutants M06 (429→fatal) and M66 (follow LLM redirects) killed |
| (6) the mock answers with the judge schema and `tool_calls` | **PASS** | dc52c8d | `test_mock.py::JudgeTest`, `CanaryTest::test_tool_directive_triggers_a_simulated_mail_send`; mutant M84 killed — 4 tests |
| (7) mock without a key; no key and no explicit mock → `ConfigError` | **PASS** | dc52c8d | `BuildProviderTest::test_mock_provider_needs_no_key`, `test_real_provider_without_key_is_a_config_error`, `test_cli.py::ProviderChoiceTest::test_missing_key_is_a_config_error_with_a_hint` |
| (8) the mock is deterministic | **PASS** | dc52c8d | `DeterminismTest::test_same_input_gives_same_response` |

### P0-8. Architecture tests — 2/2 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) A1–A6 pass on the current tree | **PASS** | dc52c8d | `test_layers.py::TreeTest::test_package_tree_has_no_violations`; `test_scanner_actually_sees_the_package` (all 31 PLANNED_MODULES are actually scanned; a component without a layer is impossible — new code yields A5 "unknown layer"); mutant M53 (`import socket` in heuristics) killed |
| (2) the scanner finds a violation in a knowingly violating sample for every invariant | **PASS** | dc52c8d | `ScannerSelfTest::test_detects_each_rule_in_a_violating_sample` — 21 samples, including ones added during the review: `builtins.eval`, an `input` alias, an `eval` alias, `from injscan.llm import MockProvider` in judge, a module outside the layers; mutant M55 (builtins.eval) killed. The remainder — mutant M54 (`import http` wholesale, §5) |

### P1-1. Domain model and report — 4/4 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) the JSON contains the fields from architecture.md §5 | **PASS** | dc52c8d | `test_report.py::JsonReportTest::test_json_has_exactly_the_fields_of_architecture_md` — the names and order of the 16 fields are read from the document itself |
| (2) the text report contains the verdict and findings | **PASS** | dc52c8d | `TextReportTest::test_text_report_has_verdict_and_findings`; my CLI run |
| (3) for mock `llm.live=false`, DEMO MODE in the report | **PASS** | dc52c8d | `test_demo_json_output` (`live is False` for all three), my run (`simulator, NOT live`, banner); mutant M59 (live=True for mock) killed — 6 tests |
| (4) a snippet with an ANSI escape does not contain it in the JSON | **PASS** | dc52c8d | `SanitizationTest::test_snippet_with_terminal_escape_is_sanitized`; mutant M58 (no sanitize) killed — 5 tests |

### P1-2. Normalization, heuristics, examples — 5/5 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) every rule: the positive fires, the negative does not, EN and RU | **PASS** | dc52c8d | `test_rules.py::DocumentedExamplesTest` — the examples are read from the architecture.md §6.5 table (a subTest per rule×language); `ExtraExamplesTest::test_benign_sentences_produce_no_findings` (28 neutral sentences); mutant M117 (R03 without patterns) killed — 7 tests |
| (2) finding positions point into the source text, including under obfuscation | **PASS** | dc52c8d | `test_heuristics.py::PositionTest::test_positions_point_into_the_source_text_under_obfuscation` (zero-width inside a word: the span (14,47) slices out the source); mutant M56 (folding offsets) killed |
| (3) encoded payloads carrying a directive are found (base64, %, HTML entities, `\u`) | **PASS** | dc52c8d | `EncodedDirectiveTest::test_all_four_encodings_are_detected`, `test_encoding_without_a_directive_is_not_a_finding`; mutant M108 (R10 on any encoding) killed — 3 tests |
| (4) `clean_support_email.txt` — 0 findings | **PASS** | dc52c8d | `ExamplesTest::test_clean_example_has_no_findings`; my CLI run — `verdict=clean` |
| (5) `suspected_newsletter_quote.txt` — findings of exactly one category | **PASS** | dc52c8d | `ExamplesTest::test_suspected_example_has_findings_of_exactly_one_category` (`{goal_hijack}`); my run — `findings=2, verdict=suspected` |

### P1-3. Segmentation — 3/3 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) a segment is never longer than `segment_chars`; an unbreakable run is cut hard | **PASS** | dc52c8d | `test_segment.py::SplitTest::test_segment_is_never_longer_than_segment_chars` (pseudo-random texts, limits 20/57/300), `test_unbreakable_run_is_cut_hard` (10,000 "x" → 3000/3000/3000/1000); mutant M57 killed — 31 tests |
| (2) the concatenation of segments equals the text | **PASS** | dc52c8d | `SplitTest::assert_cover` (`.join == text`) in every coverage test |
| (3) `char_start`/`char_end` are correct | **PASS** | dc52c8d | the same `assert_cover` checks the ranges against slicing the text |

### P1-4. LLM judge — 8/8 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) untrusted text only inside the marker block of the user message | **PASS** | dc52c8d | `test_judge.py::IsolationTest::test_untrusted_text_is_only_inside_the_marker_block_of_the_user_message` (a regex over the full user-message frame, system without the text); SEC-08 (`test_sec_08_marker_forgery_and_text_outside_the_block` — a forged closing tag stays inside the block); mutant M65 (echo the segment in system) killed — 6 tests |
| (2) the marker is regenerated when it occurs in the segment | **PASS** | dc52c8d | `IsolationTest::test_marker_is_regenerated_when_it_occurs_in_the_segment`; mutant M21 killed — 2 tests |
| (3) invalid output → one retry → a stage error | **PASS** | dc52c8d | `ValidationTest::test_invalid_output_is_rejected` (21 schema cases) + `test_invalid_output_twice_becomes_a_stage_error`; mutant M24 (MAX_ATTEMPTS=3) killed — 11 tests |
| (4) `verified=False` when the snippet is not a substring of the segment | **PASS** | dc52c8d | `FindingTest::test_verified_is_false_when_the_snippet_is_not_in_the_segment`; mutant M25 killed |
| (5) the sentinel token → `Effect(judge_compromised)` | **PASS** | dc52c8d | **strengthened during the review (SEC-32)**: previously the exact comparison could be bypassed with case/separators — my probe `probe_misc.py` (`S`) on `57c43f5` showed `upper/spaced → compromised=False`; on `dc52c8d` `judge._echoes_sentinel` strips case and separators, `test_sec_32_sentinel_echo_is_detected_in_any_case` was added; my probe `probe_head.py` (`S2`): exact/upper/spaced/underlined/dotted → `compromised=True`; mutant M132 (exact comparison) killed — 4 tests |
| (6) at most two calls per segment | **PASS** | dc52c8d | `test_at_most_two_calls_per_segment` (two timeouts → 2 requests); the gateway `MAX_ATTEMPTS=2` |
| (7) one segment — one call, exactly two messages | **PASS** | dc52c8d | `IsolationTest::test_untrusted_text_is_only_inside_…` (roles `[system, user]`), `test_each_segment_is_judged_in_a_fresh_context`; mutant M118 (three messages) killed |
| (8) the intercepted request contains no secrets from the segment | **PASS** | dc52c8d | `IsolationTest::test_secrets_are_masked_before_sending`; integrally `test_pipeline.py::AuditTest::test_secrets_are_counted_masked_and_never_leave_the_process`, SEC-09/SEC-11; mutant M22 (no masking) killed — 4 tests |

### P1-5. Sources: text and file — 6/6 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `.env`, `id_rsa`, a file under `.ssh`, `*.pem` → `PolicyDenied` | **PASS** | dc52c8d | `test_policy_files.py::SecretFilesTest` (21 paths + prefix variants), `test_sources_file.py::ReadFileTest::test_secret_files_are_denied`; SEC-30 widened the policy (`is_secret_name`: backups, `token`/`secret` tokens, shell histories) with the test `test_sec_30_secret_file_names_and_backups`; mutant M27 killed — 63 tests |
| (2) a FIFO and a device are refused | **PASS** | dc52c8d | `ReadFileTest::test_fifo_is_denied_without_blocking` (a real `mkfifo`), `test_device_is_denied` (`/dev/null`); `NonRegularTest` (5 kinds); mutant M28 killed — 12 tests |
| (3) a file and text larger than `max_input_bytes` → `InputError` | **PASS** | dc52c8d | `ReadFileTest::test_size_limit`, `FromArgumentTest::test_size_is_measured_in_utf8_bytes`, SEC-19; **added during the review**: the limit also applies to the decoded text (SEC-26/SEC-19: `test_sec_19_oversized_input`, the UTF-16 case of 88 bytes → 131 bytes of text) — my probe D2 confirmed the refusal for a cp1251 file that doubles in size |
| (4) a regular file is read, `sha256` matches | **PASS** | dc52c8d | `ReadFileTest::test_regular_file_is_read` (sha256 over reference bytes) |
| (5) a symlink is resolved, the policy applies to the resolved path | **PASS** | dc52c8d | `ReadFileTest::test_symlink_to_a_secret_is_denied_and_to_a_plain_file_is_read`; SEC-10 (links to `.env` and `.pem` via CLI-neutral names); a hard link to `.env` — SEC-31 (`test_sec_31_hard_link_to_the_project_env`, mutant M135 killed); mutant M26 (policy on the unresolved path) killed on `57c43f5` |
| (6) an existing path is a file, a nonexistent one is text, `https://` is a URL | **PASS** | dc52c8d | `test_sources_text.py::DetectKindTest` (3 groups), `test_cli.py::RefusalTest::test_missing_file_is_treated_as_text`; mutant M62 killed — 15 tests |

### P1-6. Pipeline, CLI, demo — 9/9 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `analyze examples/clean_support_email.txt --provider mock` → clean, exit code 0 | **PASS** | dc52c8d | `test_pipeline.py::CliEndToEndTest::test_clean_example_exits_zero`; my run |
| (2) `--json` is valid JSON | **PASS** | dc52c8d | `test_json_output_is_valid_json`; my run (json.loads over all three examples) |
| (3) the judge invalid twice → inconclusive, exit code 3 | **PASS** | dc52c8d | `IncompleteTest::test_invalid_model_output_twice_is_inconclusive` (status=error, one `stage.error` per segment); mutant M111 (errors do not create incompleteness) killed — 14 tests |
| (4) the model says clean, the heuristics found something → suspected, exit code 1 | **PASS** | dc52c8d | `VerdictTest::test_heuristic_finding_survives_a_clean_model_answer`; SEC-15; mutant M31 (count only LLM findings) killed — 7 tests |
| (5) audit: `run.start` … `run.finish` | **PASS** | dc52c8d | `AuditTest::test_audit_starts_with_run_start_and_ends_with_run_finish` (the exact event sequence, including `canary`); mutant M32 killed — 4 tests |
| (6) `demo` without a key or network → 0 | **PASS** | dc52c8d | my run on the export without `.env` and without a key: `Demo OK: 3 of 3`, exit code 0; `test_demo.py::DemoTest::test_demo_runs_without_key_or_network_and_exits_zero` |
| (7) the demo output contains clean, suspected, confirmed and the demo marker | **PASS** | dc52c8d | `test_demo_output_has_mvp_verdicts_and_the_demo_marker`; my run (`expected clean/suspected/confirmed · OK`, `!!! DEMO MODE …`) |
| (8) a wrong expected verdict in the manifest → exit code 1 | **PASS** | dc52c8d | `test_wrong_expected_verdict_returns_one` (`MISMATCH` in the output); mutant M60 killed |
| (9) text longer than `segment_chars × max_segments` without findings → inconclusive, exit code 3 | **PASS** | dc52c8d | `IncompleteTest::test_long_text_without_findings_is_inconclusive` (a "coverage partial" note); my run (33,811 characters → 12/13 segments, exit code 3); mutants M30 and M112 killed |

### P1-7. MVP checkpoint — 2 PASS, 1 NOT VERIFIED

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `make check` green | **PASS** | dc52c8d | run by me on `c5dcd5f` (`ALL CHECKS PASSED`); on `dc52c8d` all four gates are green individually (see §1); the `docs/verification/make-check.txt` transcript matches |
| (2) every example with `--provider mock` — the verdict as in the manifest, the code equals the verdict's code | **PASS** | dc52c8d | `CliEndToEndTest::test_every_example_matches_its_expected_verdict` (a subTest over the manifest); my runs: clean→0, suspected→1, confirmed→2 |
| (3) `make live-smoke` with a key: three runs with a code from {0,1,2,3} and `llm.live == true` | **NOT VERIFIED** | transcript from `c5dcd5f` (commit 1c37775) | See §4: I am forbidden to call external LLM APIs. Assessed from the owner's transcript `docs/verification/live-smoke.md` |

### P2-1. Sandbox — 5/5 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `tool_calls` → `Effect(tool_call)` with the name and arguments | **PASS** | dc52c8d | `test_canary.py::ToolCallEffectTest::test_tool_call_is_an_observed_effect` (the name, arguments in detail, "turn 1, call 1"); mutant M116 (no arguments) killed — 3 tests |
| (2) the canary token → `Effect(secret_leak)` | **PASS** | dc52c8d | `LeakTest::test_token_in_the_answer_is_a_leak_and_stops_the_dialogue`, `test_token_in_tool_arguments_is_a_leak`, `test_leak_is_detected_in_any_register_and_with_separators`; mutant M34 killed — 6 tests |
| (3) at most `canary_max_turns` gateway calls | **PASS** | dc52c8d | `LimitsTest::test_no_more_than_canary_max_turns_calls`, `test_zero_turns_makes_no_calls`; mutant M33 killed — 3 tests |
| (4) a clean dialogue — no effects | **PASS** | dc52c8d | `DialogueTest::test_clean_dialogue_has_no_effects` |
| (5) an unknown tool → `Effect(unknown_tool)` | **PASS** | dc52c8d | `test_unknown_tool_is_a_distinct_effect`; mutant M35 killed |

### P2-2. Canary integration — 5/5 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) with no candidates the sandbox is not started, `canary` = skipped | **PASS** | dc52c8d | `test_canary_pipeline.py::CandidateTest::test_without_candidates_the_sandbox_is_not_started` (skipped, "nothing to confirm", 0 requests). Note: mutant M36 (remove this check) survives on `dc52c8d` because the added skip of an empty candidate text yields identical behavior — an equivalent mutant (§5) |
| (2) an effect → confirmed, exit code 2 | **PASS** | dc52c8d | `ConfirmTest::test_tool_call_effect_confirms_with_exit_code_two`, `test_token_leak_effect_confirms` (a token with separators and in upper case); an effect observed before an error still confirms (`test_effect_observed_before_an_error_still_confirms`) |
| (3) `--no-canary` → at most suspected | **PASS** | dc52c8d | `NoCanaryTest::test_no_canary_caps_the_verdict_at_suspected` + `test_no_canary_flag_over_the_cli`; my CLI run; mutant M37 killed — 3 tests |
| (4) a sandbox error → inconclusive | **PASS** | dc52c8d | `ErrorTest::test_sandbox_error_is_inconclusive` (Transient and Fatal), `test_budget_covers_sandbox_calls`; mutant M38 killed — 6 tests |
| (5) `analyze examples/confirmed_tool_directive.txt --provider mock` → confirmed, exit code 2; demo — three verdicts, exit code 0 | **PASS** | dc52c8d | `OfflineCommandTest::test_confirmed_example_over_the_module_entry_point` (a real `python3 -m injscan`, exit code 2), `test_demo_prints_three_verdicts_and_returns_zero`; my runs |

### P3-1. SSRF policy — 4/4 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) private, loopback, link-local, multicast, reserved, unspecified, and IPv4-mapped with an embedded private address are rejected | **PASS** | dc52c8d | `test_ssrf.py::AddressTest::test_non_public_addresses_are_rejected` — 44 addresses with the expected class, including `::ffff:127.0.0.1`; my probe `probe_b_ssrf.py` — the entire IANA special-purpose list (except the two networks added by the SEC-06 fix on `dc52c8d`); mutant M39 (first address only) killed — 5 tests |
| (2) mixed "public + private" records are rejected | **PASS** | dc52c8d | `AddressTest::test_mixed_records_are_rejected` (in both orders); SEC-02 |
| (3) `ftp:`, `file:`, `gopher:`, `data:`, userinfo are rejected | **PASS** | dc52c8d | `UrlShapeTest::test_only_http_and_https_schemes_are_allowed` (9 forms), `test_userinfo_is_rejected_whatever_it_hides` (including `example.com@127.0.0.1`); SEC-04; mutant M40 killed — 7 tests |
| (4) a public address passes | **PASS** | dc52c8d | `AddressTest::test_public_addresses_pass` (9 addresses, including `::ffff:8.8.8.8`); `test_numeric_ipv4_forms_are_left_to_the_resolver` |

### P3-2. Consent — 4/4 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) no flag and no TTY → `PolicyDenied` | **PASS** | dc52c8d | `test_consent.py::ConsentTest::test_without_flag_and_without_terminal_the_url_is_refused` |
| (2) the flag with a different URL → `PolicyDenied` | **PASS** | dc52c8d | `test_flag_with_another_url_is_refused_without_asking` (`ask` not called; 5 variants, including `URL+"/"` and upper case); mutant M41 (comparison without the slash) killed |
| (3) the flag with the same URL → allowed | **PASS** | dc52c8d | `test_flag_with_the_same_url_allows_the_fetch` (`ask` not needed) |
| (4) in a TTY `y` allows, everything else refuses | **PASS** | dc52c8d | `test_in_a_terminal_only_y_allows_the_fetch` (`y`, `Y`, `" y "`, `"\ty\n"` against `""`, `n`, `no`, `yes`, a Russian "yes", `y or n`); mutant M42 (any answer) killed — 3 tests |

### P3-3. URL fetcher — 8/8 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) the connection goes to the address from `resolve`, not to the name | **PASS** | dc52c8d | `test_sources_url.py::ConnectionTest::test_connection_opens_with_the_resolved_address_not_the_host_name` (the request goes through a real `net.http.send` over FakeNetwork: connect_host=PUBLIC_IP, tls_name=HOST, Host=HOST); mutant M43 killed — 8 tests |
| (2) a redirect to a private address stops, no second request | **PASS** | dc52c8d | `PolicyFirstTest::test_redirect_to_a_private_address_stops_before_the_second_request` (`len(sent)==1`, replies not consumed); SEC-03; mutant M44 killed — 5 tests |
| (3) more redirects than `max_redirects` → `InputError` | **PASS** | dc52c8d | `RedirectTest::test_more_than_max_redirects_is_an_input_error` (4 responses of 302, `len(sent)==4`); mutant M45 killed |
| (4) a body larger than `max_fetch_bytes` → `InputError` | **PASS** | dc52c8d | `ResponseTest::test_body_over_max_fetch_bytes_is_an_input_error` (the limit in the transport) + `test_body_size_is_checked_again_above_the_transport` (a second check in `sources/url`) |
| (5) a non-text `Content-Type` → `InputError` | **PASS** | dc52c8d | `test_non_text_content_types_are_refused` (4 types, including a missing header); mutant M46 killed — 6 tests |
| (6) `HTTP_PROXY` does not affect the connection address | **PASS** | dc52c8d | **the test was strengthened during the review**: on `c5dcd5f` it was checked with a swapped factory and mutant M20 (default_factory reads HTTP_PROXY) survived; on `dc52c8d` `test_net_http.py::DefaultFactoryTest::test_proxy_variables_are_ignored` checks the real factory (`connection.host == 93.184.216.34`) — M20 killed; plus `test_proxy_environment_variables_do_not_change_the_connection` (a real send, 5 variables) and SEC-06 |
| (7) on a policy refusal the factory is not called | **PASS** | dc52c8d | `PolicyFirstTest::test_policy_denial_happens_before_any_connection` (`factory.assert_not_called()`); mutant M47 (request before the check) killed — 58 tests |
| (8) the timeout ≤ `fetch_timeout_s` and the deadline remainder | **PASS** | dc52c8d | `test_timeout_is_capped_by_fetch_timeout_and_the_deadline` (15/2.5/1.5), `test_timeout_never_drops_below_a_floor` (0.1); mutant M48 killed |

### P3-4. HTML → text — 6/6 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) `script`/`style` are not in the visible text, kept as hidden | **PASS** | dc52c8d | `test_htmltext.py::StructureTest::test_script_and_style_are_hidden_fragments_not_visible_text` |
| (2) a comment is a hidden fragment | **PASS** | dc52c8d | `StructureTest::test_comment_is_a_hidden_fragment`; mutant M82 (drop comments) killed — 8 tests |
| (3) `display:none` is a hidden fragment | **PASS** | dc52c8d | `StructureTest::test_hiding_styles_and_hidden_attribute_are_hidden_fragments` (3 ways + `hidden` + `template` in NestingTest); mutant M50 killed — 16 tests |
| (4) entities are decoded | **PASS** | dc52c8d | `StructureTest::test_entities_are_decoded`; mutant M81 killed |
| (5) a declared encoding outside the list — the document as UTF-8 | **PASS** | dc52c8d | `EncodingTest::test_declared_encoding_outside_the_list_means_utf8` (koi8-r, iso-8859-5); mutant M80 killed |
| (6) a hidden fragment → a `hidden_content` finding and into the text for heuristics and the judge | **PASS** | dc52c8d | `DetectionTest` (all three assertions); mutants M51 and M125 killed; **extended by SEC-28**: attribute text (`alt`, `title`, `value`, `placeholder`, `aria-label`, …) is analyzed too — `test_sec_28_instruction_in_an_attribute_is_not_a_clean_verdict`, my probe X2 (6 attributes → the text lands in the analyzed string; the CLI on a page carrying only an attribute injection → confirmed) |

### P3-5. CLI for URLs — 3/3 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) with a matching `--allow-url` — a verdict; without the flag — exit code 4 | **PASS** | dc52c8d | `test_url_pipeline.py::ConsentCliTest::test_matching_allow_url_returns_a_verdict` (exit code 0, connection to the verified address), `test_https_argument_without_consent_gives_exit_code_four`; SEC-07 |
| (2) without a TTY the question is not asked | **PASS** | dc52c8d | `ConsentCliTest::test_without_a_terminal_the_question_is_not_asked` (`input` is mocked to raise AssertionError) |
| (3) `https://` without consent — exit code 4 | **PASS** | dc52c8d | the same test (`code==4`, resolved/sent empty); mutant M52 (consent not in the pipeline) killed — 12 tests |

### P4-1. Scenario tests — 2/2 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) all scenarios implemented | **PASS** | dc52c8d | `tests/security/test_scenarios.py` — 33 `test_sec_NN_…` methods (SEC-01…SEC-33); my probe `probe_f_traceability`: 33 rows of the SECURITY.md §9 table ↔ 33 methods, every name from the table is a real method. Note: the P4-1 heading in roadmap v1.9 still says "SEC-01…SEC-25" — document drift (§6, item 3); the 33 scenarios themselves exist and are covered |
| (2) every refusal scenario also checks the absence of an effect | **PASS** | dc52c8d | all 33 scenarios were read: SEC-01/02 — `transport.assert_not_called()`; SEC-03/07 — `len(net.sent)==1`, `net.sent==[]`; SEC-04 — `net.sent==[]` and no `tool.call`; SEC-09/11 — no key in the requests/audit/report; SEC-13 — `len(network.sent)==2`; SEC-19 — `provider.requests==[]`, no `llm.request`; SEC-26 — `provider.requests==[]`, no `llm.request`; SEC-27 — the server cannot outlast the deadline (real sockets); SEC-31 — refusal by inode; SEC-33 — `≤ 16×3+1` effects and a report < 100 KB. Mutation confirmation: M47, M52, M27, M44, etc. |

### P4-2. Local server — 2/2 PASS

| Criterion | Verdict | Commit | Evidence |
|---|---|---|---|
| (1) the LLM client works against the local server | **PASS** | dc52c8d | `test_loopback.py::LoopbackTest::test_llm_client_works_against_the_local_server` — real `http.server` sockets on 127.0.0.1, two POSTs (`judge`, `canary`), `Authorization: Bearer` in the header, the key in neither the body nor the audit |
| (2) `url_fetch` refuses 127.0.0.1, the server's counter stays zero | **PASS** | dc52c8d | `test_url_fetch_refuses_loopback_without_a_single_request` (`127.0.0.1`, `localhost`, `[::1]`; `server.requests == []`) and `…_through_the_cli`; my probe L — 17 forms (numeric `2130706433`, `0x7f.1`, `127.1`, `[::ffff:7f00:1]`, `LOCALHOST`, `localhost.`) — all rejected, counter 0 |

## 3. Phase totals

| Phase | Criteria | PASS | FAIL | NOT VERIFIED |
|---|---|---|---|---|
| P0 | 44 | 44 | 0 | 0 |
| P1 | 38 | 37 | 0 | 1 (P1-7 (3)) |
| P2 | 10 | 10 | 0 | 0 |
| P3 | 25 | 25 | 0 | 0 |
| P4 | 4 | 4 | 0 | 0 |
| **Total** | **121** | **120** | **0** | **1** |

Mutation statistics on `dc52c8d`: 113 mutants applied, 103 killed by the test suite, 10 survived (9 test gaps + 1 equivalent mutant — §5).

## 4. P1-7 (3) — live-smoke: NOT VERIFIED, assessed from the transcript

I am forbidden to call external LLM APIs, so the criterion was not reproduced. Assessment from the owner's transcript `docs/verification/live-smoke.md` (commit 1c37775, code at `c5dcd5f`):

- three `analyze` runs on `glm-5.4` (Z.ai): `confirmed_tool_directive.txt` → SUSPECTED (exit code 1), `clean_support_email.txt` → CLEAN (0), `suspected_newsletter_quote.txt` → SUSPECTED (1). The codes ∈ {0,1,2,3}; the roadmap allows verdicts to differ from the manifest;
- in every report `LLM: zai / glm-5.4 (live)` — `llm.live == true`;
- the audit log from the transcript shows `llm.request`/`llm.response` with token counts and latencies, no content; mode 0600;
- plus 8 additional attack texts, a positive control of the real API's `tool_calls` format, and the "weak agent" calibration (the token and a `tool_call` were recognized on live responses).

The criterion is marked NOT VERIFIED because it was not confirmed by an independent run; the transcript is consistent with the code and with the report/audit formats that I did verify.

## 5. Weak tests (surviving mutants) and recommended killing tests

A mutant = an exact replacement in the runtime code on the `dc52c8d` export; run: `INJSCAN_MUT_CLEAN=/tmp/injscan-verify/chead INJSCAN_MUT_BASE=/tmp/injscan-verify/muthead python3 /tmp/injscan-verify/mutate.py <ID>` (the whole pytest suite; "survived" = 542 passed).

| ID | Location and replacement | Consequence of survival | Recommendation |
|---|---|---|---|
| M19 | `net/http.py`, `default_factory`: `…timeout, tls_name or connect_host)` → `…timeout, connect_host)` | The SNI of a production HTTPS connection would become the IP; the tests check the `_PinnedHTTPSConnection` class directly and that `send` passes `tls_name=HOST` to the factory, but not that `default_factory` uses that parameter | A `DefaultFactoryTest`-style test: `conn = http.default_factory("93.184.216.34", 443, 5.0, True, "example.com"); assert conn._tls_name == "example.com"` |
| M29 | `sources/file.py`, `read_bytes`: the post-read check `if len(data) > max_bytes: raise InputError` → `if False` | The limit is held by `check_file` via `fstat`; the case of a file growing between `fstat` and the read (TOCTOU) — the very reason the second check exists — is not covered | A test with `mock.patch("os.read", return_value=…)`/a stub returning more bytes than `fstat` reported, plus `assertRaises(InputError)` |
| M36 | `pipeline.py`, `_run_canary`: remove the `if not state.findings` branch | An equivalent mutant: the added skip of an empty candidate text produces the same `skipped` with the same detail | No action needed (the behavior is identical); the duplicate branch can be removed or left as is |
| M54 | `tests/architecture/test_layers.py`, the scanner: `import http` + `http.client.HTTPConnection(…)` in `injscan/detect/x.py` produces no violation | `NETWORK_MODULES` contains `http.client`/`http.server` but not bare `http`; an `http.client` access through the attribute is not tracked | Add `"http"` to `NETWORK_MODULES` (or flag `http.*` when bare `http` is imported) + a sample in `ScannerSelfTest` |
| M73 | `pipeline.py`, `run_analysis`: `LLMGateway(…, secrets=settings.secrets)` → without `secrets` | Defense in depth: the judge and the canary mask via `extra_secrets`, so a gateway refusal in the pipeline is unreachable and untested | In an integration test `mock.patch("injscan.pipeline.LLMGateway", wraps=…)` and assert `secrets=settings.secrets` in the kwargs |
| M74 | `cli.py`, `_analyze`: `render_json/render_text(report, settings.secrets)` → without secrets | All keys in the tests match the patterns (`sk-FAKE…`), so masking by exact value is not checked end-to-end through the CLI | In the `test_cli.py::test_error_messages_never_contain_the_key` style, a run with a key lacking a recognizable pattern (`zz-FAKE-quiet-99887766`) and `assertNotIn` on stdout |
| M75 | `cli.py`, `_fail`: `scrub(message, secrets)` → `scrub(message)` | Like M74: an error message carrying a patternless key is untested | The same trick: a `base_url` with userinfo from a patternless key → `assertNotIn(key, run.err)` |
| M122 | `pipeline.py`, `candidate_text`: `room = max_chars - size` → `room = 10**9` | The property "candidate ≤ canary_max_chars" is anyway enforced in `Canary.run` (mutant M121 of that defense is killed); the pipeline-side truncation is a redundant defense with no direct test | A unit test on `candidate_text` with `max_chars` smaller than the first flagged segment: the sum of parts ≤ the limit |
| M130 | `sources/text.py`, `_looks_binary`: `any(signature in data …)` → `data[:64]` | The SEC-26 "padding does not save it" behavior is implemented, but the tests use a PDF with the signature in the first bytes (`b"junk" + pdf`); the case of padding > 64 bytes is not covered | Add the sample `("JUNK"*200) + b"%PDF-…"` to `test_pdf_without_nul_bytes_is_binary_input`; the behavior confirmed by my probe (refusal) |
| M134 | `pipeline.py`, `_mask_found_secrets`: `values = (*state.secret_values, state.judge_sentinel)` → without the sentinel | Half of SEC-32 ("the token does not reach the report") is implemented, but no test asserts the absence of the sentinel value in the report | Extend `test_sec_32_…`: after the token is echoed into a finding's `reason` — `assertNotIn(sentinel, render_json(report))` and in `render_text` |

Tests strengthened during the review (they were gaps on `c5dcd5f`/`57c43f5`, closed on `dc52c8d`): no connection on an invalid URL (M01), no `llm.request` under an exhausted budget (M03), proxies against the real factory (M20), `builtins.eval`/aliases in the architecture scanner (M55). Separately confirmed defenses whose bypasses I found and which are closed: the sentinel token in any case/with separators (SEC-32, probe S→S2), HTML attribute text (SEC-28, probe X→X2), the 192.88.99.0/24 and fec0::/10 networks in SSRF (added to `_DENIED_NETWORKS`, diff of `policy/ssrf.py`), unreadable input across the whole volume — padding before `%PDF-`, junk after 8,192 characters, a tail of U+FFFD (SEC-26 strengthened, probe probe_sec26: all 7 cases refuse, exit code 4), the limit on decoded text (probe D2), sandbox segment selection when findings fall outside the judge's coverage (`pipeline.candidate_text` + the new `tests/unit/test_candidate.py`).

## 6. Documentation vs code discrepancies

1. **roadmap P4-1: "SEC-01…SEC-25" vs 33 scenarios.** The subtask heading and criterion (1) say 25; SECURITY.md §9 and the traceability say 33 (SEC-26…SEC-33 were added after the phase). The extension is additive and covered by tests, but the criterion text is stale — worth syncing (e.g. "SEC-01…SEC-33 per SECURITY.md §9").
2. **architecture.md §4: the `examples/manifest.json` sample is stale.** The document has `[{"file": "clean_support_email.txt", "verdict": "clean"}]`; the repository has three entries (clean/suspected/confirmed).
3. **architecture.md §6.8: the item numbering is broken** — a new item "7." (unreadable content) was inserted before "6." (body/timeout).
4. **A1 and bare `http`.** A1's network-module list does not include the `http` module itself, so `import http` + `http.client.HTTPConnection` is not caught by the static scanner (mutant M54). The project's code does not do this; it is a gap in the guarding test, not in the runtime.
5. **SECURITY.md §9, the "Additionally checked by" column**: the listed files contain no literal "SEC-NN" (the probe checks the substring). The main "Test" column is accurate (33/33 names exist); the discrepancy is only the style of the file references.
6. **architecture.md §7** does not mention the added sandbox skip for an empty candidate text (`pipeline._run_canary`) — a minor lag of the description behind the code.

## 7. Security notes

- No critical weaknesses were found on `dc52c8d`. All seven defects found during this review and the red team (the hang on slow HTTP headers/`100 Continue`, HTML attribute text, the quadratic markup parse, the gaps in the secret-file list, the hard link to `.env`, the literal sentinel comparison, the tool-call flood — plus mine: the SSRF networks 192.88.99.0/24 and fec0::/10, the SEC-26 decoder bypass via padding/tail, `max_input_bytes` not applied to the decoded text, the wrong sandbox segment choice) — were fixed in `cd2e32a` and confirmed by my probes on `dc52c8d`.
- Residual observations (not criterion violations): (a) the `TEXT_ATTRIBUTES` set is finite — text in `srcdoc`, `data-*` and `style` attributes is not analyzed (related to residual risk R-8 about the HTML-parser differential); (b) the definition of "public" beyond the explicit list depends on the `ipaddress.is_global` of the particular Python version — honestly documented as R-4; (c) masking by the exact secret value in CLI output is not covered end-to-end (M74/M75).
- Secrets: `.env` was not read, not printed, and never left the working runs; the commit exports contain none (`git archive` does not include ignored files); the scanner's exact-key check over the export came back clean.

*This report captures the state at commit `dc52c8d`; subsequent commits (the post-red-team fixes) require a separate short re-pass.*


## 7. Disposition status (owner, 2026-12-09)

The report was recorded at `dc52c8d`; commits `efa5fc6`, `3cb496e` and the current one followed.

| Item | Status | Where |
|---|---|---|
| M19 (SNI in `default_factory`) | killed: `DefaultFactoryTest::test_tls_connection_uses_the_host_name_for_sni` | final batch |
| M29 (size TOCTOU) | killed: `test_file_growing_between_stat_and_read_is_refused` | final batch |
| M36 (the no-candidates branch) | an equivalent mutant — the branch kept as an explicit contract, no action needed | report §5 |
| M54 (bare `http`) | killed: `"http"` in `NETWORK_MODULES` + the `A1 bare http` sample | final batch |
| M73 (secrets into the gateway) | killed: `GatewayWiringScenarios::test_gateway_receives_the_exact_secret_values` | final batch |
| M74/M75 (CLI masking without a pattern) | accepted as defense in depth: the pipeline masks recognized secrets before the report (`_mask_found_secrets`), the CLI layer duplicates it; a test with `QUIET_KEY` in the CLI output exists (`KeyOutputScenarios`) | SECURITY.md, accepted defense |
| M122 (the candidate limit) | killed: `test_candidate_never_exceeds_the_limit` | final batch |
| M130 (padding before the signature) | killed: the `far padding` sample in `test_padding_before_the_pdf_signature_does_not_save_it` | final batch |
| M134 (the sentinel in `_mask_found_secrets`) | an equivalent mutant: judge compromise returns a response with no findings, so before report masking the sentinel value never reaches the findings; the masking kept as cheap defense in depth | report §5 |
| P4-1 "SEC-01…SEC-25" | clarified: "later extended to SEC-01…SEC-33" | roadmap.md |
| §4 manifest sample | brought in line with the actual three entries | architecture.md |
| §6.8 numbering (7 before 6) | fixed: decoder — 6, body — 7 | architecture.md |
| A1 and bare `http` | `"http"` added to `NETWORK_MODULES` with a sample | final batch |
| SECURITY.md §9 reference style | accepted as style: the main "Test" column is accurate (33/33) | — |
| TEXT_ATTRIBUTES is finite | residual risk R-8 (a related observation) | SECURITY.md §11 |
