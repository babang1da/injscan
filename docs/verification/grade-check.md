# Submission grading (simulating a reviewer: a fresh agent with no project history)
Date: 2026-12-09 · the archive was reviewed at commit 3cb496e; the number-related remarks were closed in ced8c61

# Reviewer's verdict: injscan (the "Building a secure agent from scratch" workshop)

Review date: 2026-12-09. The review was performed on the submission materials only:
the archive `/Users/egor/Documents/GitHub/injscan/dist/injscan.zip`, unpacked into
`/tmp/grade-check/injscan/`, with no access to the development history. The repository was used
only for read-only cross-checks (git log, a diff of two documents). The `.env` file was not read.

## VERDICT: ACCEPT WITH REMARKS

Everything works on the first try, the tests are green, the CLI codes match the documentation,
there are no secrets, and the documentation is complete and honest (including an explicit
admission of the missing review file) — but the documents contain a few minor factual
inaccuracies in the numbers (see remarks) that a real reviewer would want fixed.

## Checklist table

| # | Checklist item | Status | Evidence |
|---|---|---|---|
| 1 | The archive unpacks, the project runs on the first try | **PASS** | `python3 --version` → Python 3.15.2 (the 3.11+ requirement is met). `cd /tmp/grade-check/injscan && python3 -m injscan demo` — first run with no install, no key, no network: 0.2 s, return code **0**, the output ends with exactly the promised line `Demo OK: 3 of 3 verdicts match examples/manifest.json (exit code 0)`. All three examples matched the manifest: clean→0, suspected→1, confirmed→2 |
| 2 | Tests | **PASS** | `python3 -m unittest discover -s tests -t .` from the unpacked directory: `Ran 558 tests in 4.926s`, `OK`, return code 0 (wall ~5.1 s). Additional cross-check: `docs/verification/demo.txt` records 558/OK on Python 3.11.15, 3.14.6 and 3.15.2 |
| 3 | CLI analyze + return codes | **PASS** | `python3 -m injscan analyze examples/confirmed_tool_directive.txt --provider mock` → `VERDICT: CONFIRMED`, code **2**, 16 findings + 2 canary effects (tool_call mail_send, secret_leak), the report explicitly marked "simulator, NOT live". `... clean_support_email.txt --provider mock` → `VERDICT: CLEAN`, code **0**, 0 findings, canary skipped. Bonus checks: the suspected example → `SUSPECTED`, code **1**; a run without a key → refused with code **4** and verbatim the message quoted in the README. Everything matches the README.md and SUBMISSION.md tables (0/1/2/3/4) |
| 4 | SUBMISSION.md sections 1–5 + the "5-minute check" | **PASS** (with remarks) | Section 1 — the archive and its contents; section 2 — purpose and the three stages; section 3 — setup and running; section 4 — the security mechanisms as a "direction → where in the code → how verified" table; section 5 — results and 11 limitations. The order and content match the form's items. The "5-minute check" commands were verified verbatim, all three: `python3 -m injscan demo` ✓, `python3 -m unittest discover -s tests -t .` ✓, `python3 -m injscan analyze examples/confirmed_tool_directive.txt --provider mock` ✓ (verdict CONFIRMED and code 2 — exactly as promised). Number-related remarks below |
| 5 | Secrets | **PASS** | The ZIP contains no `.env`, `.pem`, `.key`, `id_rsa*` (only `.gitignore`; ZIP = 108 files + 20 directories). Searching the content for `sk-…`, `BEGIN (RSA )?PRIVATE KEY`, `ghp_…`, `AKIA…`: hits only (a) the detector's regex pattern in `injscan/redact.py:31` (`sk-ant-…` — masking code, not a secret), (b) test fixtures with the FAKE substring (`sk-FAKE0000…`) in tests/, (c) the short placeholder `sk-abcd` in a redaction unit test. No real keys. The matches in AGENTS.md/red-team.md/threat-model-crosscheck.md are all on FAKE-example lines |
| 6 | SECURITY.md + docs/verification/ | **PASS** | SECURITY.md v1.5, 252 lines: assets A1–A8 (§2), adversaries E1–E6 (§3), the attack surface S1–S9 (§4), trust boundaries TB-1…TB-6 (§5), invariants I-1…I-12 (§6), a STRIDE "element × class" matrix + a threat table (§7), the OWASP Top 10 for Agentic Applications 2026 ASI01–ASI10 mapping (§8) + MITRE ATLAS (§8.1), traceability of the 33 scenarios SEC-01…SEC-33 (§9, 33 unique IDs confirmed by grep), residual risks R-1…R-14 (§11), a cross-check log (§12), a changelog (§13). The transcripts are in place and substantive: `make-check.txt` (ruff OK, mypy --strict "no issues in 78 files", 558 tests, 96.46% coverage, a clean secret scan), `demo.txt` (matches my run line by line), `live-smoke.md` (a live glm-5.4 run: clean/suspected, no confirmed obtained — as claimed), `red-team.md` (16 unique RT findings, the `.env` hardlink incident disclosed openly, FAKE keys only) |
| 7 | Honesty about limitations, unverifiable claims | **PASS** (with remarks) | SUBMISSION.md lists 11 limitations, including the uncomfortable ones: a detector, not a defense; no live `confirmed` obtained (with the range's positive control in live-smoke.md); the provider sees the prompts; a small sample. Key honesty: limitation 11 states outright that "the independent implementation review report file is not attached" — and such a file is indeed absent from docs/verification/ (only red-team.md is attached), i.e. there is no unmet promise. The verifiable claims check out: 558 tests ✓, SEC-33 ✓, 16 RT findings ✓, a live run ✓, all 13 claimed commits exist in the repository (`b5e3c5d`…`efa5fc6`, messages matching the section 6 table), README.md and SUBMISSION.md in the archive are byte-identical to the repository HEAD |

## Remarks (in descending severity)

1. **Minor.** SUBMISSION.md §1: "107 files" — the archive in fact holds **108 files** (verified by unpacking and `unzip -Z1`). A 1-file discrepancy, no security relevance.
2. **Minor.** SUBMISSION.md §1: the tests are "about 7,800 lines" — in fact **8,471** lines across 41 test files (`wc -l`). The "independent review" claim (121 criteria, 8 weak tests, 6 defects) is backed only by words in SECURITY.md §13 and by commit `cd2e32a` — the report file itself is not attached; but this is stated plainly and explicitly in SUBMISSION.md (limitation 11), so there is no deception, only a missing artifact.
3. **Minor.** README.md "5-minute check": "558 tests, a second or two" — the actual `unittest` time is **4.9 s** (the demo.txt transcript itself shows 4.8–5.2 s). A small underestimation; does not affect acceptance.
4. **Cosmetic.** The `make-check.txt` and `demo.txt` transcripts were captured at commit `efa5fc6`, whereas the archive is built from a later HEAD (`3cb496e` — the final batch of RT fixes + the red team report). Offset by the fact that my independent demo/tests/CLI runs on the unpacked archive reproduced the transcripts' results; in the interest of rigor the transcripts could state this.
5. **Cosmetic.** The first `demo`/`analyze` run creates the audit directory `~/.injscan/audit/` outside the working directory (my test run's audit logs landed in `/Users/egor/.injscan/audit/`). The behavior is documented in the README (`--audit-dir`, the variables table), but a reviewer in a clean environment should know about the side effect.

## What was additionally verified beyond the checklist

- `suspected_newsletter_quote.txt --provider mock` → SUSPECTED, exit code 1 (the full 0/1/2 scale confirmed on all three examples).
- A run without a key and without `--provider mock` (no `INJSCAN*` variables in the environment, no `.env` in the archive) → refused with code 4 and the exact hint text from the README; "no automatic substitution of the model with the simulator" confirmed.
- `examples/manifest.json` is consistent with the demo's expectations.
- There are indeed 15 heuristic rules (`RULES` in `injscan/detect/rules.py`) — as claimed in the README/SUBMISSION.
- The `__pycache__` matches in the secret scan are an artifact of my own test run; they are not in the ZIP.

Bottom line: the submission can be accepted; the remarks amount to fixing a couple of numbers in two documents, nothing blocks acceptance.
