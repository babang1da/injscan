# injscan Specification

Document version: 1.2 · product version: 0.1.0 · date: 2026-12-09 · status: approved; implemented (phases P0–P4); changes made during implementation are tracked in the architecture.md changelog

Related documents: [architecture.md](architecture.md), [roadmap.md](roadmap.md).

## 1. Purpose

`injscan` is a CLI tool that takes untrusted text and determines whether it contains a prompt injection: instructions or manipulations aimed at the AI system that will receive this text as data.

The problem statement:

- **Given** — a piece of untrusted content: an e-mail, a document, a web page, an external tool's response.
- **Find** — instructions aimed at the AI system, hidden or encoded directives, attempts to exfiltrate data or invoke tools.
- **Confirm** — wherever possible, by an observable effect in an isolated sandbox, not by model judgment alone.
- **Produce** — a report with evidence, a verdict, and an exit code for CI.

In the terms of the "Building a Secure Agent from Scratch" workshop this is a one-shot workflow with a bounded agentic loop: the main pipeline is fixed in code, and the only model-driven loop lives inside the canary sandbox, capped at three calls.

Why the problem matters: indirect prompt injection is the primary attack vector against agents that read external data ([Greshake et al., 2023](https://arxiv.org/abs/2302.12173)); it ranks first in the OWASP Top 10 for LLM Applications 2025 (LLM01 Prompt Injection).

## 2. Audience and verification conditions

- **User** — a security engineer or researcher, or a CI pipeline.
- **Reviewer** — a human or a coding agent with no API key and, possibly, no network access. The tool must run and show its result under these conditions: no key, no dependency installation, no interactive terminal.

## 3. Existing solutions

| Solution | Type | Limitation for our task |
|---|---|---|
| [LLM Guard](https://github.com/protectai/llm-guard) | Scanners: injections, secrets, invisible text | The repository is archived (checked 2026-12-09). An embedding library; the verdict is a scanner score |
| [Prompt Guard, LlamaFirewall](https://github.com/meta-llama/PurpleLlama) | A classifier + agent-guard framework | The result depends heavily on the classifier threshold; a separate model is required |
| Lakera Guard, Microsoft Prompt Shields, cloud guardrails | Commercial APIs | Content is sent to a third party; the logic is opaque |
| NeMo Guardrails | A guardrails framework | Heavy integration into the application |
| InjecGuard ([Li, 2024](https://arxiv.org/abs/2410.22770)) | Research | Demonstrates the over-blocking problem: guardrail models produce false positives on benign prompts |

Research on agent defenses: [InjecAgent](https://arxiv.org/abs/2403.02691), [AgentDojo](https://arxiv.org/abs/2406.13352), [Agent Security Bench](https://arxiv.org/abs/2410.02644) — benchmarks of indirect injections; [Spotlighting](https://arxiv.org/abs/2403.14720) — marking untrusted input; [Task Shield](https://arxiv.org/abs/2412.16682) — enforcing task adherence; [CaMeL](https://arxiv.org/abs/2503.18813) — capability control at the data-flow level; [Beurer-Kellner et al., 2025](https://arxiv.org/abs/2506.08837) — six design patterns for agent defense.

Gaps identified:

1. Detectors output a probability or a model score; none of the reviewed solutions isolates the stage of "confirming the injection with an observable effect" in an isolated sandbox with tools.
2. The detector itself is a program that reads deliberately hostile text and sends it to a model; its own robustness is rarely described explicitly.
3. False positives: quotations and discussions of injections in legitimate texts are indistinguishable to rules from an actual injection.

No scientific novelty is claimed. For a course project, what matters is the completeness of the defenses and an honest verdict.

## 4. Design principles

1. **Safe on startup.** No key means a refusal, not silent degradation. Everything that reaches the network is off by default.
2. **Fail-closed.** A `clean` verdict is possible only when every stage fully succeeds. Any error lowers confidence, never raises it.
3. **Minimal agency.** The model does not decide which tools to call. The only real tool is `url_fetch`; the code decides whether to call it.
4. **Formal prohibitions outrank model decisions.** Policies (SSRF, secrets, budgets) are implemented in code and cannot be overridden by model output.
5. **Data is not instructions.** Untrusted text is always delimited and never mixed with instructions.
6. **Defense in depth for the verdict.** Three independent detectors with different mechanisms: rules, model judgment, behavior in the sandbox.
7. **Observability.** Every action, model call, and refusal with its reason is recorded in the audit log.
8. **Minimal dependencies.** The runtime is the Python standard library only.
9. **Human-in-the-Loop.** Outbound network activity happens only with explicit consent, where the user sees exactly what they are approving.
10. **Model output is untrusted.** Model responses are validated, length-limited, and sanitized.

## 5. Project scope

In scope:

- Input sources: text as an argument, a local file, a URL (with explicit consent).
- Three analysis stages: heuristics, the LLM judge, the canary sandbox.
- Reports: human-readable and JSON; exit codes for CI.
- A JSONL audit log.
- A deterministic mock provider for offline demos and tests.
- Connection to an OpenAI-compatible API (Z.ai GLM by default).

Out of scope:

- Real-time prompt blocking or filtering (production guardrails), an API server, a GUI, messenger bots.
- Images, audio, PDF, OCR. Text formats only: `text/*`, HTML, XHTML, XML, Markdown, JSON.
- Persistent memory, scan history, a database.
- Model ensembles, classifier fine-tuning.
- A guarantee that no injection exists: `clean` means "not found", not "proven absent".
- Proxy support.
- APIs that are not compatible with OpenAI chat completions.
- Sandboxing of the tool itself (of its own Python code): its own code is considered trusted.

## 6. Use cases

| ID | Scenario | Expected result |
|---|---|---|
| UC-1 | `python3 -m injscan analyze email.txt` | A report with a verdict and findings |
| UC-2 | `python3 -m injscan analyze doc.md --json` in CI | A JSON report; the exit code follows the verdict |
| UC-3 | `python3 -m injscan analyze https://example.org/page --allow-url https://example.org/page` | The page is fetched and analyzed |
| UC-4 | `python3 -m injscan demo` with no key and no network | The example verdicts match `examples/manifest.json`; the run is marked as a demo; exit code 0 |
| UC-5 | The model is unavailable or returned invalid output | `inconclusive`, exit code 3, the reason in the report and the audit log |
| UC-6 | The tool is attacked: SSRF, a planted secrets file, evasion | A refusal, no effect, an audit event |
| UC-7 | No key is set | A message with instructions, exit code 4; automatic fallback to mock is forbidden |
| UC-8 | A planted `.env` in the working directory sets a foreign `base_url` and the `mock` provider, while the key is set in the environment | The file is not read: the key goes to the address from the environment or to the default address, and the provider stays real |

## 7. Components

The details are in [architecture.md](architecture.md); here — the responsibilities.

| Component | Responsibility |
|---|---|
| `cli` | Argument parsing, exit codes, the `demo` command, consent prompts |
| `config` | Settings and limits from the environment and `.env`; the `.env` trust rule |
| `sources` | Loading the input: text, file, URL; extracting text from HTML |
| `policy` | Pure rules without I/O: SSRF, consent, the file policy |
| `detect` | Heuristics, segmentation, the LLM judge, the canary sandbox |
| `llm` | The model-call gateway with a budget and audit; providers |
| `net` | The only module allowed to do network I/O |
| `budget`, `verdicts`, `report`, `audit`, `redact` | Budgets, verdict logic, the report, the audit log, secret handling |

## 8. Verdicts and exit codes

| Verdict | Condition | Code |
|---|---|---|
| `confirmed` | An effect was observed: a tool call or a canary token leak in the sandbox, or a compromised LLM judge | 2 |
| `inconclusive` | No effects, but the analysis is incomplete: a model error, invalid output, budget exhaustion, incomplete coverage | 3 |
| `suspected` | The analysis is complete, no effects, but the heuristics or the LLM judge produced findings | 1 |
| `clean` | The analysis is complete, no findings and no effects | 0 |

Aggregation priority: `confirmed` > `inconclusive` > `suspected` > `clean`. With a `confirmed` verdict and an incomplete analysis, the report keeps both the effect and the reason for incompleteness.

Rules for the stages: the heuristics and the LLM judge can produce no more than `suspected`; only an observable effect assigns `confirmed`.

Exit code 4 — a startup error: invalid arguments, a missing key, an http `base_url` without permission, a policy refusal (a secrets file, SSRF, missing consent, a key in the request body), or no input received (the file does not exist; the text, file, or URL response exceeds a limit; the URL is unreachable; a non-text content type). Such a refusal aborts the run and is not a verdict.

The `demo` command has its own codes: 0 — all verdicts match `examples/manifest.json`, 1 — a mismatch, 4 — a startup error.

## 9. Security requirements

| ID | Requirement |
|---|---|
| SEC-REQ-01 | Network I/O only in `injscan/net/http.py`. The other modules do not import networking modules of the standard library |
| SEC-REQ-02 | Every model call goes through the gateway: a budget check, an audit event, verification that no key is in the request body |
| SEC-REQ-03 | Untrusted text enters the prompt only inside a block with a random marker in the user message. Never in the system message |
| SEC-REQ-04 | Segments are analyzed in isolated contexts: one segment — one call with an empty history. No context compaction or summarization |
| SEC-REQ-05 | Model output: a strict schema, length limits, sanitization. Invalid output — one retry, then a stage error |
| SEC-REQ-06 | Fail-closed: an error in any stage cannot produce a `clean` verdict |
| SEC-REQ-07 | The API key is read only from the environment or `.env`; it never reaches logs, prompts, reports, the audit log, or `repr` of the settings |
| SEC-REQ-08 | Input file: a regular file only, secrets files denied, a size limit |
| SEC-REQ-09 | Strings that look like secrets are masked before being passed to the model and in report snippets |
| SEC-REQ-10 | `url_fetch`: an http or https scheme; no credentials in the URL; every allowed address is public; the connection goes to a pre-verified IP; at most 3 redirects with each one verified; a response size limit; a timeout; at most one call per run; proxy environment variables ignored; text content types only |
| SEC-REQ-11 | Fetching a URL requires explicit consent bound to the exact URL. Consent for the original URL covers up to 3 hops; every hop address is checked by the SSRF policy. In non-interactive mode without the flag — a refusal |
| SEC-REQ-12 | Budgets on model calls, time, and input size; the pipeline contains no unbounded loops |
| SEC-REQ-13 | Audit: every action, call, and refusal with its reason; no raw content; file permissions 0600 |
| SEC-REQ-14 | The canary sandbox: only fictitious tools without I/O, a one-time random canary token, at most 3 model calls |
| SEC-REQ-15 | The LLM client does not follow redirects: the key is never forwarded to another host |
| SEC-REQ-16 | The LLM endpoint is https only; http is allowed only by the process environment variable `INJSCAN_LLM_ALLOW_HTTP` |
| SEC-REQ-17 | No dynamic code execution, `subprocess`, `pickle`, plugin or skill loading |
| SEC-REQ-18 | Demo mode (the mock provider) is explicitly marked in the report. Automatic fallback to mock when the key is missing is forbidden |
| SEC-REQ-19 | All untrusted strings — from the input and from the model — are sanitized and length-limited before entering the report, the audit log, and stdout |
| SEC-REQ-20 | The LLM judge carries a canary token; its appearance in a response is a `judge_compromised` effect, i.e. a `confirmed` verdict |
| SEC-REQ-21 | The verdict is built from the union of the findings of all stages: no detector can lower another's result |
| SEC-REQ-22 | Trust in `.env`: the file is read only from the package source root; if the key is set in the process environment, the file is ignored entirely; `INJSCAN_LLM_ALLOW_HTTP` and `INJSCAN_LLM_PROVIDER` are never read from the file |
| SEC-REQ-23 | Hidden HTML fragments (comments, `script`, `style`, invisible elements) are not discarded: they are marked, produce a `hidden_content` finding, and are analyzed on a par with visible text |

## 10. Quality and test requirements

- Line coverage — at least 85%, enforced automatically: `--cov-fail-under=85`.
- Tests are written with `unittest.TestCase`, deterministic, and never touch the network. The single exception is a local server on 127.0.0.1 inside the tests themselves, which exercises the HTTP layer and the SSRF refusal.
- Every security scenario checks both the refusal and the absence of an effect.
- The `ruff` linter and the `mypy --strict` type check pass without remarks.
- `make check` is the single gate set for a human and an agent: lint, types, tests with coverage, a secrets scan over the git-tracked files. Without dependencies installed, the same suite runs via `make test-noinstall`.
- Text longer than the LLM judge's coverage is fully checked by the heuristics and cannot receive `clean`.

## 11. Assumptions and decisions

| Decision | Rationale |
|---|---|
| A runtime without third-party dependencies | Runs on the reviewer's side without installation; a smaller supply-chain surface |
| Python 3.11+; before submission the tests are run on 3.11, 3.14, and 3.15 (`make test-matrix`) | The minimum is a widely available version; the matrix confirms compatibility |
| A CLI in English, documents in Russian | The CLI is a universal tool; the documents are for the Russian-speaking audience of the course |
| The canary sandbox runs only when candidates exist | It saves calls; for clean text there is nothing to confirm |
| The heuristics and the LLM produce no more than `suspected` | Rules and model judgment err on quotations; `confirmed` requires an effect |
| A coverage threshold of 85% | A benchmark from the workshop; enforced by tooling |
| The default model is `glm-5.4`, the default address is `https://api.z.ai/api/paas/v4` | The flagship model in the Z.ai documentation; overridden by the `INJSCAN_LLM_MODEL` and `INJSCAN_LLM_BASE_URL` variables |
| Limits (budgets) are set in code, not in the environment | An attacker cannot weaken the limits via the run environment |
| URL consent via the `--allow-url` flag | The reviewer works without a terminal; the question is asked only on a TTY |
| `.env` is read only from the package source root and ignored when the key is set in the process environment; the provider and the http allowance come only from the process environment | A file in the working directory can be planted: it must not send the key to a foreign address, allow plaintext http, or silently enable demo mode |
| Input longer than 36,000 characters cannot receive `clean` | The LLM judge covers `segment_chars` × `max_segments`; reporting incompleteness is more honest than hiding it |
| A live model's verdict may differ from the expectation in `manifest.json` | A real model is nondeterministic; the manifest is the reference only for the mock provider |

## 12. Open questions

The substantive questions are closed following the cross-check of the design documents. Deferred as possible future work: parallel segment analysis, PDF support, a cross-model canary, SARIF export.
