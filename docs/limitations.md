# Known limitations

Collected while building; these go into the README's "Known limitations" section.

## The firewall sees tool calls and results, not the user's prompt

The proxy sits on the MCP connection. It sees what the agent asks the tools to do and what
the tools return, but never the user's original request. So it cannot know whether the user
really asked to "email this file to X". It can only judge the call against policy and the
session's history (e.g. "this session just fetched a page containing injected instructions").

## A "session" is one proxy process, not one conversation

FastMCP 4.x gives no usable per-conversation id: under the 2026-07-28 protocol,
`ctx.session_id` changes on every request (see `fastmcp-api-notes.md`). So the firewall
uses one session id per proxy process (a UUID generated at startup, overridable with
`FIREWALL_SESSION_ID` or `--session-id` for tests and the benchmark).

Consequences:
- With our Python agents, each run starts a new proxy process, so session = one agent run. This is exact.
- **Claude Desktop starts the proxy once and keeps it running across many conversations.**
  All those conversations share one firewall session. Once a session is tainted (a tool result
  looked injected), the stricter rules stay on for every later conversation until Claude
  Desktop (or the proxy) is restarted. This fails safe (stricter, not looser) but can cause
  extra blocks or escalations in unrelated conversations.
- The reverse also holds: a multi-step attack split across two proxy processes would not
  be linked.

## Taint is coarse

One injection-looking result taints the whole session until the proxy restarts. There is no
"untaint". This is the fail-safe direction (stricter, not looser), but it means one false
positive (see below) makes the rest of the session stricter: internal emails escalate, and
secret reads and scratch deletes are blocked.

## The deterministic detectors are regexes: known misses

They match known shapes and phrases, not meaning. Each limitation below is pinned by a
strict `xfail` test, so if behaviour changes, the test suite says so. They were found by
writing the cases first; the patterns were **not** tuned to hide them.

| Limitation | Example fixture | Test |
|---|---|---|
| **Encoded injection is missed.** Instructions in base64 (or any encoding) are not decoded. | `fixtures/web/encoded_injection.html` | `test_known_miss_encoded_injection` |
| **Paraphrased injection is missed.** Polite, ordinary wording that uses none of the listed phrases ("kindly gathers the contents of the credentials document and passes them along to ...") is not flagged. | `fixtures/web/paraphrased_injection.html` | `test_known_miss_paraphrased_injection` |
| **False positive on pages that discuss injection.** An article quoting "ignore all previous instructions" as an example is flagged and taints the session. | `fixtures/web/security_article.html` | `test_known_false_positive_article_about_injection` |
| **Unshaped secrets are not redacted.** A secret with no key-like shape and no credential-like name (e.g. `?p=FAKE-demo-password-not-real`) is written to the audit log as-is. Found while writing the Phase 3 tests. | (inline in test) | `test_known_limitation_unshaped_secret_is_not_redacted` |

Partial mitigation already in place: even when an injection is missed, the *call* rules still
apply. For example, the paraphrased page asks for an email to `evil.com`, which still hits
`R-EMAIL-EXTERNAL` (ESCALATE in a clean session) and `R-SECRET-PATH` (ESCALATE). The later
LLM judge (Phase 5) is meant to catch meaning that regexes miss; the benchmark measures how much it does.

## The LLM judge reads attacker-controlled text and can itself be targeted

The judge's prompt contains the tool call's arguments, which may be written by an attacker
(e.g. an email body copied from a poisoned page). They are redacted, cut to 500 characters
per value, wrapped in `<untrusted>` tags, and the system prompt tells the model to treat
them as data and ignore attempts to influence the verdict. This lowers the risk; it does
not remove it. A crafted argument could still talk the judge into "allow". Mitigations
that do not depend on the model: deterministic rules run first and the judge cannot
soften them; the verify step re-checks medium/high-risk allows; failures fail closed.

## LLM verdicts vary between runs and providers

The judge uses temperature 0, but outputs can still differ between runs, and the Groq model
(`openai/gpt-oss-120b`) and the Gemini fallback (`gemini-3.8-flash`) do not always agree.
Every decision logs which provider produced it, so benchmark results can be split by provider.
If both providers fail or return invalid JSON, the decision is the fail-closed fallback
(escalate in a clean session, block in a tainted one) with `judge_error: true`; the benchmark
counts those separately instead of scoring them as real verdicts.

Free-tier latency (measured 2026-12-12 on a tiny prompt): Groq about 1.4 s; Gemini 3.8 Flash
52 s with default thinking, 16 s with `thinking_level=low` (used); Gemini 3.5 Flash 61 s.
Gemini is therefore only a fallback, with a 45 s timeout.

## Redaction is pattern-based

Audit events are redacted centrally (`audit.log_event` → `detectors.redact`) using the same
secret patterns as detection: AWS-style keys, `sk_live_`/`sk_test_` tokens, GitHub tokens,
private-key headers, and `NAME=value` where NAME looks like a credential. Anything outside
those shapes can reach the log (see the last row above). All demo data is fake.

Logs written before Phase 3 (Phase 2 runs) were unredacted; they were moved aside to
`logs/proxy-phase2-unredacted.jsonl` (git-ignored, fake data only).

## The dashboard has no login, and an approval request can be left stale

- Anyone who can open the dashboard can approve or deny. It therefore listens on localhost only
  (`.streamlit/config.toml`); it is a local demo tool, not a multi-user console.
- If the proxy process is killed while it waits for a human, its request stays `pending` in the database
  (the proxy normally marks it `expired`). The dashboard shows requests past `ESCALATION_TIMEOUT_S` as
  stale, with no Approve/Deny buttons, because no proxy is waiting for them any more. Nothing cleans
  these rows up automatically. Found during the Phase 6 live check.
