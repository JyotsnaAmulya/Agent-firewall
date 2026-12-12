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

## Arguments are logged unredacted (Phase 2 only)

Until Phase 3 adds secret redaction, `logs/proxy.jsonl` stores tool arguments and result
previews as-is. This is acceptable only because all demo data is fake.
