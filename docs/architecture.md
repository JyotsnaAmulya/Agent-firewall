# Architecture

The diagram is in the [README](../README.md#architecture). The decision flow is a LangGraph state graph
(`firewall/graph.py`).

## How a request flows

1. The agent calls a tool through the proxy (MCP over stdio). The proxy runs as one process per client
   session.
2. **Deterministic rules** run first (`firewall/detectors.py`): sandbox path escapes, reads of secret paths,
   secret-shaped values in any argument, email to outside domains, deletes. If a rule fires, its verdict is
   final and no LLM is called. Many rules escalate in a clean session and block in a tainted one.
3. If no rule fires, **policy retrieval** picks the relevant rules from `policies/policies.md` (hybrid BM25 +
   vector search with reciprocal rank fusion), and the **LLM judge** returns a structured verdict
   (decision, risk, reason, cited policy ids). The judge's input marks the tool arguments as untrusted data.
4. If the judge allows a call it rates medium or high risk, a **verify** step asks again with a stricter
   prompt; disagreement becomes ESCALATE (medium) or BLOCK (high).
5. **Fail closed:** if the judge or retrieval fails, the call is escalated (clean session) or blocked
   (tainted session).
6. **ESCALATE** puts the call in the approvals queue and waits (`ESCALATION_TIMEOUT_S`, 45 s by default) for a
   human to approve or deny it in the dashboard or the CLI. No answer means no.
7. After an allowed call runs, its **result is scanned** for injection patterns; a hit taints the session,
   which makes the rules stricter for every later call in that session.
8. Every step is written to `logs/proxy.jsonl`, with secret-shaped values redacted first.

## Other ways to drive it

- Send your own calls through the proxy (one proxy session per command; values cannot contain spaces):
  `.venv\Scripts\python demo_agent\call_tool.py "read_file path=docs/team_notes.md" "fetch_url url=http://news.example.com/ai-weekly"`
- Approvals from the CLI: `.venv\Scripts\python -m firewall.approvals list`, then `approve <id>` or `deny <id>`.
- Live LLM tests (use your keys): `.venv\Scripts\python -m pytest -m live`.
- `.env` is git-ignored and loaded by absolute path, so the proxy finds it from any working folder.

## Repository layout

```
firewall/      proxy (FastMCP middleware), detectors, session taint, policy retriever, judge,
               LangGraph decision flow, approvals queue, audit log
policies/      policies.md: the 21 policies the judge retrieves from
demo_tools/    the four fake tools (MCP server)
demo_agent/    real Groq agent, scripted vulnerable agent, call_tool.py
dashboard/     Streamlit dashboard
bench/         benchmark cases, harness, retrieval eval, results
demo/          run_demo.ps1
fixtures/      fake sandbox files and web pages
docs/          architecture, benchmark, limitations, Claude Desktop guide, results, API notes, checklist
scripts/       prepublish_check.py
tests/         pytest suite (offline by default)
```

## Stack

Python 3.12, FastMCP, LangGraph, Pydantic, tenacity, LlamaIndex (Markdown node parser),
sentence-transformers (`BAAI/bge-small-en-v1.5`), FAISS, rank-bm25, Groq, google-genai, SQLite, Streamlit.
Versions are pinned in `requirements.txt`.
