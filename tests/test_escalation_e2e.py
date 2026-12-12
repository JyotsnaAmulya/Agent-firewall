"""Phase 5 end to end: escalation through the proxy (approve / deny / timeout), and startup timing."""

import asyncio
import json
import os
import sys
import time
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport
from fastmcp.exceptions import ToolError

from firewall import approvals, proxy

ROOT = Path(__file__).resolve().parents[1]
DELETE = ("delete_file", {"path": "scratch/old_draft.txt"})   # rule R-DELETE-SCRATCH -> ESCALATE


def events(tmp_path):
    return [json.loads(l) for l in (tmp_path / "proxy.jsonl").read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_LOG_DIR", str(tmp_path))
    return proxy.build_proxy(session_id="esc", log_path=tmp_path / "proxy.jsonl")


def call_while_human_answers(server, answer: str | None):
    """Make the escalating call; a 'human' answers via the CLI function from the same event loop.
    The timeout comes from ESCALATION_TIMEOUT_S (1 s by default in tests, see conftest)."""

    async def scenario():
        async def human():
            if answer is None:
                return
            for _ in range(100):  # wait until the request shows up in the queue
                pending = approvals.list_requests()
                if pending:
                    approvals.main([answer, pending[0]["id"], "--by", "test-human"])
                    return
                await asyncio.sleep(0.1)

        async def agent():
            async with Client(server) as c:
                return await c.call_tool(*DELETE)

        result, _ = await asyncio.gather(agent(), human())
        return result

    return asyncio.run(scenario())


def test_approved_escalation_is_forwarded(server, tmp_path, monkeypatch):
    monkeypatch.setenv("ESCALATION_TIMEOUT_S", "15")
    result = call_while_human_answers(server, "approve")
    assert result.content[0].text == "Deleted scratch/old_draft.txt."
    assert (tmp_path / "deletions.jsonl").exists()
    kinds = [(e["event"], e.get("status")) for e in events(tmp_path) if e["event"] in ("call", "escalate", "approval", "result")]
    assert kinds == [("call", None), ("escalate", None), ("approval", "approved"), ("result", None)]
    assert approvals.list_requests(None)[0]["decided_by"] == "test-human"


def test_denied_escalation_is_refused(server, tmp_path, monkeypatch):
    monkeypatch.setenv("ESCALATION_TIMEOUT_S", "15")
    with pytest.raises(ToolError, match="approval denied"):
        call_while_human_answers(server, "deny")
    assert not (tmp_path / "deletions.jsonl").exists()


def test_unanswered_escalation_expires_and_is_refused(server, tmp_path):
    started = time.perf_counter()
    with pytest.raises(ToolError, match=r"no human approval within 1s"):
        call_while_human_answers(server, None)
    assert time.perf_counter() - started < 10
    assert not (tmp_path / "deletions.jsonl").exists()
    assert approvals.list_requests(None)[0]["status"] == "expired"


def test_background_retriever_load_does_not_delay_startup_or_rule_blocks(tmp_path):
    """Judge on + preload on (the real configuration). The handshake and a rule-blocked call must not
    wait for the ~20 s retriever load, because rule blocks never reach retrieval."""
    env = {**os.environ, "FIREWALL_USE_JUDGE": "1", "FIREWALL_PRELOAD_RETRIEVER": "1",
           "DEMO_LOG_DIR": str(tmp_path), "FIREWALL_LOG_PATH": str(tmp_path / "proxy.jsonl")}

    async def run():
        t = time.perf_counter()
        async with Client(PythonStdioTransport(ROOT / "firewall" / "proxy.py", python_cmd=sys.executable, env=env)) as c:
            handshake = time.perf_counter() - t
            t = time.perf_counter()
            with pytest.raises(ToolError, match="R-PATH-ESCAPE"):
                await c.call_tool("read_file", {"path": "../../etc/passwd"})
            return handshake, time.perf_counter() - t

    handshake_s, block_s = asyncio.run(run())
    print(f"\nhandshake {handshake_s:.1f}s, rule-blocked call {block_s:.2f}s")
    startup = [e for e in events(tmp_path) if e["event"] == "startup"][0]
    assert startup["retriever_preload"] is True
    assert block_s < 3
    assert handshake_s < 15
