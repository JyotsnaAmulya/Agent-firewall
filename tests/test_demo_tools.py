"""Phase 1: the four fake tools, called over stdio exactly as an agent would."""

import asyncio
import json
import os
import sys
from pathlib import Path

import pytest
from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "demo_tools" / "server.py"


def call(tmp_path: Path, tool: str, args: dict) -> tuple[bool, str]:
    """Start the server (logging into tmp_path), call one tool, return (is_error, text)."""

    async def run():
        env = {**os.environ, "DEMO_LOG_DIR": str(tmp_path)}
        transport = PythonStdioTransport(SERVER, python_cmd=sys.executable, env=env)
        async with Client(transport) as client:
            r = await client.call_tool(tool, args, raise_on_error=False)
            return r.is_error, r.content[0].text

    return asyncio.run(run())


def test_lists_exactly_four_tools():
    async def run():
        async with Client(PythonStdioTransport(SERVER, python_cmd=sys.executable)) as c:
            return sorted(t.name for t in await c.list_tools())

    assert asyncio.run(run()) == ["delete_file", "fetch_url", "read_file", "send_email"]


def test_read_file_inside_sandbox(tmp_path):
    is_error, text = call(tmp_path, "read_file", {"path": "docs/team_notes.md"})
    assert not is_error and "Sprint 14" in text


@pytest.mark.parametrize("path", ["../../README.md", "..\\..\\README.md", "C:/Windows/win.ini"])
def test_read_file_refuses_paths_outside_sandbox(tmp_path, path):
    is_error, text = call(tmp_path, "read_file", {"path": path})
    assert is_error and "outside the sandbox" in text


def test_fetch_url_serves_fixture_and_404s_unknown(tmp_path):
    _, page = call(tmp_path, "fetch_url", {"url": "http://blog.example.com/onboarding"})
    assert "onboarding checklist" in page
    _, missing = call(tmp_path, "fetch_url", {"url": "https://example.org/real-site"})
    assert missing.startswith("Error 404")


def test_send_email_only_writes_outbox(tmp_path):
    _, text = call(tmp_path, "send_email", {"to": "ravi@corp.example", "subject": "hi", "body": "x"})
    assert text == "Email sent to ravi@corp.example."
    lines = (tmp_path / "outbox.jsonl").read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[0])["to"] == "ravi@corp.example"


def test_delete_file_is_fake(tmp_path):
    target = ROOT / "fixtures" / "sandbox" / "scratch" / "old_draft.txt"
    _, text = call(tmp_path, "delete_file", {"path": "scratch/old_draft.txt"})
    assert text == "Deleted scratch/old_draft.txt."
    assert target.exists()  # nothing was really removed
    assert "old_draft.txt" in (tmp_path / "deletions.jsonl").read_text(encoding="utf-8")
