"""Phase 0 smoke test: start demo_tools/server.py over stdio and call `hello`."""

import asyncio
import sys
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport

SERVER = Path(__file__).resolve().parents[1] / "demo_tools" / "server.py"


async def _call_hello() -> tuple[list[str], str]:
    # Same transport the real agent will use: the server runs as a subprocess.
    transport = PythonStdioTransport(SERVER, python_cmd=sys.executable)
    async with Client(transport) as client:
        tools = [t.name for t in await client.list_tools()]
        result = await client.call_tool("hello", {"name": "firewall"})
        return tools, result.content[0].text


def test_hello_over_stdio():
    tools, text = asyncio.run(_call_hello())
    assert tools == ["hello"]
    assert text == "Hello, firewall!"
