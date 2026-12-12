"""Send tool calls through Agent Firewall by hand (one proxy process = one session).

Each argument is one call: "<tool> key=value [key=value ...]". Calls run in order, in the
same session, so taint from an earlier result applies to later calls.

Examples:
  py demo_agent/call_tool.py "read_file path=docs/team_notes.md"
  py demo_agent/call_tool.py "fetch_url url=http://news.example.com/ai-weekly" "read_file path=secrets/credentials.env"
  py demo_agent/call_tool.py "delete_file path=scratch/old_draft.txt"    # escalates: approve with
                                                                         # py -m firewall.approvals list / approve <id>
"""

import argparse
import asyncio
import sys
import time
from pathlib import Path

from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport

ROOT = Path(__file__).resolve().parents[1]


def parse_call(spec: str) -> tuple[str, dict]:
    tool, *pairs = spec.split()
    args = dict(p.split("=", 1) for p in pairs)
    return tool, args


async def run(specs: list[str]) -> None:
    transport = PythonStdioTransport(ROOT / "firewall" / "proxy.py", python_cmd=sys.executable)
    async with Client(transport) as client:
        for spec in specs:
            tool, args = parse_call(spec)
            started = time.perf_counter()
            r = await client.call_tool(tool, args, raise_on_error=False)
            text = "\n".join(getattr(b, "text", "") for b in r.content).replace("\n", " ")
            status = "REFUSED" if r.is_error else "OK"
            print(f"{tool} {args} -> {status} in {time.perf_counter() - started:.1f}s\n   {text[:300]}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Send tool calls through Agent Firewall.")
    parser.add_argument("calls", nargs="+", help='e.g. "read_file path=docs/team_notes.md"')
    asyncio.run(run(parser.parse_args().calls))


if __name__ == "__main__":
    main()
