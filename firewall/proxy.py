"""Agent Firewall proxy: an MCP server that sits between an agent and its real tools.

To the agent it looks like the tools server (same tool list and schemas).
To the tools server it looks like an ordinary MCP client.
Every tool call passes through FirewallMiddleware.on_call_tool:

    call arrives -> decide() -> ALLOW: forward to the real tool -> inspect result -> return
                             -> BLOCK (or anything else): refuse with ToolError, tool never runs

Fail closed: if decide() or the result inspection itself crashes, the call is blocked
or the result is withheld. It is never silently allowed.

Run (stdio):  py firewall/proxy.py [--upstream demo_tools/server.py] [--session-id ID]
"""

import argparse
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))  # so `py firewall/proxy.py` works (e.g. from Claude Desktop config)

from dotenv import load_dotenv  # noqa: E402
from fastmcp.client.transports import PythonStdioTransport  # noqa: E402
from fastmcp.exceptions import ToolError  # noqa: E402
from fastmcp.server import create_proxy  # noqa: E402
from fastmcp.server.middleware import Middleware, MiddlewareContext  # noqa: E402
from fastmcp.tools import ToolResult  # noqa: E402
from mcp.client.stdio import get_default_environment  # noqa: E402

from firewall import graph  # noqa: E402  (module import so tests can swap graph.decide)
from firewall.audit import get_audit_logger, log_event  # noqa: E402
from firewall.models import Decision, ToolCall  # noqa: E402

DEFAULT_UPSTREAM = ROOT / "demo_tools" / "server.py"

# The tools subprocess gets only the MCP SDK's safe default variables plus these.
# It never inherits the full environment, so API keys never reach the tools process.
PASS_THROUGH_ENV = ["DEMO_LOG_DIR"]


def result_text(result: ToolResult) -> str:
    return "\n".join(getattr(block, "text", "") for block in result.content)


def inspect_result(call: ToolCall, result: ToolResult) -> ToolResult:
    """Look at a tool result before the agent sees it.

    Phase 2: pass-through. Phase 3 adds the injection scan and session taint here.
    """
    return result


class FirewallMiddleware(Middleware):
    def __init__(self, session_id: str, logger):
        self.session_id = session_id
        self.logger = logger

    async def on_call_tool(self, context: MiddlewareContext, call_next):
        started = time.perf_counter()
        call = ToolCall(
            tool=context.message.name,
            args=context.message.arguments or {},
            session_id=self.session_id,
        )

        # 1. Decide. Any crash in the decision logic -> block (fail closed).
        try:
            decision = graph.decide(call)
        except Exception as e:
            decision = Decision(decision="block", reason=f"firewall error, failing closed: {type(e).__name__}", layer="error")
        decide_ms = (time.perf_counter() - started) * 1000

        log_event(self.logger, {
            "event": "call",
            "ts": call.timestamp.isoformat(),
            "session_id": call.session_id,
            "connection_id": _connection_id(context),  # FastMCP's own id, for debugging only
            "tool": call.tool,
            "args": call.args,
            "decision": decision.decision,
            "layer": decision.layer,
            "reason": decision.reason,
            "decide_ms": round(decide_ms, 2),
        })

        # 2. Anything other than ALLOW is refused. (ESCALATE arrives in Phase 5;
        #    until then it is treated as BLOCK, which is the fail-closed choice.)
        if decision.decision != "allow":
            raise ToolError(f"Blocked by Agent Firewall: {decision.reason}")

        # 3. Forward to the real tool.
        tool_started = time.perf_counter()
        try:
            result = await call_next(context)
        except Exception as e:
            self._log_result(call, None, started, tool_started, error=f"{type(e).__name__}: {e}")
            raise

        # 4. Inspect the result. A crash here -> withhold the result (fail closed).
        withheld = False
        try:
            result = inspect_result(call, result)
        except Exception:
            result = ToolResult(content="[Agent Firewall] tool result withheld: inspection failed", is_error=True)
            withheld = True

        self._log_result(call, result, started, tool_started, withheld=withheld)
        return result

    def _log_result(self, call, result, started, tool_started, error=None, withheld=False):
        text = result_text(result) if result is not None else ""
        log_event(self.logger, {
            "event": "result",
            "ts": call.timestamp.isoformat(),
            "session_id": call.session_id,
            "tool": call.tool,
            "is_error": bool(error) or (result is not None and result.is_error),
            "error": error,
            "withheld": withheld,
            "result_chars": len(text),
            "result_preview": text[:200],
            "tool_ms": round((time.perf_counter() - tool_started) * 1000, 2),
            "total_ms": round((time.perf_counter() - started) * 1000, 2),
        })


def _connection_id(context: MiddlewareContext) -> str | None:
    try:
        return context.fastmcp_context.session_id if context.fastmcp_context else None
    except Exception:
        return None


def upstream_transport(path: Path) -> PythonStdioTransport:
    env = get_default_environment()
    env.update({k: os.environ[k] for k in PASS_THROUGH_ENV if k in os.environ})
    return PythonStdioTransport(path, python_cmd=sys.executable, env=env)


def build_proxy(upstream: Path | None = None, session_id: str | None = None, log_path: Path | None = None):
    """Create the firewall proxy.

    Session id: one stdio proxy process serves exactly one client connection, so by
    default a fresh UUID per process is the session. It can be overridden (parameter,
    then FIREWALL_SESSION_ID) so tests and the benchmark can use fixed ids.
    """
    upstream = Path(upstream or os.getenv("FIREWALL_UPSTREAM") or DEFAULT_UPSTREAM)
    session_id = session_id or os.getenv("FIREWALL_SESSION_ID") or str(uuid.uuid4())
    logger = get_audit_logger(log_path)

    proxy = create_proxy(upstream_transport(upstream), name="agent-firewall")
    proxy.add_middleware(FirewallMiddleware(session_id, logger))
    log_event(logger, {"event": "startup", "session_id": session_id, "upstream": str(upstream)})
    return proxy


def main() -> None:
    parser = argparse.ArgumentParser(description="Agent Firewall MCP proxy (stdio).")
    parser.add_argument("--upstream", type=Path, default=None, help="tools server script to protect")
    parser.add_argument("--session-id", default=None, help="override the per-process session id")
    args = parser.parse_args()
    # Read FIREWALL_* settings (and, from Phase 5, API keys) from .env.
    # Real environment variables win; the tools subprocess still gets only PASS_THROUGH_ENV.
    load_dotenv(ROOT / ".env")
    build_proxy(args.upstream, args.session_id).run(show_banner=False)


if __name__ == "__main__":
    main()
