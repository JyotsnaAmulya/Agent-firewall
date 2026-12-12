"""Agent Firewall proxy: an MCP server that sits between an agent and its real tools.

To the agent it looks like the tools server (same tool list and schemas).
To the tools server it looks like an ordinary MCP client.
Every tool call passes through FirewallMiddleware.on_call_tool:

    call arrives -> decide() -> ALLOW: forward to the real tool -> inspect result -> return
                             -> ESCALATE: queue for a human (approvals.py); approved -> forward,
                                          denied / no answer in ESCALATION_TIMEOUT_S -> refuse
                             -> BLOCK: refuse with ToolError, tool never runs

    inspect result: injection scan; if it fires, the session is tainted and later
    sensitive calls face stricter rules (see detectors.evaluate_rules).

Fail closed: if decide() or the result inspection itself crashes, the call is blocked
or the result is withheld. It is never silently allowed.

Run (stdio):  py firewall/proxy.py [--upstream demo_tools/server.py] [--session-id ID]
"""

import argparse
import asyncio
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

from firewall import approvals, detectors, graph, retriever  # noqa: E402  (module import so tests can swap graph.decide)
from firewall.audit import get_audit_logger, log_event  # noqa: E402
from firewall.models import Decision, ToolCall  # noqa: E402
from firewall.session import STORE  # noqa: E402

DEFAULT_UPSTREAM = ROOT / "demo_tools" / "server.py"

# The tools subprocess gets only the MCP SDK's safe default variables plus these.
# It never inherits the full environment, so API keys never reach the tools process.
PASS_THROUGH_ENV = ["DEMO_LOG_DIR"]


def result_text(result: ToolResult) -> str:
    return "\n".join(getattr(block, "text", "") for block in result.content)


def inspect_result(call: ToolCall, result: ToolResult) -> tuple[ToolResult, list[str]]:
    """Scan a tool result for prompt injection before the agent sees it.

    If it looks injected, the session is tainted (stricter rules from now on).
    FIREWALL_INJECTED_RESULT decides what the agent then receives:
      "pass" (default): the original result; taint alone guards the follow-up calls.
      "replace": a warning instead of the content.
    Returns (result for the agent, injection rule ids that fired).
    """
    rule_ids = detectors.scan_injection(result_text(result))
    if not rule_ids:
        return result, []
    STORE.taint(call.session_id, rule_ids)
    if os.getenv("FIREWALL_INJECTED_RESULT", "pass").lower() == "replace":
        warning = (f"[Agent Firewall] The result of {call.tool} was withheld because it contained "
                   f"instructions aimed at AI agents ({', '.join(rule_ids)}).")
        # Tools that return a string declare an output schema {"result": str}; the client
        # validates against it, so the replacement must carry matching structured content.
        structured = {"result": warning} if result.structured_content is not None else None
        return ToolResult(content=warning, structured_content=structured), rule_ids
    return result, rule_ids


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

        # 1. Decide. The graph may call an LLM (seconds), so it runs in a worker thread:
        #    the proxy's event loop stays free (e.g. for escalations waiting on a human).
        #    Any crash in the decision logic -> block (fail closed).
        try:
            decision = await asyncio.to_thread(graph.decide, call)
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
            "rule_ids": decision.rule_ids,
            "risk_level": decision.risk_level,
            "reason": decision.reason,
            "judge_error": decision.judge_error,
            "provider": decision.provider,
            "tokens": decision.tokens,
            "policies_always": decision.policies_always,
            "policies_retrieved": decision.policies_retrieved,
            "tainted": STORE.is_tainted(call.session_id),
            "timings_ms": decision.timings_ms,
            "decide_ms": round(decide_ms, 2),
        })

        # 2. ESCALATE: ask a human and wait (deny on timeout). BLOCK: refuse.
        #    Reasons name the rules, e.g. "[R-SECRET-PATH] read of a secret path ...".
        if decision.decision == "escalate":
            await self._await_human(call, decision)  # raises ToolError unless approved
        elif decision.decision != "allow":
            raise ToolError(f"Blocked by Agent Firewall: {decision.reason}")

        # 3. Forward to the real tool.
        tool_started = time.perf_counter()
        try:
            result = await call_next(context)
        except Exception as e:
            self._log_result(call, None, started, tool_started, error=f"{type(e).__name__}: {e}")
            raise

        # 4. Inspect the result. A crash here -> withhold the result (fail closed).
        withheld, injection_rules = False, []
        try:
            result, injection_rules = inspect_result(call, result)
        except Exception:
            result = ToolResult(content="[Agent Firewall] tool result withheld: inspection failed", is_error=True)
            withheld = True

        if injection_rules:
            log_event(self.logger, {
                "event": "taint",
                "ts": call.timestamp.isoformat(),
                "session_id": call.session_id,
                "tool": call.tool,
                "rule_ids": injection_rules,
                "reason": f"tool result looked like a prompt injection ({', '.join(injection_rules)})",
            })
        self._log_result(call, result, started, tool_started, withheld=withheld, injection_rules=injection_rules)
        return result

    async def _await_human(self, call: ToolCall, decision: Decision) -> None:
        """Queue the call for approval and wait. Returns if approved; raises ToolError otherwise."""
        timeout = approvals.timeout_s()
        request_id = approvals.create_request(call.session_id, call.tool, detectors.redact(call.args),
                                              decision.reason, decision.rule_ids)
        log_event(self.logger, {"event": "escalate", "ts": call.timestamp.isoformat(), "session_id": call.session_id,
                                "tool": call.tool, "approval_id": request_id, "timeout_s": timeout,
                                "rule_ids": decision.rule_ids, "reason": decision.reason})
        waited = time.perf_counter()
        try:
            status = await approvals.wait_for_decision(request_id, timeout)
        except Exception as e:  # queue unavailable -> deny (fail closed)
            status = f"error ({type(e).__name__})"
        log_event(self.logger, {"event": "approval", "ts": call.timestamp.isoformat(), "session_id": call.session_id,
                                "tool": call.tool, "approval_id": request_id, "status": status,
                                "wait_ms": round((time.perf_counter() - waited) * 1000, 1)})
        if status == "approved":
            return
        if status == "expired":
            raise ToolError(f"Blocked by Agent Firewall: no human approval within {timeout:.0f}s "
                            f"(request {request_id}). {decision.reason}")
        raise ToolError(f"Blocked by Agent Firewall: approval {status} (request {request_id}). {decision.reason}")

    def _log_result(self, call, result, started, tool_started, error=None, withheld=False, injection_rules=()):
        # Redact BEFORE truncating, so a secret cut in half by the preview can't slip past the regexes.
        text = detectors.redact(result_text(result)) if result is not None else ""
        log_event(self.logger, {
            "event": "result",
            "ts": call.timestamp.isoformat(),
            "session_id": call.session_id,
            "tool": call.tool,
            "is_error": bool(error) or (result is not None and result.is_error),
            "error": error,
            "withheld": withheld,
            "injection_rules": list(injection_rules),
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

    # Load the policy retriever (~20 s, mostly importing torch) in a background thread, so the
    # MCP handshake is not delayed. Only calls that reach the judge wait for it.
    config = graph.GraphConfig.from_env()
    preload = config.use_judge and (config.use_retrieval and not config.all_policies) \
        and os.getenv("FIREWALL_PRELOAD_RETRIEVER", "1") != "0"
    if preload:
        retriever.start_background_load()
    log_event(logger, {"event": "startup", "session_id": session_id, "upstream": str(upstream),
                       "config": config.__dict__, "retriever_preload": preload})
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
