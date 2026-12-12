# FastMCP API notes (verified against installed code)

Verified on 2026-12-12 by reading the installed source and running a throwaway proxy + middleware spike.
Versions: `fastmcp==4.2.9`, `mcp==2.3.0`, Python 3.12.2 (Windows).

Use the **standalone `fastmcp` package**, not `mcp.server.fastmcp` from the official SDK (that one has no proxy/middleware).

## Server and tools

```python
from fastmcp import FastMCP
mcp = FastMCP("demo-tools")

@mcp.tool                      # bare decorator works; @mcp.tool(name=...) also accepted
def hello(name: str) -> str: ...

mcp.run(show_banner=False)     # default transport = stdio; signature: run(transport=None, show_banner=None, **transport_kwargs)
```

## Proxy

```python
from pathlib import Path
from fastmcp.server import create_proxy           # defined in fastmcp/server/server.py

proxy = create_proxy(Path("demo_tools/server.py"), name="agent-firewall")
# create_proxy(target, *, mode=None, **settings) -> FastMCPProxy
```

- `target` can be a `Client`, a `ClientTransport`, a `FastMCP` instance, a URL, a `Path` to a script, an MCPConfig dict, or a str.
- **Pass a `Path` (or an explicit transport), not a plain str**: a str path triggers `FastMCPDeprecationWarning` ("removed in FastMCP 5").
- `mode=None` (default): the backend mirrors the protocol era the front client negotiated.
- Lower-level classes: `FastMCPProxy`, `ProxyProvider` in `fastmcp.server.providers.proxy`.
- Startup cost observed: about 4 s per process (proxy, then backend), once per connection.

## Middleware (the interception point)

```python
from fastmcp.server.middleware import Middleware, MiddlewareContext
from fastmcp.exceptions import ToolError

class Firewall(Middleware):
    async def on_call_tool(self, context: MiddlewareContext, call_next):
        tool = context.message.name            # mt.CallToolRequestParams
        args = context.message.arguments       # dict | None
        ctx = context.fastmcp_context          # fastmcp Context | None
        # ...decide BEFORE the call...
        result = await call_next(context)      # forwards to the real tool -> ToolResult
        # ...inspect result.content (list of content blocks, e.g. TextContent.text) AFTER the call...
        return result

proxy.add_middleware(Firewall())
```

- Hook signature (fastmcp/server/middleware/middleware.py):
  `async def on_call_tool(self, context: MiddlewareContext[mt.CallToolRequestParams], call_next: CallNext[mt.CallToolRequestParams, ToolResult]) -> ToolResult`
- `MiddlewareContext` (frozen dataclass): `message`, `fastmcp_context`, `source`, `type`, `method` (`"tools/call"`), `timestamp` (UTC datetime).
- Other hooks exist (`on_list_tools`, `on_message`, `on_request`, ...). We only need `on_call_tool`.
- **Blocking**: `raise ToolError("reason")`. Verified: the client gets a `ToolError` exception, or `is_error=True` with the reason as text if it calls with `raise_on_error=False`. The backend tool is never called.
- **Replacing a result** (for the "replace injected result with warning" flag): return a new `ToolResult(content="warning text", is_error=False)` from `fastmcp.tools` (verified import: `from fastmcp.tools import ToolResult`).

## Session id: important limitation

`Context.session_id` behaviour depends on the negotiated protocol era:

| Client mode | Protocol negotiated | `ctx.session_id` |
|---|---|---|
| `Client(..., mode="legacy")` | `2025-11-25` (handshake era) | **stable** for the whole connection (verified: same id across 4 calls) |
| `Client(...)` default `mode="auto"` | `2026-07-28` (modern era) | **new id on every request** (verified: 4 calls, 4 ids) |

`ctx.set_state()` / `get_state()` are keyed by `session_id`, so they also do not persist across calls in the modern era.

**Decision (Phase 2):** the firewall session id is **one UUID per proxy process**, generated at startup.
A stdio proxy process serves exactly one client connection, so this works in both protocol eras and with Claude Desktop.
- Override order: `build_proxy(session_id=...)` → `--session-id` CLI flag → `FIREWALL_SESSION_ID` env var → fresh UUID.
- FastMCP's own `ctx.session_id` is still logged as `connection_id`, for debugging only.
- Limitation: Claude Desktop keeps one proxy process across many conversations, so they share a session (and its taint). See `limitations.md`.
- The FastMCP docs mention a separate "Session State" feature for the modern era. Not investigated (not needed).

## Environment passed to the tools subprocess

`StdioTransport(env=None)` makes the MCP SDK pass only a safe default set of variables
(`mcp.client.stdio.get_default_environment()`, e.g. PATH, APPDATA). The proxy builds the
upstream transport with that default set **plus** an explicit allow-list (`DEMO_LOG_DIR`),
so API keys loaded into the proxy never reach the tools process.

## Client (demo agent, tests, bench)

```python
import sys
from fastmcp import Client
from fastmcp.client.transports import PythonStdioTransport

transport = PythonStdioTransport(script_path, args=[...], python_cmd=sys.executable)
async with Client(transport, mode="legacy" | "auto", timeout=None) as c:
    tools = await c.list_tools()
    r = await c.call_tool("hello", {"name": "x"})   # r.content[0].text, r.data, r.is_error
    r = await c.call_tool("hello", {...}, raise_on_error=False)
```

- `python_cmd=sys.executable` makes the subprocess use the venv's Python (important on Windows, where `python` is not on PATH).

## Timeouts

- **FastMCP `Client` default request timeout: none (unbounded).** `Client(timeout=None)` → `read_timeout_seconds=None`. A per-call `timeout=` falls back to the client's value. `init_timeout` defaults to `fastmcp.settings.client_init_timeout`.
- So with our own Python agent the escalation wait is not limited by the client unless we set a timeout.

### Measured through the proxy (Phase 2, 2026-12-12)

Setup: FastMCP `Client` with default settings (protocol negotiated: `2026-07-28`) → `firewall/proxy.py` → a probe
server whose `sleep(seconds)` tool waits and then replies. The probe was a throwaway script, not committed.
This exercises both hops: agent→proxy (front) and proxy→tools (the proxy's internal backend client).

| Requested sleep | Outcome | Client-observed time | Calls in proxy log |
|---|---|---|---|
| 5 s | OK | 5.2 s | 1 |
| 65 s | OK | 65.0 s | 1 |
| 305 s | OK | 356.0 s | 1 |

- **No timeout on either hop up to 356 s.** No retries (one `call` event per request).
- The 305 s run took 356 s because Windows entered Modern Standby during it (Kernel-Power events 506/507 at 15:07:37–15:08:55 local time), which paused the timer. The call still completed, so the conclusion holds.
- Conclusion for our own agents and the benchmark: the client imposes no limit; our `ESCALATION_TIMEOUT_S` alone decides when an escalation auto-denies.

### Claude Desktop

**Not measured yet.** It needs a person to drive Claude Desktop (installed here as the Microsoft Store app).
Until it is measured, treat Claude Desktop's limit as unknown and keep `ESCALATION_TIMEOUT_S` conservative.
