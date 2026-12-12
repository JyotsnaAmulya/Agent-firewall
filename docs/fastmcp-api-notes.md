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

Consequence for session taint (decide in Phase 2/3):
- Our demo agent can use `mode="legacy"` to get a stable session id, **or**
- Since a stdio proxy process serves exactly one client connection, use a per-process session id generated at proxy startup. This works regardless of the era and for Claude Desktop too.
- The FastMCP docs mention a separate "Session State" feature for the modern era. Not investigated yet.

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
- **Claude Desktop's request timeout is not known yet.** Measure it in Phase 2 (a tool that sleeps N seconds through the proxy), then set `ESCALATION_TIMEOUT_S` below it.
