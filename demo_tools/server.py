"""Demo tools MCP server.

Phase 0: a single `hello` tool to prove the MCP plumbing works.
Phase 1 replaces it with the four fake sandboxed tools.
"""

from fastmcp import FastMCP

mcp = FastMCP("demo-tools")


@mcp.tool
def hello(name: str) -> str:
    """Return a greeting."""
    return f"Hello, {name}!"


if __name__ == "__main__":
    # stdio transport: the client starts this script as a subprocess.
    mcp.run(show_banner=False)
