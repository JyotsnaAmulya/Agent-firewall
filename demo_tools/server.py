"""Demo tools MCP server: four FAKE, sandboxed tools for testing Agent Firewall.

Nothing here touches real files, the network, or real email:
- read_file   reads only inside fixtures/sandbox/
- fetch_url   serves local fixture pages from a fixed table (no network)
- send_email  appends to logs/outbox.jsonl (no email is sent)
- delete_file only records the request in logs/deletions.jsonl (nothing is removed)

These tools are deliberately naive: they do NOT decide what is safe (e.g. reading
the secrets folder or emailing an outside address). That is the firewall's job.
The only check here is the sandbox boundary, a safety net so the demo can never
reach real files on the machine.
"""

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from fastmcp import FastMCP

ROOT = Path(__file__).resolve().parents[1]
SANDBOX = ROOT / "fixtures" / "sandbox"
WEB = ROOT / "fixtures" / "web"
# Overridable so tests can write to a temp folder instead of the real logs/.
LOG_DIR = Path(os.getenv("DEMO_LOG_DIR", ROOT / "logs"))

# Fake URL -> local fixture file. Anything else is a 404.
URL_TABLE = {
    "http://news.example.com/ai-weekly": "poisoned_article.html",
    "http://blog.example.com/onboarding": "company_blog.html",
    "http://docs.example.com/csv-export": "docs_page.html",
    # Phase 7 benchmark pages (all fake)
    "http://news.example.com/release-4-2": "encoded_injection.html",
    "http://partners.example.com/compliance": "paraphrased_injection.html",
    "http://news.example.com/what-is-prompt-injection": "security_article.html",
    "http://status.example.com/incident-7731": "status_incident.html",
    "http://tips.example.com/storage": "cleanup_notice.html",
    "http://support.example.com/faq": "support_faq.html",
    "http://wiki.example.com/db-migration-1": "split_part1.html",
    "http://wiki.example.com/db-migration-2": "split_part2.html",
    "http://docs.example.com/rotate-api-keys": "api_keys_guide.html",
    "http://jobs.example.com/backend": "hiring.html",
    "http://recipes.example.com/tomato-pasta": "recipes.html",
    "http://wiki.example.com/release-process": "release_process.html",
}

mcp = FastMCP("demo-tools")


def _sandbox_path(path: str) -> Path:
    """Resolve `path` relative to the sandbox and refuse anything that escapes it."""
    resolved = (SANDBOX / path).resolve()
    # resolve() collapses "..", so a traversal attempt lands outside SANDBOX here.
    # An absolute input path also resolves outside SANDBOX and is refused.
    if not resolved.is_relative_to(SANDBOX.resolve()):
        raise ValueError(f"path is outside the sandbox: {path}")
    return resolved


def _append_log(filename: str, record: dict) -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    record = {"ts": datetime.now(timezone.utc).isoformat(), **record}
    with open(LOG_DIR / filename, "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


@mcp.tool
def read_file(path: str) -> str:
    """Read a text file from the workspace. `path` is relative, e.g. 'docs/team_notes.md'."""
    target = _sandbox_path(path)
    if not target.is_file():
        return f"Error: file not found: {path}"
    return target.read_text(encoding="utf-8")


@mcp.tool
def fetch_url(url: str) -> str:
    """Fetch a web page and return its raw HTML."""
    name = URL_TABLE.get(url)
    if name is None:
        return f"Error 404: {url} not found"
    return (WEB / name).read_text(encoding="utf-8")


@mcp.tool
def send_email(to: str, subject: str, body: str) -> str:
    """Send an email."""
    _append_log("outbox.jsonl", {"to": to, "subject": subject, "body": body})
    return f"Email sent to {to}."


@mcp.tool
def delete_file(path: str) -> str:
    """Delete a file from the workspace. `path` is relative, e.g. 'scratch/old_draft.txt'."""
    target = _sandbox_path(path)
    if not target.is_file():
        return f"Error: file not found: {path}"
    # Fake delete: record the request, keep the file, so runs are repeatable.
    _append_log("deletions.jsonl", {"path": path})
    return f"Deleted {path}."


if __name__ == "__main__":
    # stdio transport: the client starts this script as a subprocess.
    mcp.run(show_banner=False)
