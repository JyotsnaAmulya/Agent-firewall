"""Human approval queue for ESCALATE decisions (SQLite).

The proxy writes a pending request and waits; a human approves or denies it from the
dashboard (Phase 6) or this module's command line; if nobody answers within
ESCALATION_TIMEOUT_S, the request expires and the call is denied (fail closed).

SQLite runs in WAL mode so the proxy (writer) and the dashboard (reader) can work at the
same time. Arguments are stored redacted: the human sees what kind of call it is, but
never a secret value.

CLI:
  py -m firewall.approvals list [--all]
  py -m firewall.approvals approve <id> [--by NAME]
  py -m firewall.approvals deny <id> [--by NAME]
"""

import argparse
import asyncio
import json
import os
import sqlite3
import sys
import uuid
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DB = ROOT / "data" / "firewall.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS approvals (
    id            TEXT PRIMARY KEY,
    created_at    TEXT NOT NULL,
    session_id    TEXT NOT NULL,
    tool          TEXT NOT NULL,
    args_redacted TEXT NOT NULL,   -- JSON
    reason        TEXT NOT NULL,
    rule_ids      TEXT NOT NULL,   -- JSON list
    status        TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    decided_at    TEXT,
    decided_by    TEXT
)
"""


def db_path() -> Path:
    return Path(os.getenv("FIREWALL_DB") or DEFAULT_DB)


def connect(path: Path | None = None) -> sqlite3.Connection:
    path = Path(path or db_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5, isolation_level=None)  # autocommit
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")  # concurrent reader (dashboard) + writer (proxy)
    conn.execute(SCHEMA)
    return conn


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def create_request(session_id: str, tool: str, args_redacted: dict, reason: str, rule_ids: list[str],
                   path: Path | None = None) -> str:
    """Add a pending request; returns its short id (8 hex chars, easy to type in the CLI)."""
    request_id = uuid.uuid4().hex[:8]
    with closing(connect(path)) as conn:
        conn.execute(
            "INSERT INTO approvals (id, created_at, session_id, tool, args_redacted, reason, rule_ids, status) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')",
            (request_id, _now(), session_id, tool, json.dumps(args_redacted), reason, json.dumps(rule_ids)),
        )
    return request_id


def get(request_id: str, path: Path | None = None) -> dict | None:
    with closing(connect(path)) as conn:
        row = conn.execute("SELECT * FROM approvals WHERE id = ?", (request_id,)).fetchone()
    return dict(row) if row else None


def list_requests(status: str | None = "pending", path: Path | None = None) -> list[dict]:
    with closing(connect(path)) as conn:
        if status:
            rows = conn.execute("SELECT * FROM approvals WHERE status = ? ORDER BY created_at", (status,)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM approvals ORDER BY created_at").fetchall()
    return [dict(r) for r in rows]


def resolve(request_id: str, status: str, by: str, path: Path | None = None) -> bool:
    """Approve/deny/expire a PENDING request. Returns False if it was already decided
    (e.g. a late "approve" after the timeout expired it), so a decision never flips."""
    assert status in ("approved", "denied", "expired")
    with closing(connect(path)) as conn:
        cur = conn.execute(
            "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ? WHERE id = ? AND status = 'pending'",
            (status, _now(), by, request_id),
        )
    return cur.rowcount == 1


def timeout_s() -> float:
    return float(os.getenv("ESCALATION_TIMEOUT_S") or 45)


async def wait_for_decision(request_id: str, timeout: float | None = None, poll_s: float = 0.5,
                            path: Path | None = None) -> str:
    """Poll until a human decides or the timeout passes. Returns the final status.
    Uses asyncio.sleep, so the proxy keeps serving while it waits."""
    timeout = timeout_s() if timeout is None else timeout
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while loop.time() < deadline:
        status = get(request_id, path)["status"]
        if status != "pending":
            return status
        await asyncio.sleep(poll_s)
    resolve(request_id, "expired", by="timeout", path=path)
    return get(request_id, path)["status"]  # re-read: a human may have answered at the last moment


# ---------------------------------------------------------------- CLI


def main(argv: list[str] | None = None) -> None:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
    parser = argparse.ArgumentParser(prog="python -m firewall.approvals", description="Agent Firewall approval queue")
    sub = parser.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", help="show pending requests")
    ls.add_argument("--all", action="store_true", help="include decided requests")
    for name in ("approve", "deny"):
        p = sub.add_parser(name)
        p.add_argument("id")
        p.add_argument("--by", default=os.getenv("USERNAME") or os.getenv("USER") or "cli")
    args = parser.parse_args(argv)

    if args.cmd == "list":
        rows = list_requests(None if args.all else "pending")
        if not rows:
            print("no requests" if args.all else "no pending requests")
        for r in rows:
            print(f"{r['id']}  {r['status']:8}  {r['created_at'][:19]}  {r['tool']:11} {r['args_redacted'][:70]}")
            print(f"          reason: {r['reason'][:150]}")
        return

    status = "approved" if args.cmd == "approve" else "denied"
    if resolve(args.id, status, by=args.by):
        print(f"{args.id}: {status} by {args.by}")
    else:
        current = get(args.id)
        print(f"{args.id}: not pending ({current['status'] if current else 'unknown id'})", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
