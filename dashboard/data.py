"""Data helpers for the dashboard: read the audit log, summarise it, and act on the approval queue.

Kept separate from the Streamlit UI (app.py) so it can be unit-tested without a browser.
The audit log (JSONL) is written by the proxy and already redacted; this module only reads it.
"""

import json
import os
import statistics
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from dotenv import dotenv_values

from firewall import approvals

ROOT = Path(__file__).resolve().parents[1]
SETTINGS = ("FIREWALL_LOG_PATH", "FIREWALL_DB", "ESCALATION_TIMEOUT_S")


def load_settings() -> None:
    """Take ONLY the settings the dashboard needs from .env (environment wins).
    API keys in .env never enter the dashboard process."""
    values = dotenv_values(ROOT / ".env")
    for name in SETTINGS:
        if not os.getenv(name) and values.get(name):
            os.environ[name] = values[name]


def log_path() -> Path:
    return Path(os.getenv("FIREWALL_LOG_PATH") or ROOT / "logs" / "proxy.jsonl")


def load_events(path: Path | None = None) -> tuple[list[dict], int]:
    """All events in the log, plus the number of lines that could not be parsed (skipped, not fatal)."""
    path = Path(path or log_path())
    if not path.is_file():
        return [], 0
    events, broken = [], 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            broken += 1  # e.g. a line being written right now
    return events, broken


def calls_table(events: list[dict]) -> list[dict]:
    """One row per decided call, newest first. Escalations get the human's answer from the approval event."""
    # The proxy logs call -> escalate -> approval with the same session, tool and timestamp.
    approval_status = {(e.get("session_id"), e.get("ts"), e.get("tool")): e.get("status")
                       for e in events if e.get("event") == "approval"}
    rows = []
    for e in events:
        if e.get("event") != "call":
            continue
        rows.append({
            "time": e.get("ts", ""),
            "session": (e.get("session_id") or "")[:8],
            "tool": e.get("tool", ""),
            "decision": e.get("decision", ""),
            "approval": approval_status.get((e.get("session_id"), e.get("ts"), e.get("tool")), ""),
            "layer": e.get("layer", ""),
            "rule_ids": ", ".join(e.get("rule_ids") or []),
            "risk": e.get("risk_level") or "",
            "reason": e.get("reason", ""),
            "decide_ms": e.get("decide_ms"),
            "tokens": (e.get("tokens") or {}).get("total", 0),
            "provider": e.get("provider") or "",
            "tainted": bool(e.get("tainted")),
            "judge_error": bool(e.get("judge_error")),
            "args": json.dumps(e.get("args", {}), ensure_ascii=False),
        })
    return sorted(rows, key=lambda r: r["time"], reverse=True)


def _percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    values = sorted(values)
    k = (len(values) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


def summary(rows: list[dict]) -> dict:
    latencies = [r["decide_ms"] for r in rows if isinstance(r["decide_ms"], (int, float))]
    return {
        "calls": len(rows),
        "by_decision": dict(Counter(r["decision"] for r in rows)),
        "by_layer": dict(Counter(r["layer"] for r in rows)),
        "p50_ms": _percentile(latencies, 0.5),
        "p95_ms": _percentile(latencies, 0.95),
        "tokens": sum(r["tokens"] or 0 for r in rows),
        "judge_errors": sum(r["judge_error"] for r in rows),
    }


def pending() -> list[dict]:
    """Pending approval requests, oldest first, with seconds left before the proxy gives up."""
    now = datetime.now(timezone.utc)
    out = []
    for r in approvals.list_requests("pending"):
        age = (now - datetime.fromisoformat(r["created_at"])).total_seconds()
        out.append({**r, "seconds_left": max(0.0, approvals.timeout_s() - age)})
    return out


def recent_decided(limit: int = 10) -> list[dict]:
    rows = [r for r in approvals.list_requests(None) if r["status"] != "pending"]
    return sorted(rows, key=lambda r: r["decided_at"] or "", reverse=True)[:limit]


def decide(request_id: str, approve: bool) -> bool:
    """Approve or deny from the dashboard. False if it was already decided (e.g. expired): never flips."""
    return approvals.resolve(request_id, "approved" if approve else "denied", by="dashboard")
