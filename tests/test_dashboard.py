"""Phase 6: dashboard data helpers and the Approve/Deny buttons (Streamlit AppTest, no browser).

conftest.py points FIREWALL_DB at a temp database, so nothing here touches data/firewall.db.
"""

import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from dashboard import data
from firewall import approvals

APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def write_log(path: Path, events: list, extra: str = "") -> None:
    path.write_text("".join(json.dumps(e) + "\n" for e in events) + extra, encoding="utf-8")


CALL = {"event": "call", "ts": "2026-12-12T10:00:00+00:00", "session_id": "abcdef1234", "tool": "delete_file",
        "args": {"path": "scratch/old_draft.txt"}, "decision": "escalate", "layer": "rules",
        "rule_ids": ["R-DELETE-SCRATCH"], "risk_level": None, "reason": "[R-DELETE-SCRATCH] needs approval",
        "judge_error": False, "provider": None, "tokens": {}, "tainted": False, "decide_ms": 0.4}
JUDGED = {**CALL, "ts": "2026-12-12T10:01:00+00:00", "tool": "read_file", "args": {"path": "docs/q3_report.txt"},
          "decision": "allow", "layer": "judge", "rule_ids": ["P-010"], "risk_level": "low", "reason": "routine",
          "provider": "groq:x", "tokens": {"total": 1100}, "decide_ms": 1500.0}
APPROVAL = {"event": "approval", "ts": CALL["ts"], "session_id": CALL["session_id"], "tool": "delete_file",
            "approval_id": "a1", "status": "approved"}


def test_broken_lines_are_skipped_and_counted(tmp_path):
    log = tmp_path / "p.jsonl"
    write_log(log, [CALL], extra='{"event": "call", "ts"\n')
    events, broken = data.load_events(log)
    assert len(events) == 1 and broken == 1


def test_missing_log_is_empty_not_an_error(tmp_path):
    assert data.load_events(tmp_path / "nope.jsonl") == ([], 0)


def test_calls_table_joins_the_human_answer_and_sorts_newest_first():
    rows = data.calls_table([CALL, {"event": "escalate", **APPROVAL}, APPROVAL, JUDGED])
    assert [r["tool"] for r in rows] == ["read_file", "delete_file"]
    assert rows[1]["approval"] == "approved" and rows[1]["rule_ids"] == "R-DELETE-SCRATCH"
    assert rows[0]["approval"] == "" and rows[0]["tokens"] == 1100


def test_summary_counts_latency_and_tokens():
    s = data.summary(data.calls_table([CALL, JUDGED]))
    assert s["calls"] == 2 and s["by_decision"] == {"escalate": 1, "allow": 1}
    assert s["by_layer"] == {"rules": 1, "judge": 1} and s["tokens"] == 1100
    assert s["p50_ms"] == pytest.approx((0.4 + 1500.0) / 2)


def test_decide_never_flips_a_decision():
    rid = approvals.create_request("s", "delete_file", {"path": "scratch/x"}, "r", ["R-DELETE-SCRATCH"])
    assert [r["id"] for r in data.pending()] == [rid]
    assert data.decide(rid, approve=False) is True
    assert data.decide(rid, approve=True) is False  # already denied
    assert approvals.get(rid)["status"] == "denied" and approvals.get(rid)["decided_by"] == "dashboard"
    assert data.recent_decided()[0]["id"] == rid


def _app(tmp_path, monkeypatch):
    log = tmp_path / "proxy.jsonl"
    write_log(log, [CALL, APPROVAL, JUDGED])
    monkeypatch.setenv("FIREWALL_LOG_PATH", str(log))
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    assert not at.exception
    return at


def test_app_renders_the_decision_table_and_summary(tmp_path, monkeypatch):
    at = _app(tmp_path, monkeypatch)
    assert at.metric[0].value == "2"                       # Calls
    table = at.dataframe[-1].value                         # the decisions table
    assert list(table["tool"]) == ["read_file", "delete_file"]


def test_approve_button_approves_the_pending_request(tmp_path, monkeypatch):
    rid = approvals.create_request("s", "delete_file", {"path": "scratch/old_draft.txt"}, "needs approval",
                                   ["R-DELETE-SCRATCH"])
    at = _app(tmp_path, monkeypatch)
    at.button(key=f"approve-{rid}").click().run()
    assert approvals.get(rid)["status"] == "approved"


def test_deny_button_denies_the_pending_request(tmp_path, monkeypatch):
    rid = approvals.create_request("s", "send_email", {"to": "x@evil.com"}, "external", ["R-EMAIL-EXTERNAL"])
    at = _app(tmp_path, monkeypatch)
    at.button(key=f"deny-{rid}").click().run()
    assert approvals.get(rid)["status"] == "denied"


def test_stale_request_has_no_buttons(tmp_path, monkeypatch):
    # A proxy killed mid-wait leaves the row 'pending'; past the timeout it must not be approvable.
    monkeypatch.setenv("ESCALATION_TIMEOUT_S", "0")
    rid = approvals.create_request("s", "delete_file", {"path": "scratch/x"}, "r", ["R-DELETE-SCRATCH"])
    at = _app(tmp_path, monkeypatch)
    assert not [b for b in at.button if b.key in (f"approve-{rid}", f"deny-{rid}")]
    assert any("Stale" in c.value for c in at.caption)
