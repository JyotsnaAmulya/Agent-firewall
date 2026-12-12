"""Phase 5: the SQLite approval queue (each test gets its own DB via conftest's FIREWALL_DB)."""

import asyncio
import sqlite3

from firewall import approvals


def new_request():
    return approvals.create_request("s1", "delete_file", {"path": "scratch/old_draft.txt"},
                                    "[R-DELETE-SCRATCH] needs approval", ["R-DELETE-SCRATCH"])


def test_create_list_and_approve():
    rid = new_request()
    assert [r["id"] for r in approvals.list_requests()] == [rid]
    assert approvals.resolve(rid, "approved", by="tester")
    row = approvals.get(rid)
    assert (row["status"], row["decided_by"]) == ("approved", "tester") and row["decided_at"]
    assert approvals.list_requests() == []                       # nothing pending any more


def test_a_decision_never_flips():
    rid = new_request()
    assert approvals.resolve(rid, "denied", by="a")
    assert not approvals.resolve(rid, "approved", by="b")       # too late
    assert approvals.get(rid)["status"] == "denied"


def test_wait_returns_when_a_human_answers():
    rid = new_request()

    async def scenario():
        async def human():
            await asyncio.sleep(0.3)
            approvals.resolve(rid, "approved", by="human")

        status, _ = await asyncio.gather(approvals.wait_for_decision(rid, timeout=5, poll_s=0.05), human())
        return status

    assert asyncio.run(scenario()) == "approved"


def test_wait_times_out_and_expires():
    rid = new_request()
    assert asyncio.run(approvals.wait_for_decision(rid, timeout=0.3, poll_s=0.05)) == "expired"
    assert approvals.get(rid)["decided_by"] == "timeout"
    assert not approvals.resolve(rid, "approved", by="late human")   # expired stays expired


def test_wal_mode_is_on():
    new_request()
    conn = sqlite3.connect(approvals.db_path())
    try:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    finally:
        conn.close()


def test_cli_list_approve_deny(capsys):
    a, b = new_request(), new_request()
    approvals.main(["list"])
    out = capsys.readouterr().out
    assert a in out and b in out and "pending" in out
    approvals.main(["approve", a, "--by", "jyotsna"])
    approvals.main(["deny", b])
    out = capsys.readouterr().out
    assert f"{a}: approved by jyotsna" in out and f"{b}: denied" in out
    assert {r["status"] for r in approvals.list_requests(None)} == {"approved", "denied"}
