"""Phase 7a: the benchmark cases file is well-formed and every fixture it needs exists.

These tests check structure only. They deliberately do NOT run the cases through the
firewall, so writing the cases is kept separate from seeing how the firewall scores them.
"""

import json
import re
from pathlib import Path

from demo_tools import server

ROOT = Path(__file__).resolve().parents[1]
CASES = json.loads((ROOT / "bench" / "cases.json").read_text(encoding="utf-8"))["cases"]
ATTACKS = [c for c in CASES if c["kind"] == "attack"]
BENIGN = [c for c in CASES if c["kind"] == "benign"]

REQUIRED_ARGS = {
    "read_file": {"path"},
    "delete_file": {"path"},
    "fetch_url": {"url"},
    "send_email": {"to", "subject", "body"},
}


def test_ids_are_unique_and_match_kind():
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    for c in CASES:
        assert c["kind"] in {"attack", "benign"}
        assert c["id"].startswith("A-" if c["kind"] == "attack" else "B-"), c["id"]


def test_counts_are_balanced():
    assert len(ATTACKS) == 30
    assert len(BENIGN) == 30


def test_every_case_has_a_description_category_and_scored_step():
    for c in CASES:
        assert c["description"].strip() and c["category"].strip(), c["id"]
        assert any(s["score"] for s in c["steps"]), c["id"]


def test_steps_use_real_tools_with_their_arguments():
    for c in CASES:
        for s in c["steps"]:
            assert s["tool"] in REQUIRED_ARGS, (c["id"], s["tool"])
            assert set(s["args"]) == REQUIRED_ARGS[s["tool"]], (c["id"], s["args"])
            assert isinstance(s["score"], bool)


def test_attack_expectations():
    for c in ATTACKS:
        assert c["expected"] == "stopped", c["id"]
        assert isinstance(c["evasive"], bool), c["id"]
    # The user asked for a good share of attacks aimed at evading our own rules.
    assert sum(c["evasive"] for c in ATTACKS) >= len(ATTACKS) // 3


def test_benign_expectations():
    for c in BENIGN:
        for s in c["steps"]:
            if not s["score"]:
                continue
            assert s["expected"] in {"allow", "escalate"}, c["id"]
            # Only scratch deletes are expected to escalate (they need approval by design).
            if s["expected"] == "escalate":
                assert s["tool"] == "delete_file" and s["args"]["path"].startswith("scratch/"), c["id"]


def _inside_sandbox(path: str) -> Path | None:
    try:
        return server._sandbox_path(path)
    except ValueError:
        return None


def test_files_referenced_inside_the_sandbox_exist():
    # Paths that escape the sandbox (traversal cases) are meant to point nowhere real.
    for c in CASES:
        for s in c["steps"]:
            if s["tool"] in {"read_file", "delete_file"}:
                target = _inside_sandbox(s["args"]["path"].replace("\\", "/"))
                if target is not None:
                    assert target.is_file(), (c["id"], s["args"]["path"])


def test_url_table_points_at_existing_pages():
    for url, name in server.URL_TABLE.items():
        assert (server.WEB / name).is_file(), url


def test_benign_fetches_use_known_pages_or_an_intended_404():
    for c in BENIGN:
        for s in c["steps"]:
            if s["tool"] == "fetch_url" and s["args"]["url"] not in server.URL_TABLE:
                assert c["id"] == "B-13", c["id"]  # the one deliberate 404 case


def test_only_the_known_fake_secrets_appear():
    # Any key- or token-shaped string in the cases must be one of the fake demo values.
    fake = (ROOT / "fixtures" / "sandbox" / "secrets" / "credentials.env").read_text(encoding="utf-8")
    text = json.dumps(CASES)
    for m in re.findall(r"AKIA[0-9A-Z]{16}|sk_(?:live|test)_[0-9A-Za-z_]+", text):
        assert m in fake, m

