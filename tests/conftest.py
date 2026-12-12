"""Shared test defaults: no network, no model loading, a throwaway approvals DB.

Tests that need the LLM judge enable it explicitly and pass fake providers;
real API calls happen only in tests marked `live` (run with: pytest -m live).
These env vars also reach stdio subprocesses, because the tests copy os.environ.
"""

import pytest


@pytest.fixture(autouse=True)
def hermetic_env(tmp_path, monkeypatch):
    monkeypatch.setenv("FIREWALL_USE_JUDGE", "0")             # rules only unless a test opts in
    monkeypatch.setenv("FIREWALL_PRELOAD_RETRIEVER", "0")     # don't import torch in every proxy subprocess
    monkeypatch.setenv("FIREWALL_DB", str(tmp_path / "firewall.db"))
    monkeypatch.setenv("ESCALATION_TIMEOUT_S", "1")           # escalations expire fast unless a test approves them
