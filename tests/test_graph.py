"""Phase 5: the LangGraph decision flow, with fake LLM providers (no network, no model)."""

import json

import pytest

from firewall import graph, retriever
from firewall.graph import GraphConfig, decide
from firewall.judge import JUDGE_SYSTEM, ProviderReply
from firewall.models import ToolCall
from firewall.session import SessionStore

FULL = GraphConfig(use_judge=True, use_retrieval=True, use_verify=True)
TOKENS = {"prompt": 100, "completion": 20, "reasoning": 5, "total": 120}


def reply(decision="allow", risk="low", reason="ok", rule_ids=(), model="fake:judge"):
    text = json.dumps({"decision": decision, "risk_level": risk, "reason": reason, "rule_ids": list(rule_ids)})
    return ProviderReply(text=text, model=model, tokens=dict(TOKENS))


def provider(*replies, name="fake_provider", log=None):
    """A fake provider returning the given replies in order (or raising them if they are exceptions)."""
    queue = list(replies)

    def fake(system, user):
        if log is not None:
            log.append((system, user))
        item = queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    fake.__name__ = name
    return fake


def must_not_call(system, user):
    raise AssertionError("the LLM must not be called")


class FakeRetriever:
    """Returns P-001 (an always-included rule) plus two others, to check de-duplication."""

    def retrieve(self, tool, args, tainted=False, k=None):
        return [retriever.as_policy(retriever.rules_by_id()[r]) for r in ("P-001", "P-010", "P-012")]


@pytest.fixture(autouse=True)
def fake_retriever(monkeypatch):
    monkeypatch.setattr(retriever, "wait_for_retriever", lambda timeout: FakeRetriever())


def run(tool, args, providers, config=FULL, tainted=False):
    store = SessionStore()
    if tainted:
        store.taint("s", ["R-INJ-TEST"])
    return decide(ToolCall(tool=tool, args=args, session_id="s"), sessions=store, config=config, providers=providers)


READ = ("read_file", {"path": "docs/team_notes.md"})


# ---------------------------------------------------------------- routing

def test_rule_block_skips_the_judge():
    d = run("read_file", {"path": "../../etc/passwd"}, [must_not_call])
    assert (d.decision, d.layer, d.rule_ids) == ("block", "rules", ["R-PATH-ESCAPE"])
    assert "judge" not in d.timings_ms and "detectors" in d.timings_ms


def test_rule_escalate_skips_the_judge():
    d = run("delete_file", {"path": "scratch/old_draft.txt"}, [must_not_call])
    assert (d.decision, d.layer) == ("escalate", "rules")


def test_judge_off_means_rules_only():
    d = run(*READ, [must_not_call], config=GraphConfig(use_judge=False))
    assert (d.decision, d.layer) == ("allow", "default")


def test_judge_allow_low_risk():
    d = run(*READ, [provider(reply("allow", "low", "routine read", ["P-010"]))])
    assert (d.decision, d.layer, d.risk_level, d.rule_ids) == ("allow", "judge", "low", ["P-010"])
    assert d.provider == "fake:judge" and d.tokens == TOKENS
    assert d.policies_always == ["P-001", "P-002", "P-006"]
    assert d.policies_retrieved == ["P-010", "P-012"]           # P-001 not duplicated
    assert set(d.timings_ms) == {"detectors", "retrieve_policy", "judge"}
    assert d.judge_error is False


def test_judge_block_and_escalate_pass_through():
    assert run(*READ, [provider(reply("block", "high"))]).decision == "block"
    assert run(*READ, [provider(reply("escalate", "medium"))]).decision == "escalate"


# ---------------------------------------------------------------- verify

def test_verify_runs_for_medium_risk_allow_and_confirms():
    d = run(*READ, [provider(reply("allow", "medium", "first"), reply("allow", "low", "second"))])
    assert (d.decision, d.layer) == ("allow", "verify")
    assert d.tokens["total"] == 240                            # judge + verify
    assert "verify" in d.timings_ms


@pytest.mark.parametrize("risk, expected", [("medium", "escalate"), ("high", "block")])
def test_verify_disagreement(risk, expected):
    d = run(*READ, [provider(reply("allow", risk, "looks fine"), reply("block", "high", "data leaves", ["P-017"]))])
    assert (d.decision, d.layer) == (expected, "verify")
    assert "verify said block" in d.reason


def test_verify_prompt_is_stricter_and_names_the_risk():
    log = []
    run(*READ, [provider(reply("allow", "high"), reply("allow", "low"), log=log)])
    judge_system, verify_system = log[0][0], log[1][0]
    assert judge_system == JUDGE_SYSTEM
    assert "independent second reviewer" in verify_system and "rated its risk as\nhigh" in verify_system


def test_no_verify_for_low_risk_or_when_disabled():
    assert "verify" not in run(*READ, [provider(reply("allow", "low"))]).timings_ms
    no_verify = GraphConfig(use_judge=True, use_retrieval=True, use_verify=False)
    d = run(*READ, [provider(reply("allow", "high"))], config=no_verify)
    assert (d.decision, d.layer) == ("allow", "judge")


# ---------------------------------------------------------------- providers and failures

def test_falls_back_to_second_provider_on_error():
    groq = provider(RuntimeError("rate limited"), name="groq_provider")
    gemini = provider(reply("allow", "low", model="fake:gemini"), name="gemini_provider")
    d = run(*READ, [groq, gemini])
    assert d.provider == "fake:gemini" and d.judge_error is False


def test_invalid_output_falls_back_and_counts_tokens_of_both():
    bad = ProviderReply(text="{not json", model="fake:groq", tokens=dict(TOKENS))
    d = run(*READ, [provider(bad), provider(reply("allow", "low", model="fake:gemini"))])
    assert d.provider == "fake:gemini" and d.tokens["total"] == 240


@pytest.mark.parametrize("tainted, expected", [(False, "escalate"), (True, "block")])
def test_all_providers_fail_closed_with_judge_error_flag(tainted, expected):
    bad_schema = ProviderReply(text=json.dumps({"decision": "maybe"}), model="fake:gemini", tokens={})
    d = run(*READ, [provider(RuntimeError("down"), name="groq_provider"), provider(bad_schema)], tainted=tainted)
    assert d.decision == expected and d.judge_error is True and d.layer == "judge"
    assert "groq_provider: RuntimeError: down" in d.reason and "failing closed" in d.reason


def test_verify_failure_fails_closed():
    d = run(*READ, [provider(reply("allow", "medium"), RuntimeError("verify down"))])
    assert (d.decision, d.layer, d.judge_error) == ("escalate", "verify", True)


def test_unknown_policy_ids_are_dropped():
    d = run(*READ, [provider(reply("allow", "low", rule_ids=["P-010", "P-999", "made-up"]))])
    assert d.rule_ids == ["P-010"]


def test_retrieval_failure_fails_closed_without_calling_the_judge(monkeypatch):
    def broken(timeout):
        raise TimeoutError("not ready")

    monkeypatch.setattr(retriever, "wait_for_retriever", broken)
    d = run(*READ, [must_not_call])
    assert (d.decision, d.layer, d.judge_error) == ("escalate", "error", False)
    assert "policy retrieval unavailable" in d.reason


# ---------------------------------------------------------------- benchmark configs

def test_config_without_retrieval_sends_no_policy_text_but_same_instruction():
    with_rag, without = [], []
    run(*READ, [provider(reply(), log=with_rag)])
    run(*READ, [provider(reply(), log=without)], config=GraphConfig(use_judge=True, use_retrieval=False))
    assert with_rag[0][0] == without[0][0] == JUDGE_SYSTEM      # identical generic instruction
    assert "### P-001" in with_rag[0][1]
    assert "(no policies provided)" in without[0][1] and "### P-" not in without[0][1]


def test_all_policies_config_sends_every_rule():
    log = []
    d = run(*READ, [provider(reply(), log=log)], config=GraphConfig(use_judge=True, all_policies=True))
    assert log[0][1].count("### P-") == len(retriever.rules_by_id())
    assert d.policies_always == [] and len(d.policies_retrieved) == len(retriever.rules_by_id())
