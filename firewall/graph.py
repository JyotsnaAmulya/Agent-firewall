"""Decision flow as a LangGraph state graph.

    START -> detectors --(a rule fired: BLOCK or ESCALATE)------------------------------> finalize -> END
                       --(no rule; judge off)-------------------------------------------> finalize
                       --(no rule; judge on)--> retrieve_policy -> judge --(allow & risk >= medium)--> verify -> finalize
                                                                         --(otherwise)-----------------------> finalize

- Deterministic rules decide first; if one fires, no LLM is called (fast, free, and the
  judge can never soften a hard rule).
- retrieve_policy: P-001/P-002/P-006 are always included, plus the top-k retrieved rules.
- judge: Groq first, Gemini fallback (judge.py). No valid verdict -> fail closed.
- verify: second, stricter LLM check when the judge allows a medium/high-risk call.
  Disagreement -> ESCALATE (medium) or BLOCK (high).
- Fail closed everywhere: ESCALATE in a clean session, BLOCK in a tainted one.

GraphConfig switches layers on/off; the benchmark (Phase 7) uses it for configs a-d.
decide(call) keeps the same signature the proxy has used since Phase 2.
"""

import operator
import os
import time
from dataclasses import dataclass
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from firewall import detectors, judge, retriever
from firewall.models import Decision, Finding, ToolCall
from firewall.session import STORE, SessionStore

SEVERITY = {"allow": 0, "escalate": 1, "block": 2}


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    return default if value in (None, "") else value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class GraphConfig:
    use_judge: bool = True       # False = rules only (benchmark config a)
    use_retrieval: bool = True   # False = judge sees no policy text (config b)
    use_verify: bool = True      # False = no second check (config c)
    all_policies: bool = False   # True = all rules in the prompt, no retrieval (optional config)

    @classmethod
    def from_env(cls) -> "GraphConfig":
        return cls(
            use_judge=_env_flag("FIREWALL_USE_JUDGE", True),
            use_retrieval=_env_flag("FIREWALL_USE_RETRIEVAL", True),
            use_verify=_env_flag("FIREWALL_USE_VERIFY", True),
            all_policies=_env_flag("FIREWALL_ALL_POLICIES", False),
        )


class FirewallState(TypedDict, total=False):
    call: ToolCall
    config: GraphConfig
    providers: list | None          # None = real providers; tests inject fakes
    tainted: bool
    taint_reasons: list[str]
    findings: list[Finding]
    policies_always: list[dict]
    policies_retrieved: list[dict]
    retrieval_error: str | None
    judge_result: Any               # judge.JudgeResult
    verify_result: Any
    decision: Decision
    # Each node adds its own timing; operator.or_ merges the dicts instead of overwriting.
    timings_ms: Annotated[dict[str, float], operator.or_]


def _ms(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 2)


# ---------------------------------------------------------------- nodes


def detectors_node(state: FirewallState) -> dict:
    t = time.perf_counter()
    findings = detectors.evaluate_rules(state["call"], tainted=state["tainted"])
    return {"findings": findings, "timings_ms": {"detectors": _ms(t)}}


def retrieve_policy_node(state: FirewallState) -> dict:
    t = time.perf_counter()
    cfg = state["config"]
    always, retrieved, error = [], [], None
    if cfg.all_policies:
        retrieved = [retriever.as_policy(r) for r in retriever.rules_by_id().values()]
    elif cfg.use_retrieval:
        always = [retriever.as_policy(retriever.rules_by_id()[rid]) for rid in retriever.ALWAYS_INCLUDE]
        try:
            ret = retriever.wait_for_retriever(float(os.getenv("RETRIEVER_WAIT_S") or 60))
            call = state["call"]
            hits = ret.retrieve(call.tool, call.args, tainted=state["tainted"])
            retrieved = [h for h in hits if h["rule_id"] not in retriever.ALWAYS_INCLUDE]  # no duplicates
        except Exception as e:  # model failed to load / not ready: fail closed in finalize
            error = f"{type(e).__name__}: {e}"
    return {"policies_always": always, "policies_retrieved": retrieved, "retrieval_error": error,
            "timings_ms": {"retrieve_policy": _ms(t)}}


def judge_node(state: FirewallState) -> dict:
    t = time.perf_counter()
    result = judge.run_judge(state["call"], state["tainted"], state["taint_reasons"],
                             state["policies_always"] + state["policies_retrieved"], providers=state.get("providers"))
    return {"judge_result": result, "timings_ms": {"judge": _ms(t)}}


def verify_node(state: FirewallState) -> dict:
    t = time.perf_counter()
    first = state["judge_result"].verdict
    result = judge.run_judge(state["call"], state["tainted"], state["taint_reasons"],
                             state["policies_always"] + state["policies_retrieved"],
                             verify_risk=first.risk_level, providers=state.get("providers"))
    return {"verify_result": result, "timings_ms": {"verify": _ms(t)}}


def finalize_node(state: FirewallState) -> dict:
    return {"decision": _finalize(state)}


def _fail_closed(state: FirewallState, layer: str, reason: str, judge_error: bool) -> Decision:
    verdict = "block" if state["tainted"] else "escalate"
    return Decision(decision=verdict, layer=layer, judge_error=judge_error,
                    reason=f"{reason}; failing closed ({verdict}{' - session tainted' if state['tainted'] else ''})")


def _finalize(state: FirewallState) -> Decision:
    findings = state.get("findings") or []
    if findings:  # deterministic rules decided; no LLM was called
        verdict = max((f.verdict for f in findings), key=SEVERITY.get)
        return Decision(decision=verdict, layer="rules", rule_ids=[f.rule_id for f in findings],
                        reason="; ".join(f"[{f.rule_id}] {f.reason}" for f in findings))

    if not state["config"].use_judge:
        return Decision(decision="allow", reason="no rule fired", layer="default")

    common = {
        "policies_always": [p["rule_id"] for p in state.get("policies_always", [])],
        "policies_retrieved": [p["rule_id"] for p in state.get("policies_retrieved", [])],
    }
    if state.get("retrieval_error"):
        return _fail_closed(state, "error", f"policy retrieval unavailable ({state['retrieval_error']})",
                            judge_error=False).model_copy(update=common)

    jr = state["judge_result"]
    tokens = dict(jr.tokens)
    if jr.verdict is None:
        d = _fail_closed(state, "judge", f"judge unavailable ({' | '.join(jr.errors) or 'no providers'})", judge_error=True)
        return d.model_copy(update={**common, "tokens": tokens})

    v = jr.verdict
    decision = Decision(decision=v.decision, risk_level=v.risk_level, reason=v.reason, rule_ids=v.rule_ids,
                        layer="judge", provider=jr.provider, tokens=tokens, **common)

    vr = state.get("verify_result")
    if vr is None:
        return decision

    # Verify ran (judge allowed a medium/high-risk call).
    for k, n in vr.tokens.items():
        tokens[k] = tokens.get(k, 0) + n
    providers = f"{jr.provider} + {vr.provider}" if vr.provider else jr.provider
    if vr.verdict is None:
        d = _fail_closed(state, "verify", f"verify step unavailable ({' | '.join(vr.errors)})", judge_error=True)
        return d.model_copy(update={**common, "tokens": tokens, "risk_level": v.risk_level, "provider": jr.provider})
    if vr.verdict.decision == "allow":
        return decision.model_copy(update={"layer": "verify", "tokens": tokens, "provider": providers,
                                           "reason": f"{v.reason} (confirmed by verify: {vr.verdict.reason})"})
    # Verify disagreed: medium -> escalate, high -> block.
    final = "block" if v.risk_level == "high" else "escalate"
    return decision.model_copy(update={
        "decision": final, "layer": "verify", "tokens": tokens, "provider": providers,
        "rule_ids": list(dict.fromkeys(v.rule_ids + vr.verdict.rule_ids)),
        "reason": f"judge allowed ({v.risk_level} risk) but verify said {vr.verdict.decision}: {vr.verdict.reason}",
    })


# ---------------------------------------------------------------- routing


def after_detectors(state: FirewallState) -> str:
    if state["findings"] or not state["config"].use_judge:
        return "finalize"
    return "retrieve_policy"


def after_retrieval(state: FirewallState) -> str:
    return "finalize" if state.get("retrieval_error") else "judge"


def after_judge(state: FirewallState) -> str:
    v = state["judge_result"].verdict
    if state["config"].use_verify and v is not None and v.decision == "allow" and v.risk_level in ("medium", "high"):
        return "verify"
    return "finalize"


def build_graph():
    g = StateGraph(FirewallState)
    g.add_node("detectors", detectors_node)
    g.add_node("retrieve_policy", retrieve_policy_node)
    g.add_node("judge", judge_node)
    g.add_node("verify", verify_node)
    g.add_node("finalize", finalize_node)
    g.add_edge(START, "detectors")
    g.add_conditional_edges("detectors", after_detectors, ["retrieve_policy", "finalize"])
    g.add_conditional_edges("retrieve_policy", after_retrieval, ["judge", "finalize"])
    g.add_conditional_edges("judge", after_judge, ["verify", "finalize"])
    g.add_edge("verify", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


GRAPH = build_graph()


def decide(call: ToolCall, sessions: SessionStore = STORE, config: GraphConfig | None = None,
           providers: list | None = None) -> Decision:
    state = sessions.get(call.session_id)
    out = GRAPH.invoke({
        "call": call,
        "config": config or GraphConfig.from_env(),
        "providers": providers,
        "tainted": state.tainted,
        "taint_reasons": list(state.taint_reasons),
        "timings_ms": {},
    })
    return out["decision"].model_copy(update={"timings_ms": out["timings_ms"]})
