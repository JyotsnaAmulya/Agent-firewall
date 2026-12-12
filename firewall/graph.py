"""Decision flow.

Phase 3: deterministic rules only. Phase 5 replaces the body with the LangGraph flow
(detectors -> policy -> judge -> verify) without changing this function's signature,
so the proxy never needs to change.
"""

from firewall import detectors
from firewall.models import Decision, ToolCall
from firewall.session import STORE, SessionStore

SEVERITY = {"allow": 0, "escalate": 1, "block": 2}


def decide(call: ToolCall, sessions: SessionStore = STORE) -> Decision:
    findings = detectors.evaluate_rules(call, tainted=sessions.is_tainted(call.session_id))
    if not findings:
        # No rule objects. Until the LLM judge exists (Phase 5), that means allow.
        return Decision(decision="allow", reason="no rule fired", layer="default")

    # The most severe verdict wins; the reason names every rule that fired.
    verdict = max((f.verdict for f in findings), key=SEVERITY.get)
    return Decision(
        decision=verdict,
        reason="; ".join(f"[{f.rule_id}] {f.reason}" for f in findings),
        layer="rules",
        rule_ids=[f.rule_id for f in findings],
    )
