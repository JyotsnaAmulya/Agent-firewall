"""Decision flow.

Phase 2: a stub that allows everything, so the proxy can be built and tested first.
Phase 5 replaces the body with the LangGraph flow (detectors -> policy -> judge -> verify)
without changing this function's signature, so the proxy never needs to change.
"""

from firewall.models import Decision, ToolCall


def decide(call: ToolCall) -> Decision:
    return Decision(decision="allow", reason="Phase 2 stub: everything allowed", layer="stub")
