"""Pydantic schemas shared across the firewall."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["allow", "block", "escalate"]


class ToolCall(BaseModel):
    """One intercepted tool call, as the firewall sees it."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Finding(BaseModel):
    """One rule that fired. `rule_id` is what the dashboard and benchmark group by."""

    rule_id: str  # e.g. "R-SECRET-PATH"
    verdict: Literal["block", "escalate"]
    reason: str  # human-readable; never contains the secret value itself


class Decision(BaseModel):
    """The firewall's verdict on a tool call."""

    decision: Verdict
    reason: str = ""
    layer: str  # which part decided: "rules", "default", "stub", "error", (later) "judge"
    rule_ids: list[str] = Field(default_factory=list)
