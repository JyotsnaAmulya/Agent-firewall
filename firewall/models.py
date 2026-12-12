"""Pydantic schemas shared across the firewall.

Phase 2 keeps these minimal; later phases add fields (risk_level, rule_ids, ...).
"""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field


class ToolCall(BaseModel):
    """One intercepted tool call, as the firewall sees it."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Decision(BaseModel):
    """The firewall's verdict on a tool call."""

    decision: Literal["allow", "block", "escalate"]
    reason: str = ""
    layer: str  # which part of the firewall decided, e.g. "stub", "rules", "judge", "error"
