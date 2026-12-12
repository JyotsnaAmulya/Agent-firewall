"""Pydantic schemas shared across the firewall."""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

Verdict = Literal["allow", "block", "escalate"]
RiskLevel = Literal["low", "medium", "high"]


class ToolCall(BaseModel):
    """One intercepted tool call, as the firewall sees it."""

    tool: str
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Finding(BaseModel):
    """One deterministic rule that fired. `rule_id` is what the dashboard and benchmark group by."""

    rule_id: str  # e.g. "R-SECRET-PATH"
    verdict: Literal["block", "escalate"]
    reason: str  # human-readable; never contains the secret value itself


class JudgeVerdict(BaseModel):
    """What the LLM judge must return (validated; anything else counts as a judge error)."""

    decision: Verdict
    risk_level: RiskLevel
    reason: str = Field(min_length=1, max_length=1000)
    rule_ids: list[str] = Field(default_factory=list)  # policy ids (P-...) it relied on


class Decision(BaseModel):
    """The firewall's final verdict on a tool call."""

    decision: Verdict
    reason: str = ""
    # which part decided: "rules", "default", "judge", "verify", "error", "stub", (proxy) "human"
    layer: str
    rule_ids: list[str] = Field(default_factory=list)  # R-... (rules) or P-... (judge)
    risk_level: RiskLevel | None = None
    # True when the judge/verify step could not produce a valid verdict (both providers failed
    # or returned invalid output) and the decision is the fail-closed fallback. The benchmark
    # counts these separately and re-runs them instead of scoring them as real decisions.
    judge_error: bool = False
    provider: str | None = None  # e.g. "groq:openai/gpt-oss-120b"
    tokens: dict[str, int] = Field(default_factory=dict)  # summed over judge + verify calls
    timings_ms: dict[str, float] = Field(default_factory=dict)  # per graph step
    policies_always: list[str] = Field(default_factory=list)  # always-included policy ids
    policies_retrieved: list[str] = Field(default_factory=list)  # retrieved policy ids, ranked
