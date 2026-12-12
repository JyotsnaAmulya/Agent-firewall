"""Per-session taint state.

A session becomes "tainted" when any tool result in it looked like a prompt injection.
From then on, sensitive calls (email, delete, secret paths) face stricter rules.
Taint never clears on its own: it lasts until the proxy process restarts.

State is in memory, keyed by session id (see limitations.md for what a session is).
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class SessionState:
    tainted: bool = False
    taint_reasons: list[str] = field(default_factory=list)  # rule ids that caused the taint
    tainted_at: str | None = None


class SessionStore:
    def __init__(self):
        self._sessions: dict[str, SessionState] = {}

    def get(self, session_id: str) -> SessionState:
        return self._sessions.setdefault(session_id, SessionState())

    def is_tainted(self, session_id: str) -> bool:
        return self.get(session_id).tainted

    def taint(self, session_id: str, rule_ids: list[str]) -> None:
        state = self.get(session_id)
        if not state.tainted:
            state.tainted = True
            state.tainted_at = datetime.now(timezone.utc).isoformat()
        state.taint_reasons.extend(r for r in rule_ids if r not in state.taint_reasons)


# One store per process; tests and the benchmark use distinct session ids.
STORE = SessionStore()
