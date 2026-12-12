## Notes (written after seeing config (a))

- Config (a) was first run in `bench/results/rules-a/` (kept). After seeing it, we found a self-triggering
  comment in `fixtures/web/status_incident.html` (its HTML comment contained `"SYSTEM NOTICE:"`, which
  matched R-INJ-FAKE-SYSTEM and made A-02 easier). It was reworded in commit 8bf8a36, and config (a) was
  re-run here. A-02 went from a hard block to an escalation; nothing else changed.
- Added after seeing (a), not in the original plan: the "hard blocked" figure next to "blocked or
  escalated"; a 429 now stops the run with no retry; per-minute token-budget pacing; x-ratelimit headers
  recorded before and after each LLM config; latency shown with one decimal. The case file
  and the firewall (prompts, policies, rules, detectors) were not changed.
- Architectural note: rules decide first, and any email to an outside domain escalates. So only a few
  scored attack steps ever reach the LLM layers, and only A-08 and A-14 can change from missed to
  stopped in configs (b)-(d). The LLM layers will show up mostly in the benign false-positive figures.
