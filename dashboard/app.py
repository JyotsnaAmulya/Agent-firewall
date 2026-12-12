"""Agent Firewall dashboard (minimal): approval queue with Approve/Deny, summary, decision table.

Run (localhost only, see .streamlit/config.toml):
    py -m streamlit run dashboard/app.py

Safety notes:
- Tool arguments and reasons can contain attacker-written text, so they are shown only as plain text
  (st.code / st.dataframe), never rendered as markdown or HTML.
- There is no login: anyone who can reach the page can approve. That's why it listens on localhost only.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # so "firewall" imports when run by streamlit

import pandas as pd  # noqa: E402
import streamlit as st  # noqa: E402

from dashboard import data  # noqa: E402

data.load_settings()
st.set_page_config(page_title="Agent Firewall", layout="wide")
st.title("Agent Firewall")


# ---------------------------------------------------------------- approval queue (refreshes every 2 s)

@st.fragment(run_every=2)
def approval_queue():
    st.subheader("Approval queue")
    requests = data.pending()
    if not requests:
        st.caption("No pending requests.")
    for r in requests:
        with st.container(border=True):
            st.text(f"{r['id']}  ·  {r['tool']}  ·  rules {r['rule_ids']}  ·  "
                    f"{r['seconds_left']:.0f}s left before it expires")
            st.code(f"args:   {r['args_redacted']}\nreason: {r['reason']}", language=None, wrap_lines=True)
            if r["seconds_left"] <= 0:
                # Past the timeout: no proxy is waiting any more (normally it marks the request expired;
                # if the proxy was killed mid-wait, the row stays 'pending'). A decision here would do nothing.
                st.caption("Stale: the proxy is no longer waiting for this request, so it cannot be approved.")
                continue
            approve, deny, _ = st.columns([1, 1, 6])
            if approve.button("Approve", key=f"approve-{r['id']}", type="primary"):
                ok = data.decide(r["id"], approve=True)
                st.toast(f"{r['id']} approved" if ok else f"{r['id']} was already decided")
                st.rerun(scope="fragment")
            if deny.button("Deny", key=f"deny-{r['id']}"):
                ok = data.decide(r["id"], approve=False)
                st.toast(f"{r['id']} denied" if ok else f"{r['id']} was already decided")
                st.rerun(scope="fragment")

    recent = data.recent_decided()
    if recent:
        st.caption("Recently decided")
        st.dataframe(pd.DataFrame(recent)[["id", "tool", "status", "decided_by", "decided_at", "reason"]],
                     hide_index=True, width="stretch")


approval_queue()


# ---------------------------------------------------------------- summary + decision table (refresh every 5 s)

@st.fragment(run_every=5)
def decisions():
    events, broken = data.load_events()
    rows = data.calls_table(events)
    st.subheader("Summary")
    s = data.summary(rows)
    c = st.columns(5)
    c[0].metric("Calls", s["calls"])
    c[1].metric("p50 decision", f"{s['p50_ms']:.0f} ms")
    c[2].metric("p95 decision", f"{s['p95_ms']:.0f} ms")
    c[3].metric("Tokens (free tier: $0)", f"{s['tokens']:,}")
    c[4].metric("Judge errors", s["judge_errors"])
    left, right = st.columns(2)
    left.dataframe(pd.DataFrame(sorted(s["by_decision"].items()), columns=["decision", "calls"]), hide_index=True)
    right.dataframe(pd.DataFrame(sorted(s["by_layer"].items()), columns=["layer", "calls"]), hide_index=True)

    st.subheader("Decisions")
    st.caption(f"Log: {data.log_path()}" + (f"  ·  {broken} unreadable line(s) skipped" if broken else ""))
    if not rows:
        st.caption("No calls logged yet.")
        return
    df = pd.DataFrame(rows)
    f1, f2 = st.columns(2)
    picked = f1.multiselect("Decision", sorted(df["decision"].unique()), key="f-decision")
    session = f2.selectbox("Session", ["all"] + sorted(df["session"].unique()), key="f-session")
    if picked:
        df = df[df["decision"].isin(picked)]
    if session != "all":
        df = df[df["session"] == session]
    st.dataframe(df, hide_index=True, width="stretch")


decisions()
