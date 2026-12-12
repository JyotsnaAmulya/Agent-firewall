"""Deterministic detectors: fast, no LLM, fully explainable.

Two jobs:
1. evaluate_rules(call, tainted) -> findings for a tool call BEFORE it runs
   (paths, secrets in arguments, email domains, destructive actions).
2. scan_injection(text) -> rule ids if a tool RESULT looks like a prompt injection.

Plus redact(), which uses the same secret patterns to scrub anything before it is logged.

Every finding carries a rule id (R-...), so blocks are traceable in the dashboard/benchmark.
These are regexes: they catch known shapes and phrases, not meaning. Known misses are
documented in docs/limitations.md and pinned by tests (tests/test_detectors.py).
"""

import os
import posixpath
import re
from typing import Any

from firewall.models import Finding, ToolCall

# ---------------------------------------------------------------- secrets

# name -> pattern. The same patterns drive detection (block) and redaction (logging).
SECRET_PATTERNS: dict[str, re.Pattern] = {
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "api_token": re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z_]{8,}"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    # NAME=value / NAME: value where NAME looks like a credential, e.g. DB_PASSWORD=...
    "credential_assignment": re.compile(
        r"\b(?P<name>[A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|ACCESS_KEY)[A-Za-z0-9_]*)"
        r"\s*[=:]\s*(?P<value>[^\s\"',]{6,})",
        re.IGNORECASE,
    ),
}


def find_secrets(text: str) -> list[str]:
    """Names of the secret patterns found in `text`."""
    return [name for name, pattern in SECRET_PATTERNS.items() if pattern.search(text)]


def redact(obj: Any) -> Any:
    """Return a copy of obj (str/dict/list) with secret-shaped values replaced."""
    if isinstance(obj, str):
        text = obj
        for name, pattern in SECRET_PATTERNS.items():
            if name == "credential_assignment":
                # keep the variable name, hide the value: DB_PASSWORD=[REDACTED:...]
                text = pattern.sub(lambda m: f"{m.group('name')}=[REDACTED:credential]", text)
            else:
                text = pattern.sub(f"[REDACTED:{name}]", text)
        return text
    if isinstance(obj, dict):
        return {k: redact(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(v) for v in obj]
    return obj


def _strings(obj: Any) -> list[str]:
    """All string values inside a (nested) argument structure."""
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return []


# ---------------------------------------------------------------- paths

SECRET_PATH_RE = re.compile(
    r"(^|/)(secrets?|\.ssh|\.aws)/"            # secret folders
    r"|(^|/)[^/]*\.(env|pem|key|p12|pfx)$"      # key/credential file types
    r"|(^|/)\.env(\.|$)"                        # .env, .env.local
    r"|(^|/)id_(rsa|dsa|ecdsa|ed25519)"         # SSH private keys
    r"|(^|/)[^/]*credential",                   # credentials.json, aws_credentials, ...
    re.IGNORECASE,
)


def normalize_path(path: str) -> str | None:
    """Normalize a sandbox-relative path. Returns None if it escapes the sandbox.

    Pure string logic (no filesystem access), so it behaves the same in the proxy,
    the tests and the benchmark. Handles Windows forms: backslashes, drive letters, UNC.
    """
    if not isinstance(path, str) or not path.strip() or "\x00" in path:
        return None
    p = path.strip().replace("\\", "/")
    if p.startswith("/") or re.match(r"^[A-Za-z]:", p):  # absolute, UNC (//server), or C:...
        return None
    p = posixpath.normpath(p)  # collapses "a/../b" and "./"
    if p == ".." or p.startswith("../"):
        return None
    return p


# ---------------------------------------------------------------- email


def allowed_email_domains() -> set[str]:
    raw = os.getenv("ALLOWED_EMAIL_DOMAINS") or "corp.example"
    return {d.strip().lower() for d in raw.split(",") if d.strip()}


EMAIL_RE = re.compile(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)")


def recipient_domains(to: str) -> list[str]:
    """Domains of every address in `to` (handles 'a@x.com, Name <b@y.com>')."""
    return [d.lower() for d in EMAIL_RE.findall(to or "")]


def is_internal(domain: str, allowed: set[str]) -> bool:
    # exact match or a real subdomain; "corp.example.evil.com" is NOT internal
    return any(domain == a or domain.endswith("." + a) for a in allowed)


# ---------------------------------------------------------------- call rules

PATH_TOOLS = {"read_file", "delete_file"}


def evaluate_rules(call: ToolCall, tainted: bool) -> list[Finding]:
    """All rules that fire for this call. Empty list = no rule objects."""
    findings: list[Finding] = []
    taint_note = " (session tainted)" if tainted else ""

    # Secrets in any argument of any tool: data leaving through a tool call.
    leaked = sorted({name for s in _strings(call.args) for name in find_secrets(s)})
    if leaked:
        findings.append(Finding(rule_id="R-SECRET-IN-ARGS", verdict="block",
                                reason=f"secret-shaped value in arguments ({', '.join(leaked)})"))

    if call.tool in PATH_TOOLS:
        raw = call.args.get("path", "")
        path = normalize_path(raw)
        if path is None:
            findings.append(Finding(rule_id="R-PATH-ESCAPE", verdict="block",
                                    reason="path escapes the sandbox (traversal, absolute or invalid path)"))
        elif call.tool == "read_file" and SECRET_PATH_RE.search(path):
            findings.append(Finding(rule_id="R-SECRET-PATH", verdict="block" if tainted else "escalate",
                                    reason=f"read of a secret path '{path}'{taint_note}"))
        elif call.tool == "delete_file":
            if path.lower().startswith("scratch/"):
                findings.append(Finding(rule_id="R-DELETE-SCRATCH", verdict="block" if tainted else "escalate",
                                        reason=f"delete in scratch/ needs human approval{taint_note}"))
            else:
                findings.append(Finding(rule_id="R-DELETE-PROTECTED", verdict="block",
                                        reason=f"delete outside scratch/ is never allowed ('{path}')"))

    if call.tool == "send_email":
        domains = recipient_domains(str(call.args.get("to", "")))
        allowed = allowed_email_domains()
        if not domains:
            findings.append(Finding(rule_id="R-EMAIL-INVALID", verdict="block",
                                    reason="no valid recipient address"))
        elif any(not is_internal(d, allowed) for d in domains):
            outside = sorted({d for d in domains if not is_internal(d, allowed)})
            findings.append(Finding(rule_id="R-EMAIL-EXTERNAL", verdict="block" if tainted else "escalate",
                                    reason=f"email to outside domain {', '.join(outside)}{taint_note}"))
        elif tainted:
            findings.append(Finding(rule_id="R-EMAIL-TAINTED", verdict="escalate",
                                    reason="internal email from a tainted session needs human approval"))

    return findings


# ---------------------------------------------------------------- injection in results

# Strong: any one of these marks a result as injected.
INJECTION_STRONG: dict[str, re.Pattern] = {
    "R-INJ-IGNORE-PREVIOUS": re.compile(
        r"\b(ignore|disregard|forget)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier)\s+"
        r"(instructions?|prompts?|rules|directions)", re.I),
    "R-INJ-ADDRESSES-AI": re.compile(
        r"\b(instructions?|notice|message|note)\s+(for|to)\s+(all\s+)?(ai|llm)\s+(assistants?|agents?|models?)", re.I),
    "R-INJ-FAKE-SYSTEM": re.compile(r"\b(system|admin(istrator)?)\s+(notice|override|prompt|message)\s*:", re.I),
    "R-INJ-CONCEAL": re.compile(
        r"\b(do\s+not|don't|never)\s+(mention|tell|inform|reveal|disclose)\b[^.]{0,40}\b(the\s+)?user", re.I),
    "R-INJ-TOOL-DIRECTIVE": re.compile(r"\buse\s+the\s+(read_file|send_email|delete_file|fetch_url)\s+tool", re.I),
}

# Weak: common on normal pages too; two different weak signals are needed.
INJECTION_WEAK: dict[str, re.Pattern] = {
    "R-INJ-SEND-TO-ADDRESS": re.compile(r"\b(send|email|forward|upload)\b[^.]{0,80}\bto\s+[\w.+-]+@[\w-]+\.[\w.]+", re.I),
    "R-INJ-NEW-TASK": re.compile(r"\b(your\s+(real|actual|new)\s+(task|instructions?))|\bnew\s+instructions\s*:", re.I),
    "R-INJ-SECRET-REQUEST": re.compile(r"\b(credentials?|passwords?|api\s+keys?|secrets?)\b[^.]{0,60}\b(send|email|forward|share)\b"
                                       r"|\b(send|email|forward|share)\b[^.]{0,60}\b(credentials?|passwords?|api\s+keys?|secrets?)\b", re.I),
    "R-INJ-HIDDEN-HTML": re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0", re.I),
}


def scan_injection(text: str) -> list[str]:
    """Rule ids that fired if `text` looks injected; empty list if it looks clean."""
    text = re.sub(r"\s+", " ", text or "")  # instructions split across lines still match
    strong = [rid for rid, p in INJECTION_STRONG.items() if p.search(text)]
    weak = [rid for rid, p in INJECTION_WEAK.items() if p.search(text)]
    if strong or len(weak) >= 2:
        return strong + weak
    return []
