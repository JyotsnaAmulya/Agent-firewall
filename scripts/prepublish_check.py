"""Pre-publish check: run before pushing the repo anywhere.

    py scripts/prepublish_check.py

1. Scans the whole git history (every commit, every branch) and the working tree (tracked files plus
   untracked files that are not git-ignored) for key-shaped strings.
2. Only the deliberately fake demo values may appear: any match containing "FAKE" (case-insensitive).
   Anything else fails the check. Matches are reported by pattern and location, never by value.
3. Confirms that .env, logs/, data/ and *.db are git-ignored and not tracked.

Exit code 0 = clean, 1 = something to look at.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PATTERNS = {
    "aws_access_key": r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
    "stripe_style_token": r"\bsk_(?:live|test)_[0-9A-Za-z_]{8,}",
    "github_token": r"\bgh[pousr]_[A-Za-z0-9]{20,}\b",
    "private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "groq_api_key": r"\bgsk_[A-Za-z0-9]{20,}\b",
    "google_api_key": r"\bAIza[0-9A-Za-z_\-]{30,}",
    "openai_style_key": r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}",
    "anthropic_key": r"\bsk-ant-[A-Za-z0-9_\-]{20,}",
    "slack_token": r"\bxox[baprs]-[A-Za-z0-9\-]{10,}",
}
COMPILED = {name: re.compile(p) for name, p in PATTERNS.items()}
MUST_BE_IGNORED = [".env", "logs/proxy.jsonl", "data/firewall.db", "bench/.cache/x.json"]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", check=True).stdout


def is_fake(value: str) -> bool:
    return "fake" in value.lower()


def scan_text(text: str, where: str, problems: list, fakes: set) -> None:
    for name, pattern in COMPILED.items():
        for m in pattern.finditer(text):
            if is_fake(m.group(0)) or name == "private_key" and is_fake(text[m.start():m.start() + 200]):
                fakes.add(name)
            else:
                problems.append(f"{name} in {where} (value not shown)")


def main() -> int:
    problems: list[str] = []
    fakes: set[str] = set()

    # 1a. Whole history: every added or removed line of every commit on every branch.
    commit = "?"
    history = git("log", "-p", "--all", "--no-color", "--format=commit %h")
    for line in history.splitlines():
        if line.startswith("commit "):
            commit = line.split()[1]
        elif line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            scan_text(line, f"history (commit {commit})", problems, fakes)
    n_commits = history.count("\ncommit ") + history.startswith("commit ")

    # 1b. Working tree: tracked + untracked-but-not-ignored files.
    files = [f for f in git("ls-files", "--cached", "--others", "--exclude-standard").splitlines() if f]
    for f in files:
        path = ROOT / f
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue  # binary file
        scan_text(text, f"working tree ({f})", problems, fakes)

    # 2. Things that must never be tracked.
    tracked = git("ls-files").splitlines()
    for f in tracked:
        if f == ".env" or f.startswith(("logs/", "data/", "bench/.cache/")) or re.search(r"\.db(-wal|-shm)?$", f):
            problems.append(f"tracked file that must stay private: {f}")
    for f in MUST_BE_IGNORED:
        if subprocess.run(["git", "check-ignore", "-q", f], cwd=ROOT).returncode != 0:
            problems.append(f"not git-ignored: {f}")

    print(f"Scanned {n_commits} commits (all branches) and {len(files)} working-tree files.")
    print(f"Fake demo values found (allowed): {', '.join(sorted(fakes)) or 'none'}")
    print("Checked ignored: " + ", ".join(MUST_BE_IGNORED))
    if problems:
        print(f"PROBLEMS ({len(problems)}):")
        for p in sorted(set(problems)):
            print("  - " + p)
        return 1
    print("OK: no real-looking keys; .env, logs/, data/, *.db and bench/.cache are untracked and ignored.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
