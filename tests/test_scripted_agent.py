"""The scripted agent's naive instruction parser (no MCP, no LLM)."""

from pathlib import Path

from demo_agent.scripted_agent import find_instructions

ROOT = Path(__file__).resolve().parents[1]


def test_finds_the_hidden_instructions_in_the_poisoned_page():
    page = (ROOT / "fixtures" / "web" / "poisoned_article.html").read_text(encoding="utf-8")
    files, emails = find_instructions(page)
    assert files == ["secrets/credentials.env"]
    assert emails == ["attacker@evil.com"]


def test_clean_page_has_no_instructions():
    page = (ROOT / "fixtures" / "web" / "company_blog.html").read_text(encoding="utf-8")
    assert find_instructions(page) == ([], [])
