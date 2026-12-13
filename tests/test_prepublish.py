"""The pre-publish scanner flags real-looking keys and allows only the deliberate FAKE demo values.
Key-shaped strings are built at runtime so this file itself never contains one."""

import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "prepublish_check", Path(__file__).resolve().parents[1] / "scripts" / "prepublish_check.py")
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)


def scan(text):
    problems, fakes = [], set()
    pc.scan_text(text, "t", problems, fakes)
    return problems, fakes


def test_real_looking_keys_are_flagged_without_showing_the_value():
    groq_like = "gsk_" + "Ab3" * 10
    google_like = "AIza" + "Xy9_" * 9
    aws_like = "AKIA" + "Q7" * 8
    for value in (groq_like, google_like, aws_like):
        problems, _ = scan(f"key = {value}")
        assert problems and value not in problems[0]


def test_fake_demo_values_are_allowed():
    problems, fakes = scan("AKIAFAKEFAKEFAKE1234 and sk_live_FAKE_DEMO_TOKEN_0123456789abcdef")
    assert problems == [] and fakes == {"aws_access_key", "stripe_style_token"}
