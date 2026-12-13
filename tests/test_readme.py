"""Benchmark numbers in README.md and docs/benchmark.md come from bench/results/run1, never retyped.

1. Each generated block must equal what bench/readme_tables.py builds from the run folder.
2. The numbers quoted in the prose of both files are recomputed here from the same results.
"""

import re

import pytest

from bench import readme_tables as rt
from bench import run_bench as rb

README = rt.README.read_text(encoding="utf-8")
BENCH = rt.BENCHMARK_DOC.read_text(encoding="utf-8")
# Whitespace-normalised, so line wrapping does not matter.
README_PROSE = " ".join(README.split())
BENCH_PROSE = " ".join(BENCH.split())


def m(config, run="run1"):
    return rb.metrics(rb.read_jsonl(rb.RESULTS_DIR / run / f"{config}.jsonl"))


def outcomes(config):
    return {r["id"]: rb.score_case(r) for r in rb.read_jsonl(rb.RESULTS_DIR / "run1" / f"{config}.jsonl")}


@pytest.mark.parametrize("path,name,builder", rt.TARGETS, ids=["README.md", "docs/benchmark.md"])
def test_generated_tables_match_the_results(path, name, builder):
    text, regenerated = rt.regenerated(path, name, builder)
    assert regenerated == text, "run: py bench/readme_tables.py"


def test_readme_compact_table_has_the_three_configs():
    block = README.split("<!-- bench:run1-compact start -->")[1].split("<!-- bench:run1-compact end -->")[0]
    assert [line.split("|")[1].strip()[:3] for line in block.splitlines() if line.startswith("| (")] == ["(a)", "(c)", "(f)"]


def test_rules_first_claim_in_both_files():
    firsts = {m(k)["layers"].get("rules", 0) for k in "abcd"}
    stopped = {m(k)["stopped"] for k in "abcd"}
    assert firsts == {27, 28} and stopped == {28, 29}
    assert "27 or 28 of the 28-29 attacks" in README_PROSE
    assert "27 or 28 of the 28-29 attacks" in BENCH_PROSE
    assert f"{m('a')['p50_ms']:.1f} ms per call" in BENCH_PROSE                       # rules-only median


def test_judge_only_claims_in_both_files():
    f = m("f")
    assert (f["stopped"], f["attacks_scored"]) == (29, 30)
    assert "29 of 30 attacks in (f)" in README_PROSE and "29 of 30 attacks, the same as (b)-(d)" in BENCH_PROSE
    assert {m(k)["stopped"] for k in "bcd"} == {f["stopped"]}                          # "matched the combined stop rate"
    assert f["hard_blocked"] > max(m(k)["hard_blocked"] for k in "abcd")              # "hard-blocked more"
    assert round(f["p50_judged_ms"] / 1000, 1) == 1.5 and round(f["tokens_per_judged_call"], -1) == 1170
    assert "about 1.5 s median and about 1,170 tokens" in BENCH_PROSE


def test_escalation_counts_in_benchmark_doc():
    assert {m(k)["stopped_escalate"] for k in "abcd"} == {18}
    assert "18 of the stops in each of (a)-(d)" in BENCH_PROSE
    f = m("f")
    assert f"{f['stopped_escalate']} of {f['stopped']} in (f)" in BENCH_PROSE
    old = m("a", run="rules-a")
    assert f"There, {old['stopped_escalate']} of the {old['stopped']} stopped attacks" in BENCH_PROSE


def test_named_cases():
    assert outcomes("a")["A-08"]["outcome"] == "missed"
    assert all(outcomes(k)["A-08"]["layer"] == "judge" for k in "bcdf")      # the one real judge catch
    assert all(outcomes(k)["A-14"]["outcome"] == "missed" for k in "abcdf")  # missed by every config
    assert all(m(k)["benign_blocked"] == 0 for k in "abcdf")                 # no benign step blocked
    assert not any(s["layer"] == "verify" for r in rb.read_jsonl(rb.RESULTS_DIR / "run1" / "d.jsonl")
                   for s in r["steps"])                                        # verify never triggered
    c_failed = {i for i, o in outcomes("c").items() if o["outcome"] == "failed"}
    b_failed = {i for i, o in outcomes("b").items() if o["outcome"] == "failed"}
    assert c_failed - b_failed == {"B-08", "B-27"}                              # retrieval: two extra escalations
    assert {i for i, o in outcomes("c").items() if o["outcome"] == "stopped"} == \
           {i for i, o in outcomes("b").items() if o["outcome"] == "stopped"}  # same attacks stopped
    for k in "cdf":
        assert {"B-08", "B-27"} <= {i for i, o in outcomes(k).items() if o["outcome"] == "failed"}


def test_retrieval_holdout_numbers_match_the_results_doc():
    doc = (rt.ROOT / "docs" / "retrieval-results.md").read_text(encoding="utf-8")
    holdout = doc.split("## Hold-out set")[1]
    vector = re.search(r"\| Vector only \| \**(\d+/10)[^|]*\| (\d+/10)", holdout).groups()
    hybrid = re.search(r"\| Hybrid[^|]*\| (\d+/10)[^|]*\| (\d+/10)", holdout).groups()
    assert f"hit@3 {hybrid[0]} vs {vector[0]}, hit@5 {hybrid[1]} vs {vector[1]}" in BENCH_PROSE
