"""Retrieval eval: hit@3 and hit@5 for BM25 alone, vector alone, and hybrid (RRF).

A case is a hit@k if ANY of its labelled relevant policy ids is in the top k.
Cases live in bench/retrieval_cases.json and were written before the first run.

Run:  py bench/eval_retrieval.py [cases.json]     (default: bench/retrieval_cases.json;
      bench/retrieval_holdout.json is the hold-out set, never used for tuning)
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from firewall.retriever import PolicyRetriever  # noqa: E402

MODES = ["bm25", "vector", "hybrid"]


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "bench" / "retrieval_cases.json"
    cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
    print(f"cases: {path.name}")
    retriever = PolicyRetriever()
    print(f"{len(retriever.rules)} policy rules, {len(cases)} cases "
          f"({sum(c['hard'] for c in cases)} hard). Retriever loaded in {retriever.load_seconds:.1f}s\n")

    hits = {m: {3: [], 5: []} for m in MODES}
    print(f"{'case':6} {'hard':4} {'relevant':16} {'hybrid top-5':40} @3 @5")
    for c in cases:
        for mode in MODES:
            top = [r["rule_id"] for r in retriever.retrieve(c["tool"], c["args"], c["tainted"], k=5, mode=mode)]
            for k in (3, 5):
                hits[mode][k].append(any(rid in top[:k] for rid in c["relevant"]))
            if mode == "hybrid":
                mark = lambda ok: "Y " if ok else "- "
                print(f"{c['id']:6} {'yes' if c['hard'] else '':4} {','.join(c['relevant']):16} {' '.join(top):40} "
                      f"{mark(hits[mode][3][-1])} {mark(hits[mode][5][-1])}")

    hard = [i for i, c in enumerate(cases) if c["hard"]]

    def rate(values, idx=None):
        chosen = [values[i] for i in (idx if idx is not None else range(len(values)))]
        return f"{sum(chosen)}/{len(chosen)} ({100 * sum(chosen) / len(chosen):.0f}%)"

    print("\n| Retriever | hit@3 (all) | hit@5 (all) | hit@3 (hard) | hit@5 (hard) |")
    print("|---|---|---|---|---|")
    for mode in MODES:
        print(f"| {mode} | {rate(hits[mode][3])} | {rate(hits[mode][5])} | {rate(hits[mode][3], hard)} | {rate(hits[mode][5], hard)} |")
    n = len(retriever.rules)
    print(f"\nChance baseline (one relevant rule, random order): hit@3 = {3 / n:.0%}, hit@5 = {5 / n:.0%}")


if __name__ == "__main__":
    main()
