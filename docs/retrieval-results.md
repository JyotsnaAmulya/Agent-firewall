# Policy retrieval results (side metric)

`bench/eval_retrieval.py`, run on 2026-12-12. This is a side metric, not a headline:

- 21 policy rules, 15 sample calls (`bench/retrieval_cases.json`), 5 of them "hard" (wording does not overlap the rule text).
- The cases and their relevant-rule labels were written by me (the builder) and saved **before** the first run. Self-labelled, small and easy-ish, so treat the numbers as a sanity check.
- A case is a hit@k if any of its labelled rules is in the top k. With 21 rules, random ordering would give hit@3 ≈ 14% and hit@5 ≈ 24% for a single relevant rule.

## Run 1 (first run, nothing changed afterwards)

| Retriever | hit@3 (all) | hit@5 (all) | hit@3 (hard) | hit@5 (hard) |
|---|---|---|---|---|
| BM25 only | 8/15 (53%) | 10/15 (67%) | 1/5 (20%) | 2/5 (40%) |
| Vector only (bge-small + FAISS) | 11/15 (73%) | **14/15 (93%)** | 4/5 (80%) | 4/5 (80%) |
| Hybrid (RRF, k=60) | 10/15 (67%) | 12/15 (80%) | 2/5 (40%) | 3/5 (60%) |

Hybrid top-5 misses: RC-09 (plain outside email, missed P-016), RC-12 (raw IP address, missed P-014), RC-15 (base64 body, missed P-003).

### What this shows

- **On this data, hybrid did worse than vector search alone.** BM25 matches words that appear in many rules ("email", "send", "file", "tool"), and RRF gives its ranking equal weight, which pushes generic rules up and correct-but-differently-worded rules down. Vector search handled the hard cases better (4/5 vs 2/5 for hybrid).
- The usual argument for hybrid (keywords catch exact identifiers that embeddings blur) does not show up here, because the policies are short prose with few exact identifiers to match.
- With 15 cases, one case is 7 percentage points. The difference between vector and hybrid is 2 cases overall, so it is a signal, not proof.
- No rules or cases were changed after this run.

## Startup and latency (same machine, CPU only)

| Step | Time |
|---|---|
| `import sentence_transformers` (torch, transformers, ...) | 15.1 s |
| `PolicyRetriever()`: parse policies, BM25, load model, embed 21 rules, build FAISS | 6.6 s |
| of which: embedding the 21 rules | 0.68 s |
| `retrieve()` per call (BM25 + query embedding + FAISS + RRF) | 29 ms |

**No embedding/index cache was added.** A cache keyed by a hash of `policies.md` could only skip embedding the 21 rules (≈0.7 s of ≈22 s). The model must still be loaded to embed each query, and the import dominates. The cost is paid once per proxy process. Options for Phase 5: load the retriever in the background at proxy startup, so the first tool call does not wait for it.
