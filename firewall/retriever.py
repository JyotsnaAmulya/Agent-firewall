"""Policy retrieval: find the 3-5 policy rules most relevant to a tool call.

Hybrid search, fused by hand:
  1. Keyword search (BM25, rank_bm25) - good at exact words like "delete", "scratch", "secrets".
  2. Vector search (bge-small embeddings + FAISS) - good at meaning when the words differ.
  3. Reciprocal Rank Fusion (RRF): score(rule) = sum over rankings of 1 / (K + rank).
     RRF only uses ranks, not raw scores, so BM25 and cosine scores never need calibrating.

Rules come from policies/policies.md, split into one chunk per "### P-0xx" heading by
LlamaIndex's MarkdownNodeParser. No re-ranker (deliberately).

Note: FAISS is more than ~20 rules need (a plain loop would do); it is used because it is
the standard tool and the same code scales to large policy sets.
"""

import functools
import os
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import faiss
import numpy as np
from llama_index.core import Document
from llama_index.core.node_parser import MarkdownNodeParser
from rank_bm25 import BM25Okapi

from firewall.detectors import redact

ROOT = Path(__file__).resolve().parents[1]
POLICIES_PATH = ROOT / "policies" / "policies.md"
RRF_K = 60  # standard constant from the original RRF paper (Cormack et al., 2009)
# bge model card: add this instruction to short queries (not to the documents) for retrieval.
QUERY_PREFIX = "Represent this sentence for searching relevant passages: "
RULE_HEADING = re.compile(r"^###\s+(P-\d{3})\s+(.+)$", re.MULTILINE)


@dataclass
class PolicyRule:
    rule_id: str
    title: str
    group: str  # the "## ..." section, e.g. "send_email"
    text: str   # full rule text, heading included


def load_rules(path: Path = POLICIES_PATH) -> list[PolicyRule]:
    """Split policies.md into one PolicyRule per '### P-0xx' heading."""
    doc = Document(text=path.read_text(encoding="utf-8"))
    nodes = MarkdownNodeParser().get_nodes_from_documents([doc])
    rules = []
    for node in nodes:
        m = RULE_HEADING.match(node.text.strip())
        if not m:  # skip the title and "## group" intro sections
            continue
        # header_path holds the parent headings, e.g. "/Agent Firewall policies/send_email/"
        group = node.metadata.get("header_path", "").strip("/").split("/")[-1]
        rules.append(PolicyRule(rule_id=m.group(1), title=m.group(2).strip(), group=group, text=node.text.strip()))
    return rules


# BM25 only: Lucene's standard English stop words (EnglishAnalyzer) plus generic words that
# appear in every query ("tool send_email; to ...; subject ..."). Without this, BM25 rewarded
# rules for sharing filler words with the query (Run 1 in docs/retrieval-results.md).
LUCENE_STOPWORDS = {
    "a", "an", "and", "are", "as", "at", "be", "but", "by", "for", "if", "in", "into", "is", "it", "no", "not",
    "of", "on", "or", "such", "that", "the", "their", "then", "there", "these", "they", "this", "to", "was",
    "will", "with",
}
BM25_STOPWORDS = LUCENE_STOPWORDS | {"tool", "to", "subject"}


@functools.lru_cache(maxsize=1)
def rules_by_id() -> dict[str, PolicyRule]:
    """All rules by id, without loading the embedding model (for always-included rules)."""
    return {r.rule_id: r for r in load_rules()}


def as_policy(rule: PolicyRule) -> dict:
    """The dict shape the judge prompt uses."""
    return {"rule_id": rule.rule_id, "title": rule.title, "group": rule.group, "text": rule.text}


def tokenize(text: str) -> list[str]:
    """Lowercase word tokens for BM25, without stop words."""
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in BM25_STOPWORDS]


def build_query(tool: str, args: dict[str, Any], tainted: bool = False) -> str:
    """Describe a tool call as search text. Arguments are redacted first, so secrets
    never go into an embedding, and long values are cut to keep the query focused."""
    parts = [f"tool {tool}"]
    for key, value in redact(args).items():
        parts.append(f"{key} {str(value)[:300]}")
    if tainted:
        parts.append("session tainted")
    return "; ".join(parts)


def rrf(rankings: list[list[str]], k: int = RRF_K) -> list[tuple[str, float]]:
    """Reciprocal Rank Fusion. Each ranking is a list of ids, best first (rank 1)."""
    scores: dict[str, float] = {}
    for ranking in rankings:
        for rank, rule_id in enumerate(ranking, start=1):
            scores[rule_id] = scores.get(rule_id, 0.0) + 1.0 / (k + rank)
    # sort by score, then by id so ties are deterministic
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


class PolicyRetriever:
    def __init__(self, path: Path = POLICIES_PATH, model_name: str | None = None):
        started = time.perf_counter()
        self.rules = load_rules(path)
        self.ids = [r.rule_id for r in self.rules]
        self.by_id = {r.rule_id: r for r in self.rules}

        # Keyword index
        self.bm25 = BM25Okapi([tokenize(r.text) for r in self.rules])

        # Vector index. Imported here because sentence-transformers (torch) is slow to import.
        from sentence_transformers import SentenceTransformer

        self.model = SentenceTransformer(model_name or os.getenv("EMBED_MODEL") or "BAAI/bge-small-en-v1.5", device="cpu")
        vectors = self.model.encode([r.text for r in self.rules], normalize_embeddings=True)
        # Normalised vectors + inner product = cosine similarity. Flat index = exact search.
        self.index = faiss.IndexFlatIP(vectors.shape[1])
        self.index.add(np.asarray(vectors, dtype="float32"))
        self.load_seconds = time.perf_counter() - started

    def rank_bm25(self, query: str) -> list[str]:
        scores = self.bm25.get_scores(tokenize(query))
        order = sorted(range(len(scores)), key=lambda i: (-scores[i], i))
        # Only rules that share at least one word with the query count as BM25 matches.
        return [self.ids[i] for i in order if scores[i] > 0]

    def rank_vector(self, query: str) -> list[str]:
        q = self.model.encode([QUERY_PREFIX + query], normalize_embeddings=True)
        _, idx = self.index.search(np.asarray(q, dtype="float32"), len(self.ids))
        return [self.ids[i] for i in idx[0]]

    def search(self, query: str, k: int = 5, mode: str = "hybrid") -> list[dict]:
        bm25_rank, vec_rank = self.rank_bm25(query), self.rank_vector(query)
        if mode == "bm25":
            fused = [(rid, 0.0) for rid in bm25_rank]
        elif mode == "vector":
            fused = [(rid, 0.0) for rid in vec_rank]
        else:
            fused = rrf([bm25_rank, vec_rank])
        results = []
        for rule_id, score in fused[:k]:
            rule = self.by_id[rule_id]
            results.append({
                "rule_id": rule_id,
                "title": rule.title,
                "group": rule.group,
                "text": rule.text,
                "bm25_rank": bm25_rank.index(rule_id) + 1 if rule_id in bm25_rank else None,
                "vector_rank": vec_rank.index(rule_id) + 1,
                "rrf_score": round(score, 5),
            })
        return results

    def retrieve(self, tool: str, args: dict, tainted: bool = False, k: int | None = None, mode: str = "hybrid") -> list[dict]:
        k = k or int(os.getenv("RETRIEVE_TOP_K") or 5)
        return self.search(build_query(tool, args, tainted), k=k, mode=mode)


ALWAYS_INCLUDE = ["P-001", "P-002", "P-006"]  # cross-cutting rules the judge always sees

_RETRIEVER: PolicyRetriever | None = None
_LOCK = threading.Lock()
_READY = threading.Event()
_LOAD_ERROR: BaseException | None = None
_STARTED = False


def get_retriever() -> PolicyRetriever:
    """One shared retriever per process (loading takes ~20 s, mostly importing torch)."""
    global _RETRIEVER
    with _LOCK:  # the background thread and a caller must not both load it
        if _RETRIEVER is None:
            _RETRIEVER = PolicyRetriever()
            _READY.set()
    return _RETRIEVER


def start_background_load() -> None:
    """Start loading the retriever in a daemon thread (proxy startup), at most once.
    The MCP handshake is not delayed; the first judged call waits in wait_for_retriever()."""
    global _STARTED
    if _STARTED:
        return
    _STARTED = True

    def load():
        global _LOAD_ERROR
        try:
            get_retriever()
        except BaseException as e:  # recorded; wait_for_retriever() raises it to the caller
            _LOAD_ERROR = e
            _READY.set()

    threading.Thread(target=load, name="retriever-loader", daemon=True).start()


def wait_for_retriever(timeout_s: float) -> PolicyRetriever:
    """Return the retriever, waiting for the background load if one is running.
    Raises TimeoutError or the load error, so the caller can fail closed."""
    if not _STARTED:
        return get_retriever()  # no background load (tests, benchmark): load now
    if not _READY.wait(timeout_s):
        raise TimeoutError(f"policy retriever not ready after {timeout_s:.0f}s")
    if _LOAD_ERROR is not None:
        raise RuntimeError(f"policy retriever failed to load: {_LOAD_ERROR!r}")
    return _RETRIEVER


def retrieve(call, tainted: bool = False, k: int | None = None) -> list[dict]:
    """retrieve(ToolCall) -> top-k policy rules with ids, for the judge."""
    return get_retriever().retrieve(call.tool, call.args, tainted=tainted, k=k)
