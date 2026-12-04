"""Hybrid retrieval.

For every question:
  1. Semantic search   - cosine similarity between the question embedding and EVERY chunk embedding
  2. Keyword search    - BM25 over a security-aware tokenizer (keeps T1003.001, CASE-7731, IPs intact)
  3. Exact identifiers - chunks that literally contain an ID from the question (CASE-, ALT-, PB-, T1xxx, IPs ...)
  4. Fusion            - Reciprocal Rank Fusion of the three ranked lists, with at most a few chunks per
                         group (so 100 near-identical alert rows cannot crowd everything else out) and the
                         group's summary chunk pulled in whenever its children match
  5. Reranking         - a cross-encoder reads (question, chunk) pairs and scores true relevance
  6. Adaptive cut-off  - no fixed Top-K: keep only chunks that are relevant and close to the best one

NEW (speed): step 1 is now answered by ChromaDB (HNSW index, ~1-3 ms) instead of a full scan, models are
warmed up at start-up, repeated questions come from an LRU cache, and SearchResult.timings reports how many
milliseconds every stage took.

NEW: tokenizing, stop-words and stemming now come from NLTK (rag/nlp.py), and every candidate also gets an
NLTK TF-IDF cosine similarity (Hit.nltk_cosine) and its TOKEN SIZE in NLTK tokens (Hit.tokens). Both are shown
in the UI; they do not change the ranking.
"""
from __future__ import annotations

import math
import re
import threading
import time
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field, replace

import numpy as np

from .. import config
from .chunker import Chunk
from .models import Embedder, Reranker
from .nlp import TfidfSpace, count_tokens, tokenize as nlp_tokenize

# --------------------------------------------------------------- tokenizer
# NLTK tokenizer + stop-words + Porter stemmer (see rag/nlp.py). Security IDs stay intact.
# `tokenize` is re-exported because app.py uses it for highlighting.
tokenize = nlp_tokenize


# -------------------------------------------------------------------- BM25
class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.n = len(docs)
        self.k1, self.b = k1, b
        self.doc_len = np.array([len(d) for d in docs], dtype="float32")
        self.avg_len = float(self.doc_len.mean()) if self.n else 1.0
        postings: dict[str, list[tuple[int, int]]] = defaultdict(list)
        for i, toks in enumerate(docs):
            for term, tf in Counter(toks).items():
                postings[term].append((i, tf))
        self.postings = {
            t: (np.array([d for d, _ in p]), np.array([tf for _, tf in p], dtype="float32"))
            for t, p in postings.items()
        }
        self.idf = {t: math.log(1 + (self.n - len(p[0]) + 0.5) / (len(p[0]) + 0.5)) for t, p in self.postings.items()}

    def scores(self, query_tokens: list[str]) -> np.ndarray:
        s = np.zeros(self.n, dtype="float32")
        for term in set(query_tokens):
            if term not in self.postings:
                continue
            docs, tf = self.postings[term]
            norm = self.k1 * (1 - self.b + self.b * self.doc_len[docs] / self.avg_len)
            s[docs] += self.idf[term] * tf * (self.k1 + 1) / (tf + norm)
        return s


# ------------------------------------------------------------- identifiers
_ID_PATTERNS = [
    r"\b[A-Z]{1,8}(?:-[A-Z0-9]+)*-\d+[A-Z0-9]*(?:-[A-Z0-9]+)*\b",  # CASE-7731, ALT-000123, PB-005, WS-HR-114, TTX-2026-Q3
    r"\bT\d{4}(?:\.\d{3})?\b",                                       # MITRE technique
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",                                  # IPv4
    r"\bKB\d{3,}\b", r"\bL\d{4}\b",                                  # patch KB, log line id
]


def extract_identifiers(question: str) -> list[str]:
    found: list[str] = []
    for pat in _ID_PATTERNS:
        for m in re.findall(pat, question, flags=re.I):
            tok = m.upper()
            if tok not in found and not any(tok in f for f in found):
                found.append(tok)
    return found


# ------------------------------------------------------------------ results
@dataclass
class Hit:
    chunk: Chunk
    cosine: float          # semantic similarity, -1..1 (normalised embeddings)
    bm25: float            # raw keyword score
    rrf: float             # fused rank score
    rerank: float | None   # cross-encoder relevance probability 0..1
    score: float           # final score used for ordering, 0..1
    dense_rank: int | None
    bm25_rank: int | None
    exact_match: bool
    relevant: bool = False
    nltk_cosine: float = 0.0   # NEW: TF-IDF cosine similarity (NLTK), 0..1, display only
    tokens: int = 0            # NEW: TOKEN SIZE of the chunk in NLTK tokens


@dataclass
class SearchResult:
    question: str
    hits: list[Hit]                    # relevant chunks, best first (adaptive count)
    candidates: list[Hit]              # every candidate that was scored, best first
    identifiers: list[str]
    used_reranker: bool
    seconds: float
    notes: list[str] = field(default_factory=list)
    timings: dict[str, float] = field(default_factory=dict)   # NEW: milliseconds per stage
    cached: bool = False                                       # NEW: served from the search cache


# --------------------------------------------------------------- retriever
class HybridRetriever:
    def __init__(self, chunks: list[Chunk], vectors: np.ndarray, collection=None,
                 embedder: Embedder | None = None, reranker: Reranker | None = None,
                 doc_tokens: list[list[str]] | None = None) -> None:
        if len(chunks) != len(vectors):
            raise ValueError("Index is inconsistent: rebuild it with python ingest.py")
        self.chunks = chunks
        self.vectors = vectors                  # loaded from ChromaDB; used for exact cosine of pool members
        self.collection = collection            # ChromaDB collection (dense candidate search)
        self.embedder = embedder or Embedder()
        self.reranker = reranker if reranker is not None else (Reranker() if config.USE_RERANKER else None)
        self._doc_tokens = doc_tokens or [tokenize(c.text) for c in chunks]   # NLTK tokens (pre-computed at ingest)
        self.bm25 = BM25(self._doc_tokens)
        self.tfidf = TfidfSpace(self._doc_tokens)                      # NEW: NLTK TF-IDF space for similarity scores
        self._lower = [c.text.lower() for c in chunks]
        self._group = [(c.source, c.meta["group"]) if c.meta.get("group") else None for c in chunks]
        self._parent_of = {self._group[i]: i for i, c in enumerate(chunks) if c.meta.get("parent") and self._group[i]}
        self._cache: OrderedDict = OrderedDict()
        self._lock = threading.Lock()

    def warmup(self) -> None:
        """Load and warm both models once (app start), so the first real search is fast too."""
        self.embedder.warmup()
        if self.reranker is not None:
            try:
                self.reranker.warmup()
            except Exception:
                self.reranker = None
        if self.collection is not None:
            self.collection.query(query_embeddings=[self.vectors[0].tolist()], n_results=1, include=[])
        self._cache.clear()

    # --------------------------------------------------------------- stages
    def semantic_scores(self, question: str) -> np.ndarray:
        """Cosine similarity of the question with every chunk (vectors are unit length -> dot product)."""
        return self.vectors @ self.embedder.embed_query(question)

    def dense_search(self, qvec: np.ndarray, k: int) -> list[int]:
        """Top-k chunk positions by cosine similarity, answered by ChromaDB's HNSW index."""
        if self.collection is None:
            return [int(i) for i in np.argsort(-(self.vectors @ qvec))[:k]]
        res = self.collection.query(query_embeddings=[qvec.tolist()], n_results=k, include=[])
        return [int(i[1:]) for i in res["ids"][0]]          # ids are "c000123" -> position 123

    def exact_matches(self, identifiers: list[str]) -> list[int]:
        hits = []
        for tok in identifiers:
            pat = re.compile(r"(?<![\w-])" + re.escape(tok.lower()) + r"(?![\w-])")
            hits.extend(i for i, t in enumerate(self._lower) if tok.lower() in t and pat.search(t))
        return list(dict.fromkeys(hits))

    def candidate_pool(self, rrf: dict[int, float]) -> list[int]:
        """Best fused chunks, diversified per group, plus the summary chunk of every group that matched."""
        pool: list[int] = []
        per_group: Counter = Counter()
        for i in sorted(rrf, key=rrf.get, reverse=True):
            g = self._group[i]
            if g is not None and not self.chunks[i].meta.get("parent"):
                if per_group[g] >= config.MAX_PER_GROUP:
                    continue
                per_group[g] += 1
            pool.append(i)
            if len(pool) >= config.RERANK_POOL:
                break
        for i in list(pool):
            parent = self._parent_of.get(self._group[i])
            if parent is not None and parent not in pool:
                rrf[parent] = max(rrf.get(parent, 0.0), 0.9 * rrf[i])
                pool.append(parent)
        return pool

    def _rerank(self, question: str, idx: list[int], notes: list[str]) -> np.ndarray | None:
        if self.reranker is None:
            return None
        try:
            return self.reranker.score(question, [self.chunks[i].text for i in idx])
        except Exception as exc:  # model missing / offline: degrade gracefully to fusion scores
            notes.append(f"Reranker unavailable ({exc.__class__.__name__}); ranking by fused scores only.")
            self.reranker = None
            return None

    # --------------------------------------------------------------- search
    def search(self, question: str, max_results: int = config.MAX_RESULTS, filters=None, extra_queries=()) -> SearchResult:
        question = (question or "").strip()
        if not question:
            raise ValueError("Please enter a question.")
        key = (question.lower(), max_results)
        with self._lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
        if hit is not None:                                   # repeated question: answer from memory
            t = time.perf_counter()
            res = replace(hit, notes=list(hit.notes), cached=True)
            res.timings = {"total": (time.perf_counter() - t) * 1000}
            res.seconds = res.timings["total"] / 1000
            return res
        res = self._search(question, max_results)
        with self._lock:
            self._cache[key] = res
            if len(self._cache) > config.SEARCH_CACHE_SIZE:
                self._cache.popitem(last=False)
        return replace(res, notes=list(res.notes))

    def _search(self, question: str, max_results: int) -> SearchResult:
        t0 = time.perf_counter()
        ms: dict[str, float] = {}
        notes: list[str] = []
        n_cand = min(config.CANDIDATES_PER_RETRIEVER, len(self.chunks))

        t = time.perf_counter()
        qvec = self.embedder.embed_query(question)
        ms["embed"] = (time.perf_counter() - t) * 1000

        t = time.perf_counter()
        dense_order = self.dense_search(qvec, n_cand)                      # ChromaDB
        ms["vector_db"] = (time.perf_counter() - t) * 1000

        t = time.perf_counter()
        bm25 = self.bm25.scores(tokenize(question))
        identifiers = extract_identifiers(question)
        exact = self.exact_matches(identifiers)
        bm25_order = [int(i) for i in np.argpartition(-bm25, n_cand - 1)[:n_cand]] if n_cand < len(bm25) \
            else list(range(len(bm25)))
        bm25_order = [i for i in sorted(bm25_order, key=lambda i: -bm25[i]) if bm25[i] > 0]
        ms["keyword"] = (time.perf_counter() - t) * 1000

        # exact cosine only for the chunks that can still matter (not for every chunk)
        t = time.perf_counter()
        need = list(dict.fromkeys([*dense_order, *bm25_order, *exact]))
        cos_vals = self.vectors[need] @ qvec
        cos_map = dict(zip(need, cos_vals.tolist()))
        cosine = _LazyCosine(cos_map, self.vectors, qvec)
        exact_order = sorted(exact, key=lambda i: -cosine[i])[:n_cand]
        dense_rank = {int(i): r for r, i in enumerate(dense_order, start=1)}
        bm25_rank = {int(i): r for r, i in enumerate(bm25_order, start=1)}

        rrf: dict[int, float] = defaultdict(float)
        for ranked in (dense_order, bm25_order, exact_order):
            for r, i in enumerate(ranked, start=1):
                rrf[int(i)] += 1.0 / (config.RRF_K + r)

        pool = self.candidate_pool(rrf)
        top_rrf = max((rrf[i] for i in pool), default=1.0)
        ms["fusion"] = (time.perf_counter() - t) * 1000

        t = time.perf_counter()
        probs = self._rerank(question, pool, notes)
        ms["rerank"] = (time.perf_counter() - t) * 1000
        t = time.perf_counter()

        candidates: list[Hit] = []
        exact_set = set(exact)
        q_tokens = tokenize(question)
        for j, i in enumerate(pool):
            fused = rrf[i] / top_rrf
            if probs is not None:
                score = 0.8 * float(probs[j]) + 0.2 * fused
            else:
                score = 0.6 * fused + 0.4 * max(float(cosine[i]), 0.0)
            candidates.append(Hit(
                chunk=self.chunks[i], cosine=float(cosine[i]), bm25=float(bm25[i]), rrf=float(rrf[i]),
                rerank=None if probs is None else float(probs[j]), score=score,
                dense_rank=dense_rank.get(i), bm25_rank=bm25_rank.get(i), exact_match=i in exact_set,
                nltk_cosine=self.tfidf.similarity(q_tokens, self._doc_tokens[i]),
                tokens=self.chunks[i].meta.get("tokens") or count_tokens(self.chunks[i].text),
            ))
        candidates.sort(key=lambda h: h.score, reverse=True)

        # Adaptive cut-off instead of a fixed Top-K.
        if candidates:
            best = candidates[0].score
            for h in candidates:
                absolute = (h.rerank >= config.MIN_RELEVANCE) if h.rerank is not None else (h.cosine >= 0.5)
                h.relevant = absolute and h.score >= config.RELATIVE_CUTOFF * best
        hits = [h for h in candidates if h.relevant][:max_results]
        chosen = {id(h) for h in hits}
        for h in candidates:
            h.relevant = id(h) in chosen
        if not hits:
            notes.append("No chunk passed the relevance threshold; the closest candidates are listed below.")

        ms["scoring"] = (time.perf_counter() - t) * 1000
        ms["total"] = (time.perf_counter() - t0) * 1000
        return SearchResult(question, hits, candidates, identifiers, probs is not None,
                            ms["total"] / 1000, notes, ms)


class _LazyCosine:
    """cosine[i] for any chunk: pre-computed for candidates, computed on demand for the rest (e.g. parents)."""

    def __init__(self, known: dict[int, float], vectors: np.ndarray, qvec: np.ndarray) -> None:
        self.known, self.vectors, self.qvec = known, vectors, qvec

    def __getitem__(self, i) -> float:
        i = int(i)
        if i not in self.known:
            self.known[i] = float(self.vectors[i] @ self.qvec)
        return self.known[i]
@dataclass(frozen=True)
class SearchFilters:
    allowed_sources: tuple | None = None
    severities: tuple = ()
    date_from: str | None = None
    date_to: str | None = None
