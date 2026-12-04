"""Local embedding model and cross-encoder reranker (loaded once, warmed up, cached).

SPEED changes (why the first search used to take ~60 s):
  * Models were loaded lazily INSIDE the first search, and every load asked huggingface.co whether a newer
    version exists (slow / timing out behind a corporate proxy). Now they load from the local cache first
    (local_files_only=True) and only download when they are really missing.
  * warmup() runs one dummy query at app start, so torch kernels are ready before the analyst searches.
  * Query embeddings are cached (LRU): repeated questions skip the model entirely.
  * The cross-encoder scores all pairs in ONE batch, with a shorter max length (config.RERANKER_MAX_LENGTH).
  * Optional ONNX backend (config.*_BACKEND = "onnx") for another 2-3x on CPU.
"""
from __future__ import annotations

import logging
import threading
from collections import OrderedDict

import numpy as np

from .. import config

log = logging.getLogger(__name__)
_LOAD_LOCK = threading.Lock()


def _set_threads() -> None:
    if config.TORCH_THREADS > 0:
        try:
            import torch
            torch.set_num_threads(config.TORCH_THREADS)
        except Exception:
            pass


def _load(cls, name: str, backend: str, **kwargs):
    """Load from the local Hugging Face cache first (no network); download only if missing.
    If the ONNX backend is requested but unavailable, fall back to torch."""
    _set_threads()
    attempts = []
    if backend in ("onnx", "openvino"):
        attempts.append({"backend": backend})
    attempts.append({})
    last: Exception | None = None
    for extra in attempts:
        for offline in (True, False):
            try:
                return cls(name, local_files_only=offline, **extra, **kwargs)
            except TypeError:
                # very old sentence-transformers without local_files_only / backend
                if extra:
                    break
                return cls(name, **kwargs)
            except Exception as exc:  # not cached yet (offline=True) or backend extras missing
                last = exc
                continue
    raise RuntimeError(f"Could not load {name}: {last}") from last


class _LRU(OrderedDict):
    def __init__(self, size: int) -> None:
        super().__init__()
        self.size = size

    def get_or(self, key, fn):
        if key in self:
            self.move_to_end(key)
            return self[key]
        val = fn()
        self[key] = val
        if len(self) > self.size:
            self.popitem(last=False)
        return val


class Embedder:
    def __init__(self, model_name: str = config.EMBEDDING_MODEL) -> None:
        self.model_name = model_name
        self._model = None
        self._cache = _LRU(max(config.SEARCH_CACHE_SIZE, 1))

    @property
    def model(self):
        if self._model is None:
            with _LOAD_LOCK:
                if self._model is None:
                    from sentence_transformers import SentenceTransformer
                    self._model = _load(SentenceTransformer, self.model_name, config.EMBEDDER_BACKEND)
        return self._model

    def embed_documents(self, texts: list[str], show_progress: bool = False) -> np.ndarray:
        vecs = self.model.encode(texts, batch_size=32, normalize_embeddings=True,
                                 show_progress_bar=show_progress, convert_to_numpy=True)
        return vecs.astype("float32")

    def embed_query(self, question: str) -> np.ndarray:
        q = question.strip()

        def run():
            vec = self.model.encode([config.QUERY_INSTRUCTION + q], normalize_embeddings=True,
                                    convert_to_numpy=True, show_progress_bar=False)
            return vec[0].astype("float32")

        return self._cache.get_or(q, run)

    def warmup(self) -> None:
        self.embed_query("warm up the embedding model")
        self._cache.clear()


class Reranker:
    """Cross-encoder: reads question and chunk together, so it judges real relevance, not just topic overlap."""

    def __init__(self, model_name: str = config.RERANKER_MODEL) -> None:
        self.model_name = model_name
        self._model = None
        self._cache = _LRU(4096)            # (question, chunk text) -> probability

    @property
    def model(self):
        if self._model is None:
            with _LOAD_LOCK:
                if self._model is None:
                    from sentence_transformers import CrossEncoder
                    self._model = _load(CrossEncoder, self.model_name, config.RERANKER_BACKEND,
                                        max_length=config.RERANKER_MAX_LENGTH)
        return self._model

    def _predict(self, pairs: list[tuple[str, str]]) -> np.ndarray:
        import torch
        identity = torch.nn.Identity()
        # SPEED: sort pairs by length so each small batch is padded only to similar lengths
        order = sorted(range(len(pairs)), key=lambda i: len(pairs[i][1]))
        sorted_pairs = [pairs[i] for i in order]
        kw = dict(batch_size=config.RERANKER_BATCH_SIZE, convert_to_numpy=True, show_progress_bar=False)
        with torch.inference_mode():
            try:                                     # sentence-transformers >= 4
                logits = self.model.predict(sorted_pairs, activation_fn=identity, **kw)
            except TypeError:                        # sentence-transformers 3.x
                logits = self.model.predict(sorted_pairs, activation_fct=identity, **kw)
        probs_sorted = (1.0 / (1.0 + np.exp(-np.asarray(logits, dtype="float32")))).reshape(-1)
        probs = np.empty_like(probs_sorted)
        probs[order] = probs_sorted
        return probs

    def score(self, question: str, texts: list[str]) -> np.ndarray:
        """Relevance probability in [0, 1] for every text (cached per (question, text))."""
        if not texts:
            return np.zeros(0, dtype="float32")
        out = np.zeros(len(texts), dtype="float32")
        todo = [i for i, t in enumerate(texts) if (question, t) not in self._cache]
        if todo:
            probs = self._predict([(question, texts[i]) for i in todo])
            for i, p in zip(todo, probs):
                self._cache.get_or((question, texts[i]), lambda p=p: float(p))
        for i, t in enumerate(texts):
            out[i] = self._cache.get_or((question, t), lambda: 0.0)
        return out

    def warmup(self) -> None:
        self._predict([("warm up", "warm up the cross-encoder " * 20)] * 4)
