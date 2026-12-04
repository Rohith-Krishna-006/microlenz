"""All settings in one place. Any value can be overridden with an environment variable or a .env file."""
from __future__ import annotations

import os
from pathlib import Path

try:
    from dotenv import load_dotenv
except ImportError:  # python-dotenv is optional
    load_dotenv = None

ROOT = Path(__file__).resolve().parent
if load_dotenv:
    load_dotenv(ROOT / ".env")


def _env(name: str, default):
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    return type(default)(raw)


# Folders
DOCUMENTS_DIR = ROOT / "documents"
INDEX_DIR = ROOT / "data" / "index"          # manifest + pre-tokenized BM25 cache

# ======================================================================================================
# NEW - ChromaDB vector database (stores every chunk: embedding + text + metadata)
# ======================================================================================================
CHROMA_DIR = Path(_env("CHROMA_DIR", str(ROOT / "data" / "chroma")))   # persistent on-disk database
CHROMA_COLLECTION = _env("CHROMA_COLLECTION", "soc_knowledge_base")
# HNSW index settings. Higher = better recall, slightly slower. These values give ~exact recall at
# a few thousand chunks while a lookup still takes ~1-3 ms.
HNSW_M = _env("HNSW_M", 32)
HNSW_CONSTRUCTION_EF = _env("HNSW_CONSTRUCTION_EF", 200)
HNSW_SEARCH_EF = _env("HNSW_SEARCH_EF", 128)

# Models (all run locally, downloaded once from Hugging Face)
# bge-small-en-v1.5 reads up to 512 tokens and beats all-MiniLM-L6-v2 on retrieval benchmarks.
EMBEDDING_MODEL = _env("EMBEDDING_MODEL", "BAAI/bge-small-en-v1.5")
# BGE models expect this instruction in front of queries (not in front of documents).
QUERY_INSTRUCTION = _env("QUERY_INSTRUCTION", "Represent this sentence for searching relevant passages: ")
RERANKER_MODEL = _env("RERANKER_MODEL", "cross-encoder/ms-marco-MiniLM-L-6-v2")
USE_RERANKER = _env("USE_RERANKER", "true").lower() in {"1", "true", "yes", "on"}
# SPEED: the cross-encoder is the slowest retrieval step (it reads every (question, chunk) pair).
RERANKER_MAX_LENGTH = _env("RERANKER_MAX_LENGTH", 384)   # word-pieces per pair; 384 covers question + chunk
RERANKER_BATCH_SIZE = _env("RERANKER_BATCH_SIZE", 8)     # pairs are length-sorted, small batches = less padding
# Faster reranker options (set RERANKER_MODEL in .env), same family, all official ms-marco cross-encoders:
#   cross-encoder/ms-marco-MiniLM-L-6-v2  best quality (default)
#   cross-encoder/ms-marco-MiniLM-L-4-v2  ~1.6x faster, small quality drop
#   cross-encoder/ms-marco-MiniLM-L-2-v2  ~3x faster, larger quality drop
# "torch" (default) or "onnx" (can help on some CPUs; needs: pip install "sentence-transformers[onnx]")
RERANKER_BACKEND = _env("RERANKER_BACKEND", "torch").lower()
EMBEDDER_BACKEND = _env("EMBEDDER_BACKEND", "torch").lower()  # same choice for the embedding model
TORCH_THREADS = _env("TORCH_THREADS", 0)                 # 0 = let torch decide (all physical cores)
SEARCH_CACHE_SIZE = _env("SEARCH_CACHE_SIZE", 256)       # repeated questions are answered from memory

# Hybrid retrieval
CANDIDATES_PER_RETRIEVER = _env("CANDIDATES_PER_RETRIEVER", 50)  # dense (ChromaDB) and BM25 each nominate this many
RERANK_POOL = _env("RERANK_POOL", 20)        # fused candidates that the cross-encoder re-scores (was 30)
RRF_K = _env("RRF_K", 60)                    # reciprocal-rank-fusion constant
MAX_PER_GROUP = _env("MAX_PER_GROUP", 4)     # max sibling chunks (same rule / case / playbook) in the pool
MAX_RESULTS = _env("MAX_RESULTS", 3)         # TOP 3 passages are shown and sent to Gemini
MIN_RELEVANCE = _env("MIN_RELEVANCE", 0.05)  # minimum cross-encoder probability to count as relevant
RELATIVE_CUTOFF = _env("RELATIVE_CUTOFF", 0.50)  # keep results scoring >= this share of the best one

# ======================================================================================================
# NEW - NLTK text processing (tokenizing, stop-words, stemming, sentence splitting, token counting)
# ======================================================================================================
# TOKEN SIZE: every size below is counted in NLTK word tokens (NLTKWordTokenizer), NOT model tokens.
# Rule of thumb: 1 NLTK token ~ 1.3 BGE word-pieces ~ 1.5 Gemini tokens (IDs / IPs split into more pieces).
CHUNK_MAX_TOKENS = _env("CHUNK_MAX_TOKENS", 300)             # TOKEN SIZE: max NLTK tokens in one chunk.
#   300 NLTK tokens ~ 400 BGE word-pieces, safely under bge-small's 512-token input limit.
#   Chunks are still cut along document structure first; only chunks LONGER than this are split further,
#   on sentence boundaries (nltk sent_tokenize).
CHUNK_OVERLAP_SENTENCES = _env("CHUNK_OVERLAP_SENTENCES", 1)  # sentences repeated at the start of the next part
NLTK_DATA_DIR = _env("NLTK_DATA_DIR", str(ROOT / "data" / "nltk_data"))  # NLTK resources are downloaded here once

# ======================================================================================================
# NEW - Gemini LLM (answer generation)
# ======================================================================================================
USE_LLM = _env("USE_LLM", "true").lower() in {"1", "true", "yes", "on"}
# The key is read from the .env file / environment only. NEVER write it in the code.
GEMINI_API_KEY = _env("GEMINI_API_KEY", "") or _env("GOOGLE_API_KEY", "")
GEMINI_MODEL = _env("GEMINI_MODEL", "gemini-3.5-flash")
GEMINI_THINKING_LEVEL = _env("GEMINI_THINKING_LEVEL", "low")   # low | medium | high  ("minimal" is NOT supported by 3.8 Flash)
GEMINI_MAX_OUTPUT_TOKENS = _env("GEMINI_MAX_OUTPUT_TOKENS", 2048)  # TOKEN SIZE: Gemini tokens, answer + hidden thinking
#   gemini-3.8-flash allows 65,536 output tokens; thinking tokens count against this limit.
LLM_TEMPERATURE = _env("LLM_TEMPERATURE", 0.1)      # low = factual, stays close to the passages
LLM_TIMEOUT_SECONDS = _env("LLM_TIMEOUT_SECONDS", 60)
CONTEXT_TOKEN_BUDGET = _env("CONTEXT_TOKEN_BUDGET", 2000)  # TOKEN SIZE: max NLTK tokens of passages sent to the LLM
#   SPEED: 3 passages x <=300 tokens fit easily. A smaller prompt = faster first token from Gemini.
LLM_MAX_PASSAGES = _env("LLM_MAX_PASSAGES", 3)      # TOP 3 passages go to the LLM

# ======================================================================================================
# NEW - Micro agents (rag/agents.py)
# ======================================================================================================
USE_AGENTS = _env("USE_AGENTS", "true").lower() in {"1", "true", "yes", "on"}   # default of the sidebar toggle
# SPEED: "fast" = router runs locally with rules (0 ms, no Gemini call before retrieval).
#        "llm"  = router + rewriter in ONE Gemini call (was two sequential calls before).
AGENT_PLANNER = _env("AGENT_PLANNER", "llm").lower()
AGENT_REWRITE = _env("AGENT_REWRITE", "true").lower() in {"1", "true", "yes", "on"}  # rewriter (only in "llm" mode)
AGENT_VERIFY = _env("AGENT_VERIFY", "true").lower() in {"1", "true", "yes", "on"}    # verifier agent on/off
AGENT_MAX_OUTPUT_TOKENS = _env("AGENT_MAX_OUTPUT_TOKENS", 1024)  # TOKEN SIZE: Gemini tokens per small agent call
#   (router, rewriter, verifier) - includes the hidden thinking tokens, so keep some headroom.

# ======================================================================================================
# NEW - Evaluation metrics
# ======================================================================================================
EVAL_K_VALUES = (1, 3, 5)                           # Hit@k, Recall@k, Precision@k are reported for these k
TOPIC_MATCH_THRESHOLD = _env("TOPIC_MATCH_THRESHOLD", 0.67)  # share of a topic's stems that must appear in a chunk
PROXY_CHUNK_COVERAGE = _env("PROXY_CHUNK_COVERAGE", 0.50)    # no ground truth: chunk is relevant if it covers this
#                                                              share of the question's key terms
FAITHFULNESS_SUPPORT = _env("FAITHFULNESS_SUPPORT", 0.60)    # answer sentence counts as supported if this share of
#                                                              its content stems occurs in the passagesMAX_QUESTION_CHARS = 1000
EVIDENCE_MIN_COVERAGE = 0.3
REJECT_ON_UNSUPPORTED_VERDICT = False
