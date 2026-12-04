"""NLTK text processing used by every stage of the project.

Everything below uses NLTK only:
  * word tokens          nltk.tokenize.NLTKWordTokenizer / RegexpTokenizer
  * sentences            nltk.tokenize.sent_tokenize  (Punkt)
  * stop-words           nltk.corpus.stopwords
  * stemming             nltk.stem.PorterStemmer
  * similarity score     TF-IDF vectors + nltk.cluster.util.cosine_distance
  * set similarity       nltk.metrics.jaccard_distance

TOKEN SIZE: "tokens" in this project always means NLTK word tokens (see count_tokens). They are fewer
than the sub-word tokens of BGE (~1.3x) or Gemini (~1.5x) - config.py explains the safety margins.

NLTK resources (punkt_tab, stopwords) are downloaded once into data/nltk_data. If the download is
impossible (offline), built-in NLTK fall-backs that need no data are used so the app still runs.
"""
from __future__ import annotations

import math
import re
from collections import Counter

import nltk
import numpy as np
from nltk.cluster.util import cosine_distance
from nltk.metrics import jaccard_distance
from nltk.stem import PorterStemmer
from nltk.tokenize import NLTKWordTokenizer, RegexpTokenizer

from .. import config

# ----------------------------------------------------------------- resources
_FALLBACK_STOPWORDS = set("""
a an and are as at be been but by can could did do does for from had has have how i if in into is it its
me my of on or our should so that the their them then there these this those to up was we were what when
where which who why will with would you your about after before during any all also than via per
""".split())


def _ensure_resources() -> None:
    nltk.data.path.insert(0, config.NLTK_DATA_DIR)
    for pkg, path in (("punkt_tab", "tokenizers/punkt_tab"), ("stopwords", "corpora/stopwords")):
        try:
            nltk.data.find(path)
        except LookupError:
            try:
                nltk.download(pkg, download_dir=config.NLTK_DATA_DIR, quiet=True)
            except Exception:  # offline: fall back below
                pass


_ensure_resources()

try:
    from nltk.corpus import stopwords as _sw
    STOPWORDS: set[str] = set(_sw.words("english"))
except Exception:  # corpus missing and not downloadable
    STOPWORDS = set(_FALLBACK_STOPWORDS)

_WORD_TOKENIZER = NLTKWordTokenizer()                       # needs no data files
# Security-aware tokenizer: keeps T1003.001, CASE-7731, 198.51.100.23, user@host intact.
_SECURITY_TOKENIZER = RegexpTokenizer(r"[a-z0-9]+(?:[.\-_/@][a-z0-9]+)*")
_STEMMER = PorterStemmer()
_SPLIT_CHARS = re.compile(r"[.\-_/@]")


# ---------------------------------------------------------------- tokenizing
def count_tokens(text: str) -> int:
    """TOKEN SIZE of a text, in NLTK word tokens."""
    return len(_WORD_TOKENIZER.tokenize(text))


def split_sentences(text: str) -> list[str]:
    try:
        return nltk.sent_tokenize(text)
    except LookupError:                                     # Punkt data unavailable
        from nltk.tokenize.punkt import PunktSentenceTokenizer
        return PunktSentenceTokenizer().tokenize(text)


def stem(tok: str) -> str:
    if not tok.isalpha() or len(tok) <= 3:                  # never stem IDs such as t1003 or 7731
        return tok
    return _STEMMER.stem(tok)


def tokenize(text: str) -> list[str]:
    """Lower-case, stop-word-free, stemmed tokens. Also indexes the parts of IDs: case-7731 -> case, 7731."""
    out: list[str] = []
    for tok in _SECURITY_TOKENIZER.tokenize(text.lower()):
        if tok in STOPWORDS:
            continue
        out.append(stem(tok))
        if _SPLIT_CHARS.search(tok):
            out.extend(stem(p) for p in _SPLIT_CHARS.split(tok) if len(p) > 1 and p not in STOPWORDS)
    return out


def content_stems(text: str) -> set[str]:
    """Distinct stems of the meaningful words in a text (used by the evaluation metrics)."""
    return set(tokenize(text))


def token_jaccard(a: str, b: str) -> float:
    """Jaccard similarity of the stem sets of two texts (NLTK jaccard_distance)."""
    sa, sb = content_stems(a), content_stems(b)
    if not sa and not sb:
        return 1.0
    return 1.0 - jaccard_distance(sa, sb)


# ------------------------------------------------- TF-IDF cosine (NLTK only)
class TfidfSpace:
    """TF-IDF over the whole chunk collection; similarity = 1 - nltk.cluster.util.cosine_distance."""

    def __init__(self, docs_tokens: list[list[str]]) -> None:
        self.n = max(len(docs_tokens), 1)
        df: Counter = Counter()
        for toks in docs_tokens:
            df.update(set(toks))
        self.idf = {t: math.log((1 + self.n) / (1 + c)) + 1.0 for t, c in df.items()}
        self.default_idf = math.log(1 + self.n) + 1.0       # words never seen in the collection

    def _vector(self, counts: Counter, vocab: list[str]) -> np.ndarray:
        return np.array([(1 + math.log(counts[t])) * self.idf.get(t, self.default_idf) if counts[t] else 0.0
                         for t in vocab], dtype="float64")

    def similarity(self, tokens_a: list[str], tokens_b: list[str]) -> float:
        """TF-IDF cosine similarity in 0..1 between two already-tokenized texts."""
        if not tokens_a or not tokens_b:
            return 0.0
        ca, cb = Counter(tokens_a), Counter(tokens_b)
        vocab = sorted(set(ca) | set(cb))
        va, vb = self._vector(ca, vocab), self._vector(cb, vocab)
        if not va.any() or not vb.any():
            return 0.0
        return max(0.0, 1.0 - float(cosine_distance(va, vb)))

    def text_similarity(self, text_a: str, text_b: str) -> float:
        return self.similarity(tokenize(text_a), tokenize(text_b))