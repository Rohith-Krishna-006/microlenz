"""
NLTK helpers used by the grounding / hallucination check and by the SME feedback loop.

NLTK language data (punkt_tab, wordnet, stopwords) is downloaded once on first use.
If the download is blocked (offline machine) every helper falls back to a simple
rule-based version so the project keeps working.
"""
import re
from functools import lru_cache

import nltk
from nltk import FreqDist, bigrams
from nltk.stem import PorterStemmer, WordNetLemmatizer
from nltk.tokenize import RegexpTokenizer, sent_tokenize

_STATE = {}
_WORD_TOKENIZER = RegexpTokenizer(r"[A-Za-z]+")      # letters only: "first-time" -> first, time
_STEMMER = PorterStemmer()
_LEMMATIZER = WordNetLemmatizer()

NEGATIONS = {"no", "not", "never", "without", "neither", "nor", "none", "nothing", "cannot", "cant", "isnt", "wasnt", "didnt", "dont", "doesnt"}


def _try_download(resource, probe):
    try:
        probe()
        return True
    except LookupError:
        try:
            nltk.download(resource, quiet=True)
            probe()
            return True
        except Exception:
            return False
    except Exception:
        return False


def setup():
    """Download / verify NLTK data once per run. Returns dict of what is available."""
    if _STATE:
        return _STATE
    _STATE["punkt"] = _try_download("punkt_tab", lambda: sent_tokenize("Test one. Test two."))
    _STATE["wordnet"] = _try_download("wordnet", lambda: _LEMMATIZER.lemmatize("tests"))
    from nltk.corpus import stopwords
    _STATE["stopwords"] = _try_download("stopwords", lambda: stopwords.words("english"))
    return _STATE


@lru_cache(maxsize=1)
def stopword_set():
    if setup()["stopwords"]:
        from nltk.corpus import stopwords
        return frozenset(stopwords.words("english"))
    return frozenset("a an the is are was were be been of to in on at for and or but this that these those it its as by with from".split())


def sentences(text):
    """Split text into sentences (NLTK punkt, regex fallback)."""
    text = str(text or "").strip()
    if not text:
        return []
    if setup()["punkt"]:
        return [s.strip() for s in sent_tokenize(text) if s.strip()]
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]


@lru_cache(maxsize=4096)
def normalize(word):
    """Lemma of a word (verb form first, then noun); Porter stem if WordNet is unavailable."""
    w = word.lower()
    if setup()["wordnet"]:
        return _LEMMATIZER.lemmatize(_LEMMATIZER.lemmatize(w, "v"), "n")
    return _STEMMER.stem(w)


def lemmas(text, drop_stopwords=True):
    """Set of normalised content words of a text."""
    stop = stopword_set()
    out = set()
    for w in _WORD_TOKENIZER.tokenize(str(text or "")):
        lw = w.lower()
        if lw in NEGATIONS:
            continue
        if drop_stopwords and lw in stop:
            continue
        out.add(normalize(lw))
    return out


def has_negation(sentence):
    toks = {w.lower() for w in _WORD_TOKENIZER.tokenize(sentence.replace("n't", "nt"))}
    return bool(toks & NEGATIONS)


def keywords(texts, top=10):
    """Most frequent words and word pairs across free-text comments (for SME feedback themes)."""
    stop = stopword_set()
    words, pairs = FreqDist(), FreqDist()
    for t in texts:
        toks = [normalize(w.lower()) for w in _WORD_TOKENIZER.tokenize(str(t))
                if w.lower() not in stop and len(w) > 2]
        words.update(toks)
        pairs.update(bigrams(toks))
    return ([(w, c) for w, c in words.most_common(top)],
            [(" ".join(p), c) for p, c in pairs.most_common(top) if c > 1])
