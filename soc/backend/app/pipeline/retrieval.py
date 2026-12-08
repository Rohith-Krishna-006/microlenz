"""Hybrid RAG over history - masked end to end.

Knowledge used for every incident:
  * playbooks         (DB: seeded from the KB, plus generated drafts for new incident types)
  * historical cases  (DB: seeded from the KB case base, plus every resolved incident)
  * documents         (hybrid RAG corpus: playbook text, shift log, knowledge base, past incidents sheet)

Everything in the index is masked with the same detectors as incidents, so retrieved context never carries
personal data into the prompt. Ranking = BM25 (security-aware NLTK tokenizer from the hybrid RAG code) fused
with optional dense embeddings (Reciprocal Rank Fusion). Title similarity decides whether an incident type has
history; no playbook and no similar case means a NEW incident type.
"""
from __future__ import annotations

import hashlib
import json
import re
import logging
import time
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np

from app.core.config import BASE_DIR, get_settings
from app.privacy.registry import get_registry
from app.privacy.tokenizer import mask_free_text
from app.vendor.hybrid_rag import config as rag_config
from app.vendor.hybrid_rag.rag import chunker
from app.vendor.hybrid_rag.rag.nlp import token_jaccard, tokenize
from app.vendor.hybrid_rag.rag.retriever import BM25

log = logging.getLogger(__name__)
CACHE_DIR = BASE_DIR / "data" / "rag_index"


@dataclass
class Doc:
    id: str
    kind: str  # playbook | case | document
    title: str
    text: str
    meta: dict = field(default_factory=dict)


@dataclass
class Retrieved:
    playbook: dict | None
    playbook_score: float
    cases: list[dict]
    documents: list[dict]
    best_case_score: float
    is_new_type: bool
    timings_ms: dict

    def to_dict(self) -> dict:
        return asdict(self)


# --------------------------------------------------------------------------- masked document corpus
def _documents_fingerprint() -> str:
    h = hashlib.sha256()
    for p in sorted(rag_config.DOCUMENTS_DIR.iterdir()):
        if p.is_file():
            h.update(p.name.encode())
            h.update(chunker.file_hash(p).encode())
    h.update(get_settings().client_registry_file.read_bytes() if get_settings().client_registry_file.exists() else b"")
    return h.hexdigest()[:16]


def load_masked_documents(progress: bool = False) -> list[Doc]:
    """Chunk the RAG documents and mask every chunk; cached on disk per document fingerprint."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    fp = _documents_fingerprint()
    cache = CACHE_DIR / f"masked_documents_{fp}.json"
    if cache.exists():
        return [Doc(**d) for d in json.loads(cache.read_text(encoding="utf-8"))]
    registry = get_registry()
    docs: list[Doc] = []
    t0 = time.time()
    paths = [p for p in sorted(rag_config.DOCUMENTS_DIR.iterdir()) if p.is_file()]
    for path in paths:
        chunks = chunker.chunk_file(path)
        for i, ch in enumerate(chunks):
            docs.append(Doc(id=f"{path.stem}:{i}", kind="document", title=mask_free_text(ch.section, registry),
                            text=mask_free_text(ch.text, registry), meta={"source": path.name, "unit": ch.kind}))
            if progress and len(docs) % 250 == 0:
                log.info("Masked %d document chunks (%.0fs)", len(docs), time.time() - t0)
    cache.write_text(json.dumps([asdict(d) for d in docs], ensure_ascii=False), encoding="utf-8")
    for old in CACHE_DIR.glob("masked_documents_*.json"):
        if old != cache:
            old.unlink()
    log.info("Built masked RAG corpus: %d chunks in %.0fs", len(docs), time.time() - t0)
    return docs


# --------------------------------------------------------------------------- index
class HybridIndex:
    def __init__(self, docs: list[Doc]) -> None:
        self.docs = docs
        self.tokens = [tokenize(f"{d.title}\n{d.text}") for d in docs]
        self.bm25 = BM25(self.tokens)
        self.embeddings: np.ndarray | None = None
        if get_settings().embeddings_enabled and docs:
            try:
                model = _embedder()
                self.embeddings = model.encode([f"{d.title}\n{d.text}"[:2000] for d in docs], normalize_embeddings=True,
                                               batch_size=64, show_progress_bar=False)
            except Exception as exc:  # retrieval still works on BM25
                log.warning("Embeddings unavailable (%s); using BM25 only", exc)

    def search(self, query: str, k: int = 5, kinds: set[str] | None = None) -> list[tuple[Doc, float]]:
        if not self.docs:
            return []
        q = tokenize(query)
        bm = self.bm25.scores(q) if q else np.zeros(len(self.docs))
        rankings = [np.argsort(-bm)]
        if self.embeddings is not None:
            qv = _embedder().encode([query], normalize_embeddings=True)[0]
            rankings.append(np.argsort(-(self.embeddings @ qv)))
        fused: dict[int, float] = {}
        for ranking in rankings:  # Reciprocal Rank Fusion
            for rank, idx in enumerate(ranking[:200]):
                fused[int(idx)] = fused.get(int(idx), 0.0) + 1.0 / (60 + rank)
        order = sorted(fused, key=lambda i: -fused[i])
        out = []
        for i in order:
            d = self.docs[i]
            if kinds and d.kind not in kinds:
                continue
            if bm[i] <= 0 and self.embeddings is None:
                continue
            out.append((d, float(fused[i])))
            if len(out) >= k:
                break
        return out


@lru_cache
def _embedder():
    from sentence_transformers import SentenceTransformer

    return SentenceTransformer(get_settings().embedding_model)


_doc_index: HybridIndex | None = None


def document_index() -> HybridIndex:
    global _doc_index
    if _doc_index is None:
        _doc_index = HybridIndex(load_masked_documents(progress=True))
    return _doc_index


# --------------------------------------------------------------------------- retrieval for one incident
def _title_score(title: str, candidates: list[str]) -> float:
    t = title.lower().strip()
    best = 0.0
    for c in candidates:
        c = (c or "").lower().strip()
        if not c:
            continue
        if c == t:
            return 1.0
        best = max(best, token_jaccard(title, c))
        # Containment: every word of a multi-word playbook name appears in the (longer) incident title,
        # e.g. "Credential Phishing" in "Credential Phishing email reported by user".
        ct = set(re.findall(r"[a-z0-9]+", c)) - {"and", "or", "the", "of", "a", "to", "on", "in"}
        tt = set(re.findall(r"[a-z0-9]+", t))
        if len(ct) >= 2 and ct <= tt:
            best = max(best, 0.8)
    return best


# MITRE technique (parent id) -> knowledge-base playbook
MITRE_TO_PLAYBOOK = {
    "T1110": "PB-BF-MFA", "T1621": "PB-BF-MFA",
    "T1566": "PB-PHISH-CRED", "T1598": "PB-PHISH-CRED",
    "T1021": "PB-LM-RDP", "T1563": "PB-LM-RDP",
    "T1059": "PB-MAL-C2", "T1071": "PB-MAL-C2", "T1105": "PB-MAL-C2", "T1204": "PB-MAL-C2", "T1486": "PB-MAL-C2",
    "T1190": "PB-WEB", "T1189": "PB-WEB",
    "T1550": "PB-ID-THEFT", "T1558": "PB-ID-THEFT", "T1098": "PB-ID-THEFT", "T1003": "PB-ID-THEFT",
    "T1114": "PB-EXFIL", "T1567": "PB-EXFIL", "T1041": "PB-EXFIL", "T1048": "PB-EXFIL", "T1530": "PB-EXFIL",
    "T1562": "PB-TAMP-RECON", "T1070": "PB-TAMP-RECON", "T1595": "PB-TAMP-RECON", "T1046": "PB-TAMP-RECON",
    "T1133": "PB-VPN-SESSION", "T1539": "PB-VPN-SESSION", "T1185": "PB-VPN-SESSION",
}
# Wording that names an attack family even when the title differs from the playbook name
KEYWORD_TO_PLAYBOOK = [
    (re.compile(r"(?i)failed (log ?ins?|sign-?ins?|logons?|auth\w*)|brute.?force|password spray|mfa (fatigue|push)|push bomb"), "PB-BF-MFA"),
    (re.compile(r"(?i)phish|credential harvest|aitm|oauth consent"), "PB-PHISH-CRED"),
    (re.compile(r"(?i)\brdp\b|lateral movement"), "PB-LM-RDP"),
    (re.compile(r"(?i)ransomware|malware|\bc2\b|command.and.control|beacon|macro|wiper"), "PB-MAL-C2"),
    (re.compile(r"(?i)sql injection|\bsqli\b|\bxss\b|\bssrf\b|\blfi\b|\brfi\b"), "PB-WEB"),
    (re.compile(r"(?i)pass.the.(hash|ticket)|kerberoast|golden ticket|added to .*admin"), "PB-ID-THEFT"),
    (re.compile(r"(?i)exfiltrat|mass download|forwarding rule"), "PB-EXFIL"),
    (re.compile(r"(?i)vpn|session hijack|token theft"), "PB-VPN-SESSION"),
]


def _family_match(title: str, mitre: str) -> tuple[str | None, str]:
    for tid in re.findall(r"T\d{4}", mitre.upper()):
        if tid in MITRE_TO_PLAYBOOK:
            return MITRE_TO_PLAYBOOK[tid], f"MITRE {tid}"
    for rx, pb_id in KEYWORD_TO_PLAYBOOK:
        if rx.search(title):
            return pb_id, "attack family wording"
    return None, ""


def retrieve(incident: dict[str, Any], playbooks: list[dict], cases: list[dict], *, include_documents: bool = False) -> Retrieved:
    """incident: masked incident record. playbooks/cases: masked rows from the incident store."""
    s = get_settings()
    t0 = time.perf_counter()
    title = str(incident.get("title") or "")
    query = f"{title}\n{incident.get('description') or ''}"

    # Playbook: exact / near title match on name + applies_to (approved first, then drafts)
    scored_pb = sorted(
        ((pb, _title_score(title, [pb["name"], *pb.get("applies_to", [])])) for pb in playbooks),
        key=lambda x: (-x[1], x[0].get("status") != "approved"),
    )
    playbook, pb_score = (scored_pb[0] if scored_pb and scored_pb[0][1] >= 0.5 else (None, scored_pb[0][1] if scored_pb else 0.0))
    match_reason = "title" if playbook else ""
    if playbook is None:
        # Second chance: the attack technique (MITRE id) or well-known wording maps to an existing playbook,
        # e.g. "Multiple failed logins followed by a successful login" (T1110) -> Brute Force playbook.
        by_id = {pb["id"]: pb for pb in playbooks if pb.get("status") == "approved"}
        pb_id, match_reason = _family_match(title, str(incident.get("mitre_techniques") or ""))
        if pb_id in by_id:
            playbook, pb_score = by_id[pb_id], 0.7
    t1 = time.perf_counter()

    # Historical cases: title similarity, then BM25 over the case text for ordering
    case_scores = sorted(((c, _title_score(title, [c["title"]])) for c in cases), key=lambda x: -x[1])
    best_case = case_scores[0][1] if case_scores else 0.0
    similar = [dict(c, score=round(sc, 3)) for c, sc in case_scores[:3] if sc >= 0.3]
    t2 = time.perf_counter()

    # Documents: hybrid search over the masked corpus
    docs = []
    for d, sc in (document_index().search(query, k=4) if include_documents else []):
        docs.append({"id": d.id, "title": d.title, "text": d.text[:1200], "source": d.meta.get("source"), "score": round(sc, 4)})
    t3 = time.perf_counter()

    is_new = playbook is None and best_case < s.new_type_case_threshold
    return Retrieved(
        playbook=playbook, playbook_score=round(pb_score, 3), cases=similar, documents=docs,
        best_case_score=round(best_case, 3), is_new_type=is_new,
        timings_ms={"playbook": round((t1 - t0) * 1000, 1), "cases": round((t2 - t1) * 1000, 1),
                    "documents": round((t3 - t2) * 1000, 1)},
    )


def seed_knowledge() -> tuple[list[dict], list[dict]]:
    """KB playbooks and historical cases (masked) used to seed the incident store on first start."""
    from app.vendor.extraction import guardrails  # noqa: F401  (package path)

    kb = Path(__file__).resolve().parents[1] / "vendor" / "extraction" / "kb"
    registry = get_registry()
    playbooks = []
    for pb in json.loads((kb / "playbooks.json").read_text(encoding="utf-8")):
        playbooks.append({
            "id": pb["playbook_id"], "name": pb["name"], "applies_to": pb.get("applies_to", []),
            "steps": [mask_free_text(s, registry) for s in pb.get("steps", [])],
            "reasoning": mask_free_text(pb.get("reasoning", ""), registry), "status": "approved", "origin": "kb",
        })
    # Playbooks from the RAG playbook document (one per incident type: overview + investigation steps)
    known_names = {pb["name"].lower() for pb in playbooks}
    groups: dict[str, dict] = {}
    for path in sorted(rag_config.DOCUMENTS_DIR.iterdir()):
        if not path.is_file() or path.suffix.lower() not in (".txt", ".md"):
            continue
        for ch in chunker.chunk_file(path):
            name = (ch.meta or {}).get("group")
            if not name or ch.kind not in ("playbook_overview", "playbook_step"):
                continue
            g = groups.setdefault(name, {"overview": "", "steps": []})
            body = ch.text.split("\n", 1)[-1].strip()
            if ch.kind == "playbook_overview":
                g["overview"] = body
            else:
                label = ch.section.split(": ", 1)[-1]
                first = re.split(r"(?<=[.!?])\s", body, maxsplit=1)[0]
                g["steps"].append((ch.meta.get("step", 0), f"{label}: {first}"))
    for name, g in groups.items():
        if name.lower() in known_names or not g["steps"]:
            continue
        slug = re.sub(r"[^A-Z0-9]+", "-", name.upper()).strip("-")[:32]
        playbooks.append({
            "id": f"PB-DOC-{slug}", "name": name, "applies_to": [name],
            "steps": [mask_free_text(st, registry) for _, st in sorted(g["steps"])],
            "reasoning": mask_free_text(g["overview"][:600], registry), "status": "approved", "origin": "kb",
        })
    cases = []
    for c in json.loads((kb / "historical_case_base.json").read_text(encoding="utf-8")):
        cases.append({
            "id": c["case_id"], "title": c["title"], "summary": mask_free_text(c.get("summary", ""), registry),
            "steps_followed": [mask_free_text(s, registry) for s in c.get("steps_followed", [])],
            "outcome": mask_free_text(c.get("outcome", ""), registry), "playbook_id": c.get("playbook_ref"),
            "verdict": None, "origin": "kb",
        })
    # This product says "incident", not "alert" (the KB text predates that).
    from app.pipeline.classifier import _incident_wording
    return _incident_wording(playbooks), _incident_wording(cases)
