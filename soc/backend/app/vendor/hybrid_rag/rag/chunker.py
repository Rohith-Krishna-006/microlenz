"""Load documents and cut them into chunks along their own structure.

There is no fixed chunk size and no overlap. Every chunk is one natural unit of the source:

  playbook .txt   -> one overview per alert type (description + list of steps) and one chunk per step
  shift-log .pdf  -> one chunk per log entry, plus one full timeline per CASE-xxxx
  alerts .csv     -> one chunk per alert row, plus one computed summary per detection rule
  any other .csv  -> one chunk per row
  .json           -> one chunk per object, and one per list of steps/objectives inside it
  .xlsx (NEW)     -> one chunk per row of every sheet ("Header: value" lines, titled by the alert/name column)
  other .txt/.md/.pdf -> one chunk per paragraph, under its heading

Every chunk starts with a short header (document > section) so it still makes sense on its own.
Chunks that belong together share meta["group"]; the chunk that summarises a group (playbook overview,
rule summary, incident timeline, JSON object) has meta["parent"] = True. The retriever uses this to keep
results diverse and to pull in the summary when its children match.

NEW - TOKEN SIZE (NLTK): every chunk records meta["tokens"], its size in NLTK word tokens. A chunk longer than
config.CHUNK_MAX_TOKENS (300) is split on sentence boundaries (nltk sent_tokenize) into parts that each repeat
the chunk's header line and overlap by config.CHUNK_OVERLAP_SENTENCES sentence(s). Smaller chunks are untouched.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .. import config
from .nlp import count_tokens, split_sentences

SUPPORTED = {".txt", ".md", ".pdf", ".csv", ".json", ".xlsx", ".xlsm"}


@dataclass
class Chunk:
    text: str
    source: str            # file name
    section: str           # human-readable location inside the file
    kind: str              # what sort of unit this is (playbook_step, log_entry, alert_row, ...)
    meta: dict = field(default_factory=dict)


# ----------------------------------------------------------------- helpers
def clean_text(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).replace(" ", " ")
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    lines = [re.sub(r" {2,}", " ", ln).strip() for ln in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_text(path: Path) -> str:
    for enc in ("utf-8-sig", "cp1252", "latin-1"):
        try:
            return path.read_text(encoding=enc)
        except UnicodeDecodeError:
            continue
    raise ValueError(f"Cannot decode {path.name}")


def doc_title(path: Path) -> str:
    return (humanize(path.stem.replace("-", "_").lower()).title()
            .replace("Soc ", "SOC ").replace("Kb ", "KB "))


def humanize(key: str) -> str:
    text = key.replace("_", " ").strip()
    for word in ("soc", "mitre", "mfa", "vpn", "id", "rag", "utc", "url", "sir", "ip", "kb"):
        text = re.sub(rf"\b{word}\b", word.upper(), text, flags=re.I)
    return text[:1].upper() + text[1:]


# ---------------------------------------------------------------- PDF reading
_LOG_LINE = re.compile(r"^L\d{4,}\s+\[")


def read_pdf_pages(path: Path) -> list[tuple[int, list[str]]]:
    from pypdf import PdfReader

    pages = [[ln for ln in clean_text(p.extract_text() or "").split("\n") if ln] for p in PdfReader(str(path)).pages]
    if not any(pages):
        raise ValueError(f"{path.name} has no text layer (scanned PDF?)")

    # Drop running headers/footers: edge lines that repeat on most pages (digits masked).
    if len(pages) >= 3:
        counts = Counter()
        for lines in pages:
            counts.update({re.sub(r"\d+", "#", ln) for ln in lines[:2] + lines[-3:]})
        furniture = {k for k, v in counts.items() if v >= max(2, int(0.6 * len(pages)))}
        pages = [
            [ln for i, ln in enumerate(lines)
             if not ((i < 2 or i >= len(lines) - 3) and re.sub(r"\d+", "#", ln) in furniture)]
            for lines in pages
        ]

    # Re-join log entries that the PDF layout wrapped onto two lines.
    flat = [ln for lines in pages for ln in lines]
    if sum(bool(_LOG_LINE.match(ln)) for ln in flat) > 0.5 * len(flat):
        joined = []
        for lines in pages:
            out: list[str] = []
            for ln in lines:
                if _LOG_LINE.match(ln) or ln.startswith("===") or not out:
                    out.append(ln)
                else:
                    out[-1] += " " + ln
            joined.append(out)
        pages = joined
    return [(i, lines) for i, lines in enumerate(pages, start=1) if lines]


# ---------------------------------------------------------- shift log (PDF)
_LOG_RE = re.compile(
    r"^(?P<id>L\d{4,})\s+\[(?P<date>\d{4}-\d{2}-\d{2})\s+(?P<time>[\d:]+)\]\s+(?P<sev>[A-Z]+)\s+"
    r"analyst=(?P<analyst>.+?)\s*\|\s*(?P<msg>.*)$"
)
_CASE_RE = re.compile(r"\bCASE-\d+\b")


def chunk_shift_log(path: Path, pages) -> list[Chunk]:
    name = doc_title(path)
    entries = []
    for page, lines in pages:
        for ln in lines:
            m = _LOG_RE.match(ln)
            if m:
                entries.append({**m.groupdict(), "raw": ln, "page": page})

    chunks: list[Chunk] = []
    cases: dict[str, list[dict]] = {}
    for e in entries:
        case = _CASE_RE.search(e["msg"])
        if case:
            cases.setdefault(case.group(0), []).append(e)
        group = case.group(0) if case else f"log {e['date']}"
        chunks.append(Chunk(
            text=f"{name} | {e['date']} {e['time']} | {e['sev']} | analyst {e['analyst']}\n{e['msg']}",
            source=path.name,
            section=f"Log {e['id']} ({e['date']})",
            kind="log_entry",
            meta={"page": e["page"], "line": e["id"], "date": e["date"], "severity": e["sev"].title(),
                  "group": group},
        ))
    # A whole incident in one place answers "how was CASE-x resolved / what happened" questions.
    for case_id, es in cases.items():
        body = "\n".join(e["raw"] for e in es)
        chunks.append(Chunk(
            text=f"{name} | Incident timeline {case_id} ({es[0]['date']} to {es[-1]['date']})\n{body}",
            source=path.name,
            section=f"Incident timeline {case_id}",
            kind="incident_timeline",
            meta={"page": es[0]["page"], "line": f"{es[0]['id']}-{es[-1]['id']}", "case_id": case_id,
                  "group": case_id, "parent": True},
        ))
    return chunks


# ------------------------------------------------------------ playbook (TXT)
_STEP_RE = re.compile(r"^(\d+)\.\s+(\S.*)$")


def looks_like_playbook(text: str) -> bool:
    return len(re.findall(r"^This alert\b", text, flags=re.M)) >= 2


def chunk_playbook(path: Path, text: str) -> list[Chunk]:
    lines: list[str] = []
    for ln in (l.strip() for l in text.split("\n")):
        if not ln:
            continue
        # Source quirk: an intro sentence and "1. Step" sometimes share a line.
        m = None if _STEP_RE.match(ln) else re.match(r"^(.*?[.!?])\s+(1\.\s+\S.*)$", ln)
        lines.extend([m.group(1), m.group(2)] if m and len(m.group(1)) > 40 else [ln])

    def is_title(i: int) -> bool:
        ln = lines[i]
        return (not _STEP_RE.match(ln) and len(ln) <= 90 and not ln.endswith(".")
                and i + 1 < len(lines) and lines[i + 1].startswith("This alert"))

    preamble, sections, cur = [], [], None
    for i, ln in enumerate(lines):
        if is_title(i):
            cur = {"name": ln, "intro": [], "steps": []}
            sections.append(cur)
        elif cur is None:
            preamble.append(ln)
        elif (sm := _STEP_RE.match(ln)):
            cur["steps"].append({"n": sm.group(1), "title": sm.group(2), "body": []})
        elif cur["steps"]:
            cur["steps"][-1]["body"].append(ln)
        else:
            cur["intro"].append(ln)

    name = doc_title(path)
    chunks = []
    if preamble:
        chunks.append(Chunk(f"{name}\n" + " ".join(preamble), path.name, "Introduction", "overview"))
    for sec in sections:
        alert = sec["name"]
        step_list = "\n".join(f"{s['n']}. {s['title']}" for s in sec["steps"])
        chunks.append(Chunk(
            text=f"{name} > {alert} - overview\n{' '.join(sec['intro'])}\nInvestigation steps:\n{step_list}".strip(),
            source=path.name, section=f"{alert} - Overview", kind="playbook_overview",
            meta={"alert": alert, "group": alert, "parent": True},
        ))
        for s in sec["steps"]:
            chunks.append(Chunk(
                text=f"{name} > {alert} > Step {s['n']}: {s['title']}\n{' '.join(s['body'])}".strip(),
                source=path.name, section=f"{alert} - Step {s['n']}: {s['title']}", kind="playbook_step",
                meta={"alert": alert, "step": int(s["n"]), "group": alert},
            ))
    return chunks


# ----------------------------------------------------------------- CSV
def chunk_csv(path: Path) -> list[Chunk]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [{(k or "").strip(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(fh)]
    rows = [r for r in rows if any(r.values())]
    name = doc_title(path)
    if rows and {"alert_id", "rule_name"} <= rows[0].keys():
        return _chunk_alert_csv(path, name, rows)
    return [
        Chunk(f"{name} > Row {i}\n" + "\n".join(f"{humanize(k)}: {v}" for k, v in r.items() if v),
              path.name, f"Row {i}", "table_row")
        for i, r in enumerate(rows, start=1)
    ]


def _top(counter: Counter, n: int = 5) -> str:
    return ", ".join(f"{k} ({v})" for k, v in counter.most_common(n))


def _chunk_alert_csv(path: Path, name: str, rows: list[dict]) -> list[Chunk]:
    chunks = []
    for r in rows:
        text = (
            f"{name} > {r.get('rule_name')} > {r.get('alert_id')}\n"
            f"Time: {r.get('timestamp')} | Severity: {r.get('severity')} | Status: {r.get('status')}\n"
            f"MITRE ATT&CK: {r.get('mitre_tactic')} / {r.get('mitre_technique')}\n"
            f"Source {r.get('source_ip')} ({r.get('source_country')}) -> destination {r.get('dest_ip')} | "
            f"host {r.get('hostname')} | user {r.get('username')}\n"
            f"Analyst: {r.get('analyst')} | bytes transferred: {r.get('bytes_transferred')} | "
            f"response time: {r.get('response_time_min')} min\n"
            f"{r.get('description')}"
        )
        chunks.append(Chunk(text, path.name, f"{r.get('rule_name')} - {r.get('alert_id')}", "alert_row",
                            {"alert_id": r.get("alert_id"), "severity": r.get("severity"), "group": r.get("rule_name")}))

    # One computed summary per detection rule answers counting / rate / mapping questions.
    by_rule: dict[str, list[dict]] = {}
    for r in rows:
        by_rule.setdefault(r.get("rule_name", "Unknown"), []).append(r)
    for rule, rs in by_rule.items():
        status = Counter(r.get("status", "") for r in rs)
        closed = sum(v for k, v in status.items() if k.lower().startswith("closed"))
        fp = status.get("Closed - False Positive", 0)
        tp = status.get("Closed - True Positive", 0)
        times = [int(r["response_time_min"]) for r in rs if r.get("response_time_min", "").isdigit()]
        dates = sorted(r.get("timestamp", "")[:10] for r in rs)
        lines = [
            f"{name} > Detection rule summary: {rule}",
            f"Total alerts: {len(rs)} (from {dates[0]} to {dates[-1]})",
            f"MITRE ATT&CK tactic: {_top(Counter(r.get('mitre_tactic') for r in rs), 2)} | "
            f"technique: {_top(Counter(r.get('mitre_technique') for r in rs), 2)}",
            f"Severity breakdown: {_top(Counter(r.get('severity') for r in rs))}",
            f"Status breakdown: {_top(Counter(status), 6)}",
        ]
        if closed:
            lines.append(f"Closed: {closed}; false positives {fp} ({fp / closed:.0%}); true positives {tp} ({tp / closed:.0%})")
        if times:
            lines.append(f"Average response time: {sum(times) / len(times):.0f} min")
        lines.append(f"Top source countries: {_top(Counter(r.get('source_country') for r in rs), 3)}")
        lines.append(f"Most affected hosts: {_top(Counter(r.get('hostname') for r in rs), 3)}")
        lines.append(f"Analysts: {_top(Counter(r.get('analyst') for r in rs), 3)}")
        chunks.append(Chunk("\n".join(lines), path.name, f"{rule} - Rule summary", "rule_summary",
                            {"alert": rule, "group": rule, "parent": True}))
    return chunks


# ----------------------------------------------------------------- JSON
# Keys holding evaluation questions are skipped: indexing questions would make them match themselves.
_SKIP_KEYS = re.compile(r"(test_questions|sample_question|expected_topics)$", re.I)
_TITLE_KEYS = ("name", "title", "alert_name", "role", "severity", "id")
_ID_KEYS = ("playbook_id", "document_id", "incident_id")


def _is_short_list(value: list) -> bool:
    """A list of short labels (data sources, MITRE ids) is an attribute, not a section of its own."""
    return all(not isinstance(v, (dict, list)) for v in value) and all(len(str(v)) <= 80 for v in value)


def _item_title(obj: dict, fallback: str) -> str:
    ident = next((str(obj[k]) for k in _ID_KEYS if k in obj), "")
    title = next((str(obj[k]) for k in _TITLE_KEYS if k in obj and not isinstance(obj[k], (dict, list))), "")
    return " ".join(p for p in (ident, title) if p) or fallback


def chunk_json(path: Path) -> list[Chunk]:
    data = json.loads(read_text(path))
    name = doc_title(path)
    chunks: list[Chunk] = []

    def emit(trail: list[str], lines: list[str], kind: str, group: list[str]) -> None:
        if lines:
            crumb = " > ".join(trail) or "Document"
            meta = {"group": " > ".join(group), "parent": kind == "json_object"}
            chunks.append(Chunk(f"{name} > {crumb}\n" + "\n".join(lines), path.name, crumb, kind, meta))

    def walk(node, trail: list[str]) -> None:
        if isinstance(node, dict):
            attrs = []
            for k, v in node.items():
                if _SKIP_KEYS.search(k):
                    continue
                if isinstance(v, list) and _is_short_list(v):
                    attrs.append(f"{humanize(k)}: {'; '.join(map(str, v))}")
                elif isinstance(v, (dict, list)):
                    continue
                else:
                    attrs.append(f"{humanize(k)}: {v}")
            emit(trail, attrs, "json_object", trail)
            for k, v in node.items():
                if _SKIP_KEYS.search(k) or not isinstance(v, (dict, list)) or (isinstance(v, list) and _is_short_list(v)):
                    continue
                walk(v, trail + [humanize(k)])
        elif isinstance(node, list):
            if all(not isinstance(v, (dict, list)) for v in node):
                emit(trail, [f"{i}. {v}" for i, v in enumerate(node, start=1)], "json_list", trail[:-1])
            else:
                for i, item in enumerate(node, start=1):
                    title = _item_title(item, f"Item {i}") if isinstance(item, dict) else f"Item {i}"
                    walk(item, trail + [title])

    walk(data, [])
    return chunks


# ------------------------------------------------------------ NEW: Excel (XLSX)
_SERIAL_COL = re.compile(r"^(s\.?\s*no\.?|sr\.?\s*no\.?|serial(\s*no\.?)?|#|no\.?|index)$", re.I)
_TITLE_COL = re.compile(r"(alert|title|name|subject|summary|rule)", re.I)


def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return clean_text(str(v)).replace("\n", " ")


def chunk_excel(path: Path) -> list[Chunk]:
    """One chunk per row of every sheet. Header row = first non-empty row.

    Example (soc_kb_sheet.xlsx):
        SOC KB Sheet > Alerts Summary 10Types > #7 User Ravi Silva received a credential phishing email ...
        Alert name: User Ravi Silva (ravi.silva@ameri.in) received a credential phishing email ...
        Comments: This was the security team's quarterly phishing-awareness simulation ...
    """
    from openpyxl import load_workbook

    wb = load_workbook(path, read_only=True, data_only=True)   # data_only: formulas -> their cached values
    name = doc_title(path)
    chunks: list[Chunk] = []
    try:
        for ws in wb.worksheets:
            rows = [[_cell(v) for v in r] for r in ws.iter_rows(values_only=True)]
            rows = [r for r in rows if any(r)]
            if len(rows) < 2:
                continue
            header = [h or f"Column {i}" for i, h in enumerate(rows[0], start=1)]
            serial = next((i for i, h in enumerate(header) if _SERIAL_COL.match(h.strip())), None)
            title_col = next((i for i, h in enumerate(header) if i != serial and _TITLE_COL.search(h)), None)
            sheet = humanize(ws.title.replace(" ", "_"))
            for n, row in enumerate(rows[1:], start=1):
                row = row + [""] * (len(header) - len(row))
                ref = row[serial] if serial is not None and row[serial] else str(n)
                title = row[title_col] if title_col is not None and row[title_col] else f"Row {ref}"
                fields = [f"{header[i]}: {v}" for i, v in enumerate(row[:len(header)]) if v and i != serial]
                short = title if len(title) <= 90 else title[:87].rstrip() + "..."
                chunks.append(Chunk(
                    text=f"{name} > {sheet} > #{ref} {short}\n" + "\n".join(fields),
                    source=path.name,
                    section=f"{sheet} - #{ref} {short}",
                    kind="kb_row",
                    meta={"sheet": ws.title, "row": int(ref) if str(ref).isdigit() else n},
                ))
    finally:
        wb.close()
    return chunks


# ------------------------------------------------------- generic text / pdf
def _is_heading(line: str) -> bool:
    s = line.strip()
    return s.startswith("#") or (0 < len(s) <= 80 and not s.endswith((".", ",", ";")) and (s.isupper() or s.endswith(":")))


def chunk_paragraphs(path: Path, text: str) -> list[Chunk]:
    name, heading, buf, chunks = doc_title(path), "Introduction", [], []

    def flush():
        if buf:
            chunks.append(Chunk(f"{name} > {heading}\n" + " ".join(buf), path.name, heading, "paragraph"))
            buf.clear()

    for ln in text.split("\n"):
        if not ln.strip():
            flush()
        elif _is_heading(ln):
            flush()
            heading = ln.strip().lstrip("#").strip().rstrip(":")
        else:
            buf.append(ln.strip())
    flush()
    return chunks


# ------------------------------------------------- NEW: NLTK token-size control
def _split_long_unit(unit: str, limit: int) -> list[str]:
    """A single sentence longer than `limit` NLTK tokens is cut by words (~1 NLTK token per word)."""
    words = unit.split()
    return [" ".join(words[i:i + limit]) for i in range(0, len(words), limit)] or [unit]


def split_chunk_by_tokens(chunk: Chunk, max_tokens: int = config.CHUNK_MAX_TOKENS,
                          overlap: int = config.CHUNK_OVERLAP_SENTENCES) -> list[Chunk]:
    """Split one oversized chunk into parts of at most `max_tokens` NLTK tokens (header repeated in each)."""
    header, _, body = chunk.text.partition("\n")
    header_tokens = count_tokens(header)
    budget = max(max_tokens - header_tokens, 40)            # TOKEN SIZE left for the body of each part

    units: list[str] = []                                   # sentences, never crossing a line break
    for line in body.split("\n"):
        for sent in split_sentences(line):
            units.extend(_split_long_unit(sent, budget) if count_tokens(sent) > budget else [sent])

    parts: list[list[str]] = []
    cur: list[str] = []
    cur_tokens = 0
    for u in units:
        n = count_tokens(u)
        if cur and cur_tokens + n > budget:
            parts.append(cur)
            cur = cur[-overlap:] if overlap > 0 else []
            cur_tokens = sum(count_tokens(x) for x in cur)
        cur.append(u)
        cur_tokens += n
    if cur:
        parts.append(cur)
    if len(parts) <= 1:
        return [chunk]

    out = []
    for i, sents in enumerate(parts, start=1):
        text = header + "\n" + "\n".join(sents)
        meta = dict(chunk.meta, part=i, parts=len(parts))
        if i > 1:
            meta.pop("parent", None)                        # only part 1 acts as the group summary
        out.append(Chunk(text, chunk.source, f"{chunk.section} (part {i}/{len(parts)})", chunk.kind, meta))
    return out


def apply_token_limit(chunks: list[Chunk]) -> list[Chunk]:
    """Record the NLTK token size of every chunk and split the ones above config.CHUNK_MAX_TOKENS."""
    out: list[Chunk] = []
    for c in chunks:
        pieces = [c] if count_tokens(c.text) <= config.CHUNK_MAX_TOKENS else split_chunk_by_tokens(c)
        for p in pieces:
            p.meta["tokens"] = count_tokens(p.text)         # TOKEN SIZE stored with the chunk
        out.extend(pieces)
    return out


# ------------------------------------------------------------------ entry
def _chunk_file_by_structure(path: Path) -> list[Chunk]:
    ext = path.suffix.lower()
    if ext == ".csv":
        return chunk_csv(path)
    if ext == ".json":
        return chunk_json(path)
    if ext in (".xlsx", ".xlsm"):
        return chunk_excel(path)
    if ext == ".pdf":
        pages = read_pdf_pages(path)
        lines = [ln for _, ls in pages for ln in ls]
        if sum(bool(_LOG_RE.match(ln)) for ln in lines) > 0.5 * len(lines):
            return chunk_shift_log(path, pages)
        return chunk_paragraphs(path, "\n\n".join("\n".join(ls) for _, ls in pages))
    text = clean_text(read_text(path))
    return chunk_playbook(path, text) if looks_like_playbook(text) else chunk_paragraphs(path, text)


def chunk_file(path: Path) -> list[Chunk]:
    """Structure-based chunks (unchanged logic) + NLTK token-size limit."""
    return apply_token_limit(_chunk_file_by_structure(path))


def list_documents(folder: Path) -> list[Path]:
    return sorted(p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in SUPPORTED and not p.name.startswith("."))