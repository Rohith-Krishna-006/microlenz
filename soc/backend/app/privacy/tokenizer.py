"""Reversible masking.

mask_incident() turns a raw incident into a masked copy where every piece of personal data is replaced by
a stable token such as [IP_1:external] or [USER_2:admin]. The same value always gets the same token within
an incident. The token -> value map goes to the encrypted vault (raw store) and is never given to an LLM.

Order of work:
  1. Structured personal fields (user, device, IPs, e-mails, tenant, client, ...) are tokenised whole,
     and their values are then masked wherever they appear in free text.
  2. Free text is scanned by the detectors (secrets, contact details, network, accounts, IDs, names,
     organisations, locations, financial/government numbers).
  3. assert_clean() fails closed if any known value or detectable personal data remains.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, field
from typing import Any

from app.privacy import detectors as D
from app.privacy.registry import ClientRegistry
from app.vendor.extraction.guardrails import pii_masking as X

TOKEN_RE = re.compile(r"\[([A-Z]+)_(\d+)(?::([a-z_]+))?\]")

# Fields whose whole value is personal data -> (kind)
STRUCTURED_FIELDS: dict[str, str] = {
    "affected_user": "USER", "username": "USER", "user": "USER", "user_name": "USER", "account": "USER",
    "account_name": "USER", "upn": "USER", "user_principal_name": "USER", "actor": "USER", "owner": "USER",
    "assignee": "PERSON", "analyst": "PERSON", "reported_by": "PERSON", "display_name": "PERSON", "full_name": "PERSON",
    "affected_device": "HOST", "hostname": "HOST", "host": "HOST", "device": "HOST", "device_name": "HOST",
    "computer": "HOST", "machine": "HOST", "asset": "HOST",
    "source_ip": "IP", "dest_ip": "IP", "destination_ip": "IP", "src_ip": "IP", "dst_ip": "IP", "ip": "IP",
    "ip_address": "IP", "client_ip": "IP", "remote_ip": "IP",
    "recipient_email": "EMAIL", "sender_email": "EMAIL", "email": "EMAIL", "mail": "EMAIL", "forwarding_target": "EMAIL",
    "tenant_id": "TENANT", "organization_id": "TENANT", "org_id": "TENANT", "customer_id": "TENANT",
    "client": "CLIENT", "client_name": "CLIENT", "customer": "CLIENT", "customer_name": "CLIENT", "organization": "CLIENT",
    "phone": "PHONE", "mobile": "PHONE", "phone_number": "PHONE",
    "mac": "MAC", "mac_address": "MAC", "device_id": "DEVICE", "serial_number": "DEVICE",
    "city": "LOCATION", "location": "LOCATION", "address": "LOCATION", "geo": "LOCATION", "latitude": "LOCATION",
    "longitude": "LOCATION", "url": "URL", "sender_email_domain": "DOMAIN",
}
# Fields that never contain personal data and are kept verbatim.
TITLE_FIELDS = {"title", "rule_name", "name"}
SAFE_FIELDS = {
    "incident_id", "source_ref", "timestamp", "received_at", "product", "alert_category", "category", "severity",
    "mitre_techniques", "mitre_category", "mitre", "investigation_state", "status", "source", "rule_id", "rule_name",
    "file_name_sha256_hash", "sha256", "md5", "source_country", "source_ref", "rrn", "alert_id",
}


@dataclass
class MaskResult:
    masked: dict[str, Any]
    vault: dict[str, tuple[str, str, str | None]]  # token -> (kind, value, hint)
    kinds: list[str] = field(default_factory=list)


class MaskingError(RuntimeError):
    """Raised when personal data cannot be fully removed. The incident must not reach an LLM."""


class _Tokens:
    def __init__(self, hints: dict[str, str]) -> None:
        self.by_value: dict[tuple[str, str], str] = {}
        self.counters: dict[str, int] = {}
        self.vault: dict[str, tuple[str, str, str | None]] = {}
        self.hints = hints  # lowercased value -> hint (computed in the trusted zone)

    def token(self, kind: str, value: str) -> str:
        key = (kind, value.strip().lower())
        if key in self.by_value:
            return self.by_value[key]
        # The same value seen under another kind (e.g. USER vs PERSON) keeps its first token.
        for (k, v), tok in self.by_value.items():
            if v == key[1]:
                return tok
        self.counters[kind] = self.counters.get(kind, 0) + 1
        hint = self.hints.get(key[1]) or _default_hint(kind, value)
        tok = f"[{kind}_{self.counters[kind]}{':' + hint if hint else ''}]"
        self.by_value[key] = tok
        self.vault[tok] = (kind, value.strip(), hint)
        return tok


def _default_hint(kind: str, value: str) -> str | None:
    v = value.strip()
    if kind == "IP":
        try:
            ip = ipaddress.ip_address(v)
            doc_ranges = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")  # documentation/test nets
            if any(ip in ipaddress.ip_network(n) for n in doc_ranges if ipaddress.ip_network(n).version == ip.version):
                return "external"
            return "internal" if (ip.is_private or ip.is_loopback or ip.is_link_local) else "external"
        except ValueError:
            return None
    if kind in ("URL", "DOMAIN") and not re.search(r"(?i)\.(local|lan|corp|internal|intranet|home)\b", v) \
            and re.search(r"(?i)[a-z0-9-]+\.[a-z]{2,}", v):
        return None
    if kind == "USER":
        low = v.lower()
        if re.search(r"(^|[-_.])(adm|admin|root|da)([-_.]|$)|^admin", low):
            return "admin"
        if re.search(r"(^|[-_.])(svc|service|sa|bot)([-_.]|$)", low):
            return "service"
        return None
    if kind == "HOST":
        low = v.lower()
        if re.search(r"(^|-)(srv|sql|dc|db|app|web|gw|fs|exch|mail)", low):
            return "server"
        if re.search(r"(^|-)(ws|lt|pc|desk|laptop|mbp|wkst)", low):
            return "workstation"
        return None
    if kind == "EMAIL":
        local = v.split("@", 1)[0].lower()
        if re.search(r"admin|root", local):
            return "admin"
        if re.search(r"svc|service|noreply|no-reply|bot", local):
            return "service"
        return None
    return None


def _normalise(text: str) -> str:
    return X._refang_ip_dots(X._normalise_text(text))


def _apply_spans(text: str, spans: list[D.Span], tokens: _Tokens) -> str:
    # Resolve overlaps: highest priority first, then longest span.
    # An e-mail address is masked whole: drop shorter spans inside it (e.g. a client name in the
    # mailbox domain) so they can't split the address and leave the local part in clear text.
    emails = [s for s in spans if s.kind == "EMAIL"]
    if emails:
        spans = [s for s in spans if s.kind in ("EMAIL", "SECRET") or not any(
            e.start <= s.start and s.end <= e.end and (e.end - e.start) > (s.end - s.start) for e in emails)]
    chosen: list[D.Span] = []
    for sp in sorted(spans, key=lambda s: (-s.priority, -(s.end - s.start), s.start)):
        if all(sp.end <= c.start or sp.start >= c.end for c in chosen):
            chosen.append(sp)
    out, last = [], 0
    for sp in sorted(chosen, key=lambda s: s.start):
        out.append(text[last:sp.start])
        out.append(tokens.token(sp.kind, sp.value))
        last = sp.end
    out.append(text[last:])
    return "".join(out)


def _known_value_spans(text: str, known: dict[str, str]) -> list[D.Span]:
    """Every occurrence of a known personal value (from structured fields) in free text."""
    spans = []
    for value, kind in known.items():
        if len(value) < 3:
            continue
        for m in re.finditer(rf"(?i)(?<![\w]){re.escape(value)}(?![\w])", text):
            spans.append(D.Span(m.start(), m.end(), kind, m.group(0), 97))
        # Username local part of an e-mail ("j.mehta" from j.mehta@corp.example)
        if kind == "EMAIL" and "@" in value:
            local = value.split("@", 1)[0]
            if len(local) >= 3:
                for m in re.finditer(rf"(?i)(?<![\w.@]){re.escape(local)}(?![\w@])", text):
                    spans.append(D.Span(m.start(), m.end(), "USER", m.group(0), 98))
    return spans


def mask_incident(record: dict[str, Any], registry: ClientRegistry, hints: dict[str, str] | None = None,
                  *, person_ner: bool = True) -> MaskResult:
    tokens = _Tokens({k.lower(): v for k, v in (hints or {}).items()})
    known: dict[str, str] = {}

    # Pass 1: structured fields -> collect known values (so free text is masked consistently)
    def collect(obj: Any, key: str | None = None) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                collect(v, str(k).lower())
        elif isinstance(obj, list):
            for v in obj:
                collect(v, key)
        elif isinstance(obj, str) and key in STRUCTURED_FIELDS and obj.strip():
            for part in re.split(r"\s*[;,|]\s*|\s+/\s+", obj.strip()):
                if part:
                    known[_normalise(part)] = STRUCTURED_FIELDS[key]

    collect(record)
    # The client is identified from the registry (tenant id, domain or name) and treated as a known value.
    client = registry.identify(record)
    if client:
        known[client.name] = "CLIENT"
        for alias in client.aliases:
            known[alias] = "CLIENT"

    names, domains = registry.all_names(), registry.all_domains()

    def mask_value(value: Any, key: str | None = None) -> Any:
        if isinstance(value, dict):
            return {k: mask_value(v, str(k).lower()) for k, v in value.items()}
        if isinstance(value, list):
            return [mask_value(v, key) for v in value]
        if not isinstance(value, str) or not value.strip():
            return value
        if key in SAFE_FIELDS:
            return value
        text = _normalise(value)
        if key in STRUCTURED_FIELDS:
            parts = re.split(r"(\s*[;,|]\s*|\s+/\s+)", text)
            return "".join(p if re.fullmatch(r"\s*[;,|]\s*|\s+/\s+", p) or not p.strip()
                           else tokens.token(STRUCTURED_FIELDS[key], p) for p in parts)
        spans = _known_value_spans(text, known)
        # Titles are detection-rule names: no name/organisation NER on them (as in the extraction guardrail).
        spans += D.detect(text, client_names=names, client_domains=domains, person_ner=person_ner and key not in TITLE_FIELDS)
        return _apply_spans(text, spans, tokens)

    # Pass 2: every value detected anywhere becomes known, so it is masked in every field consistently.
    def discover(obj: Any, key: str | None = None) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                discover(v, str(k).lower())
        elif isinstance(obj, list):
            for v in obj:
                discover(v, key)
        elif isinstance(obj, str) and obj.strip() and key not in SAFE_FIELDS and key not in STRUCTURED_FIELDS:
            for sp in D.detect(_normalise(obj), client_names=names, client_domains=domains,
                               person_ner=person_ner and key not in TITLE_FIELDS):
                if len(sp.value) >= 3 and sp.kind not in ("URLPATH",):
                    known.setdefault(sp.value, sp.kind)

    discover(record)

    masked = mask_value(record)
    if client:
        masked["client"] = tokens.token("CLIENT", client.name)
    result = MaskResult(masked=masked, vault=tokens.vault, kinds=sorted({v[0] for v in tokens.vault.values()}))
    assert_clean(masked, result.vault, registry, person_ner=person_ner)
    return result


def assert_clean(masked: Any, vault: dict[str, tuple[str, str, str | None]], registry: ClientRegistry,
                 *, person_ner: bool = True) -> None:
    """Fail closed: no vault value may remain in any field, and the detectors must find nothing new."""
    leaks: list[str] = []
    values = [(kind, value) for kind, value, _ in vault.values() if len(value) >= 4]

    def check(obj: Any, key: str | None = None) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                check(v, str(k).lower())
        elif isinstance(obj, list):
            for v in obj:
                check(v, key)
        elif isinstance(obj, str) and key not in SAFE_FIELDS:
            plain = TOKEN_RE.sub(" ", obj)
            for kind, value in values:
                if re.search(rf"(?i)(?<![\w]){re.escape(value)}(?![\w])", plain):
                    leaks.append(f"{kind} value still present in '{key}'")
            for sp in D.detect(obj, client_names=registry.all_names(), client_domains=registry.all_domains(), person_ner=False):
                if sp.kind in {"EMAIL", "IP", "SECRET", "PHONE", "GOVID", "FINANCIAL", "MAC", "CLIENT", "DOMAIN"}:
                    leaks.append(f"residual {sp.kind} in '{key}'")

    check(masked)
    if leaks:
        raise MaskingError("; ".join(sorted(set(leaks))))


def mask_free_text(text: str, registry: ClientRegistry, *, person_ner: bool = True) -> str:
    """Mask a standalone text (history documents, playbooks) with generic tokens. Not reversible."""
    tokens = _Tokens({})
    norm = _normalise(text)
    spans = D.detect(norm, client_names=registry.all_names(), client_domains=registry.all_domains(), person_ner=person_ner)
    masked = _apply_spans(norm, spans, tokens)
    # Strip numbering so history tokens never collide with an incident's own tokens.
    return TOKEN_RE.sub(lambda m: f"[{m.group(1)}{':' + m.group(3) if m.group(3) else ''}]", masked)


def detokenize(value: Any, vault: dict[str, str]) -> Any:
    """Replace tokens with real values (only for authorised analyst views). vault: token-without-hint -> value."""
    if isinstance(value, dict):
        return {k: detokenize(v, vault) for k, v in value.items()}
    if isinstance(value, list):
        return [detokenize(v, vault) for v in value]
    if isinstance(value, str) and "[" in value:
        return TOKEN_RE.sub(lambda m: vault.get(f"[{m.group(1)}_{m.group(2)}]", m.group(0)), value)
    return value


def strip_hint(token: str) -> str:
    m = TOKEN_RE.fullmatch(token)
    return f"[{m.group(1)}_{m.group(2)}]" if m else token
