"""Personal-data detectors.

Every detector returns spans (start, end, kind, value). The tokenizer resolves overlaps and replaces each
span with a reversible token. Coverage: people, organisations, network/device identifiers, locations,
government / financial numbers, dates of birth and secrets. Attack descriptors (MITRE ids, CVEs, hashes,
rule names, incident ids, severities, timestamps) are deliberately kept.

The structured-PII patterns, obfuscation handling (full-width / zero-width characters, defanged IPs and
e-mails) and the Presidio PERSON filter come from the data-extraction guardrail (vendor/extraction).
"""
from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

import phonenumbers
from dataclasses import dataclass

from app.vendor.extraction.guardrails import pii_masking as X  # existing guardrail (regexes, Presidio, filters)


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str
    value: str
    priority: int = 50  # higher wins on overlap


# --------------------------------------------------------------------------- protected (never masked)
# Identifiers that describe the attack or the ticket, not a person.
PROTECTED_RE = re.compile(
    r"\b(?:"
    r"CVE-\d{4}-\d{4,7}"  # CVEs
    r"|T\d{4}(?:\.\d{3})?"  # MITRE technique ids
    r"|TA\d{4}"  # MITRE tactics
    r"|(?:INC|ALT|CASE|HC|PB|SIR|INV)-[A-Z0-9-]+"  # ticket / playbook / case ids
    r"|[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}"  # MD5 / SHA1 / SHA256 file hashes (IOCs)
    r"|RAPID7_[A-Z_]+|MICROSOFT_[A-Z_]+"  # product codes
    r"|Initial Access|Execution|Persistence|Privilege Escalation|Defense Evasion|Defence Evasion|Credential Access"
    r"|Discovery|Lateral Movement|Collection|Command and Control|Exfiltration|Impact|Reconnaissance|Resource Development"
    r")\b",
    re.I,
)

# Organisations that are security vendors/products, never clients.
VENDOR_ORGS = {
    "microsoft", "google", "amazon", "aws", "azure", "rapid7", "insightidr", "sentinel", "defender", "okta",
    "crowdstrike", "palo alto", "cisco", "fortinet", "splunk", "elastic", "github", "slack", "zoom", "teams",
    "outlook", "office 365", "sharepoint", "onedrive", "entra", "active directory", "kubernetes", "docker",
    "mitre", "nist", "cisa", "virustotal", "tor", "cloudflare", "akamai", "apple", "android", "ios", "windows",
    "linux", "powershell", "soc", "siem", "edr", "xdr", "vpn", "mfa", "sso",
}

# --------------------------------------------------------------------------- secrets
SECRET_PATTERNS: list[tuple[re.Pattern, str]] = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----"), "SECRET"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "SECRET"),  # JWT
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "SECRET"),  # AWS access key id
    (re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"), "SECRET"),  # Google API key
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}\b"), "SECRET"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "SECRET"),  # Slack
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "SECRET"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"), "SECRET"),
]
# key=value style credentials: mask only the value part
CREDENTIAL_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|pass|secret|client_secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|"
    r"auth[_-]?token|session[_-]?id|cookie|private[_-]?key|connection[_-]?string)\b\s*[:=]\s*(\"[^\"]+\"|'[^']+'|[^\s,;]+)"
)
URL_CREDENTIALS_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://([^/\s:@]+):([^/\s@]+)@")

# --------------------------------------------------------------------------- network / device
EMAIL_RE = X._EMAIL_RE
IPV4_RE = X._IPV4_CANDIDATE_RE
IPV6_RE = X._IPV6_CANDIDATE_RE
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
GUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
SID_RE = re.compile(r"\bS-1-\d+(?:-\d+){2,}\b")
URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'\])]*[^\s<>\"'\]).,;:!?]")
HOSTNAME_RE = X._HOSTNAME_RE  # machine names like WS-FIN-014, AMERI-SRV-36
DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")
USER_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\users\\|/home/|/users/)([^\\/\s\"']+)")
SERIAL_RE = re.compile(r"(?i)\b(?:serial(?:\s*(?:no|number))?|s/n|device[_ ]?id|imei)\s*[:#=]?\s*([A-Z0-9-]{6,})")

# --------------------------------------------------------------------------- people / accounts
# j.mehta, t.nair, rohan.rao, adm-pkumar, svc_sql, admin_ops ... (not when followed by a real TLD)
USERNAME_RE = re.compile(
    r"(?<![\w@.\\/-])(?:"
    r"[a-z]{1,20}\.[a-z]{2,20}(?:\d{0,4})"  # first.last / f.last
    r"|(?:adm|admin|svc|srv|sa|usr|test|ext|da)[-_.][a-z0-9_.-]{2,30}"  # admin / service accounts
    r"|[a-z]{2,15}_[a-z]{2,15}\d{0,3}"  # snake_case account names
    r")(?![\w@-]|\.[a-z])"
)
# Context: "user X", "account X", "username: X", "logged in as X", "by X"
CONTEXT_ACCOUNT_RE = re.compile(
    r"(?i)\b(?:user(?:name)?|account|login|logon|samaccountname|upn|principal|signed in as|logged in as|owner|actor)\b"
    r"\s*[:=]?\s*['\"]?([A-Za-z0-9][\w.\-\\]{2,63})"
)
EMPLOYEE_ID_RE = re.compile(r"(?i)\b(?:employee|emp|staff|badge)\s*(?:id|no|number|#)\s*[:#=]?\s*([A-Z0-9-]{3,})")

# --------------------------------------------------------------------------- government / financial / dates
SSN_RE = X._SSN_RE
AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
PASSPORT_RE = re.compile(r"(?i)\bpassport\s*(?:no|number|#)?\s*[:#=]?\s*([A-Z][0-9]{7,8})\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
BANK_ACCT_RE = re.compile(r"(?i)\b(?:account|a/c|acct)\s*(?:no|number|#)\s*[:#=]?\s*(\d{6,18})\b")
DOB_RE = re.compile(r"(?i)\b(?:dob|date of birth|born(?: on)?)\s*[:=]?\s*(\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})")
STREET_RE = re.compile(
    r"(?i)\b\d{1,5}\s+(?:[A-Z][a-z]+\s){1,4}(?:street|st|road|rd|avenue|ave|lane|ln|boulevard|blvd|drive|dr|nagar|marg|colony)\b\.?"
)
GEO_RE = re.compile(r"(?<![\d.])-?\d{1,3}\.\d{3,7},\s*-?\d{1,3}\.\d{3,7}(?![\d.])")


def _luhn_ok(number: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", number)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _protected_ranges(text: str) -> list[tuple[int, int]]:
    return [(m.start(), m.end()) for m in PROTECTED_RE.finditer(text)]


def _inside(r: list[tuple[int, int]], s: int, e: int) -> bool:
    return any(a <= s and e <= b for a, b in r)


def _is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


# Security vocabulary that looks like snake_case / dotted names but is not an account.
_NOT_ACCOUNTS = re.compile(
    r"(?i)^(?:pass_the_hash|pass_the_ticket|brute_force|sql_injection|command_and_control|privilege_escalation|"
    r"lateral_movement|initial_access|defense_evasion|credential_access|e\.g|i\.e|etc\.|vs\.|no\.|"
    r"alert_id|incident_id|tenant_id|source_ip|dest_ip|user_role|file_name|true_positive|false_positive|needs_review|"
    r"[a-z]+\.(?:exe|dll|ps1|bat|cmd|vbs|js|py|sh|zip|rar|7z|docx?|xlsx?|pptx?|pdf|txt|log|csv|json|xml|html?|php|aspx?|jsp|msi|iso|img|lnk|hta|jar))$"
)


def detect(text: str, *, client_names: list[str] | None = None, client_domains: list[str] | None = None,
           person_ner: bool = True) -> list[Span]:
    """Find personal data in free text. Input should already be NFKC-normalised and refanged."""
    spans: list[Span] = []
    if not text:
        return spans
    protected = _protected_ranges(text)

    def add(s: int, e: int, kind: str, prio: int = 50) -> None:
        if s >= e or _inside(protected, s, e):
            return
        spans.append(Span(s, e, kind, text[s:e], prio))

    # Secrets (highest priority - mask the whole thing)
    for rx, kind in SECRET_PATTERNS:
        for m in rx.finditer(text):
            add(m.start(), m.end(), kind, 100)
    for m in CREDENTIAL_KV_RE.finditer(text):
        if not m.group(2).startswith("["):  # already a token
            add(m.start(2), m.end(2), "SECRET", 100)
    for m in URL_CREDENTIALS_RE.finditer(text):
        add(m.start(1), m.end(1), "USER", 95)
        add(m.start(2), m.end(2), "SECRET", 100)

    # Structured identifiers
    for m in EMAIL_RE.finditer(text):
        add(m.start(), m.end(), "EMAIL", 90)
    for rx in X._OBF_EMAIL_RES:
        for m in rx.finditer(text):
            add(m.start(), m.end(), "EMAIL", 90)
    for m in URL_RE.finditer(text):
        url = m.group(0)
        host_m = re.match(r"(?i)[a-z]+://(?:[^/@\s]+@)?([^/:?#\s]+)", url)
        host = (host_m.group(1) if host_m else "").lower()
        if _is_sensitive_host(host, client_domains) or _is_lookalike(host, client_names):
            add(m.start(), m.end(), "URL", 98)
        else:
            rest = m.start() + (host_m.end() if host_m else len(url))
            # keep scheme + external host (an indicator); mask path/query (can carry ids, e-mails, tokens)
            while rest < m.end() and url[rest - m.start()] in ":0123456789":
                rest += 1
            if m.end() - rest > 1:
                add(rest, m.end(), "URLPATH", 98)
            protected.append((m.start(), rest))
    for m in IPV4_RE.finditer(text):
        if _is_valid_ip(m.group(0)):
            add(m.start(), m.end(), "IP", 88)
    for m in IPV6_RE.finditer(text):
        if m.group(0).strip(":") and _is_valid_ip(m.group(0)):
            add(m.start(), m.end(), "IP", 88)
    for m in MAC_RE.finditer(text):
        add(m.start(), m.end(), "MAC", 87)
    for m in GUID_RE.finditer(text):
        add(m.start(), m.end(), "ID", 86)
    for m in SID_RE.finditer(text):
        add(m.start(), m.end(), "ID", 86)
    for m in USER_PATH_RE.finditer(text):
        add(m.start(1), m.end(1), "USER", 84)
    for m in SERIAL_RE.finditer(text):
        add(m.start(1), m.end(1), "DEVICE", 80)
    for m in EMPLOYEE_ID_RE.finditer(text):
        add(m.start(1), m.end(1), "ID", 80)

    # Government / financial / dates of birth / addresses / coordinates
    for m in SSN_RE.finditer(text):
        add(m.start(), m.end(), "GOVID", 83)
    for m in AADHAAR_RE.finditer(text):
        add(m.start(), m.end(), "GOVID", 70)
    for m in PAN_RE.finditer(text):
        add(m.start(), m.end(), "GOVID", 83)
    for m in PASSPORT_RE.finditer(text):
        add(m.start(1), m.end(1), "GOVID", 83)
    for m in IBAN_RE.finditer(text):
        add(m.start(), m.end(), "FINANCIAL", 82)
    for m in CARD_RE.finditer(text):
        if _luhn_ok(m.group(0)):
            add(m.start(), m.end(), "FINANCIAL", 82)
    for m in BANK_ACCT_RE.finditer(text):
        add(m.start(1), m.end(1), "FINANCIAL", 82)
    for m in DOB_RE.finditer(text):
        add(m.start(1), m.end(1), "DOB", 82)
    for m in STREET_RE.finditer(text):
        add(m.start(), m.end(), "LOCATION", 75)
    for m in GEO_RE.finditer(text):
        add(m.start(), m.end(), "LOCATION", 75)

    # Phone numbers: libphonenumber's matcher (handles numbers at the end of a sentence), then the
    # existing guardrail detector as a second net.
    for region in ("IN", "US", "GB", "AU", "AE", "SG"):
        try:
            for match in phonenumbers.PhoneNumberMatcher(text, region, leniency=phonenumbers.Leniency.VALID):
                add(match.start, match.end, "PHONE", 60)
        except Exception:  # pragma: no cover
            pass
    for m in X._PHONE_CANDIDATE_RE.finditer(text):
        masked, found = X._mask_phone_candidates(m.group(0))
        if found:
            add(m.start(), m.end(), "PHONE", 60)

    # Clients (registry) and client domains
    for name in client_names or []:
        for m in re.finditer(rf"(?i)(?<!\w){re.escape(name)}(?!\w)", text):
            add(m.start(), m.end(), "CLIENT", 92)
    for dom in client_domains or []:
        for m in re.finditer(rf"(?i)(?<![\w.-])(?:[a-z0-9-]+\.)*{re.escape(dom)}(?![\w-])", text):
            add(m.start(), m.end(), "DOMAIN", 89)

    # Domains: client / internal ones are personal (masked); other external domains are attack indicators (kept).
    for m in DOMAIN_RE.finditer(text):
        dom = m.group(0).lower()
        if not _has_real_tld(dom) or _inside(protected, m.start(), m.end()):
            continue
        if _is_sensitive_host(dom, client_domains) or _is_lookalike(dom, client_names):
            add(m.start(), m.end(), "HOST" if dom.rsplit(".", 1)[-1] in _INTERNAL_TLDS else "DOMAIN", 89)
        else:
            protected.append((m.start(), m.end()))  # external indicator domain: keep

    # Machine hostnames (e.g. WS-FIN-014)
    for m in HOSTNAME_RE.finditer(text):
        add(m.start(), m.end(), "HOST", 70)

    # Accounts
    for m in USERNAME_RE.finditer(text):
        v = m.group(0)
        if _NOT_ACCOUNTS.match(v) or DOMAIN_RE.fullmatch(v) and _has_real_tld(v):
            continue
        add(m.start(), m.end(), "USER", 65)
    for m in CONTEXT_ACCOUNT_RE.finditer(text):
        v = m.group(1)
        if _NOT_ACCOUNTS.match(v) or v.lower() in _COMMON_WORDS:
            continue
        looks_like_account = bool(re.search(r"[._\\\-\d]", v)) or (v.islower() and len(v) >= 5)
        if not looks_like_account:
            continue  # "Login Time", "Account Lockout" ...
        add(m.start(1), m.end(1), "USER", 62)

    # A "phone number" that overlaps an IP, host name, e-mail, URL or id is a false match
    # (e.g. "0231 (10.20.4.31" from "WS-HB-0231 (10.20.4.31)"): the other detector owns that text.
    owners = [x for x in spans if x.kind in ("IP", "HOST", "MAC", "ID", "DEVICE", "EMAIL", "URL", "URLPATH", "DOMAIN")]
    spans[:] = [x for x in spans if x.kind != "PHONE" or not any(x.start < o.end and o.start < x.end for o in owners)]

    # Names, organisations and locations via NER (Presidio + spaCy), with SOC-vocabulary filters
    if person_ner:
        spans.extend(_ner_spans(text, protected))
    return spans


_REAL_TLDS = {
    "com", "net", "org", "io", "co", "in", "uk", "us", "de", "nl", "fr", "ru", "cn", "jp", "au", "ca", "info", "biz",
    "xyz", "top", "site", "online", "app", "dev", "cloud", "ai", "me", "tv", "cc", "gov", "edu", "mil", "int",
    "example", "local", "internal", "corp", "lan", "test", "onion", "su", "br", "es", "it", "pl", "ua", "ir", "kp",
}


_INTERNAL_TLDS = {"local", "internal", "corp", "lan", "intranet", "home", "localdomain", "ad"}


def _is_lookalike(host: str, client_names: list[str] | None) -> bool:
    """External host that embeds a client's name (e.g. helios-bank-secure.top): it names the client, so mask it whole."""
    flat = re.sub(r"[^a-z0-9]", "", host.lower())
    for n in client_names or []:
        key = re.sub(r"[^a-z0-9]", "", n.lower())
        if len(key) >= 4 and key in flat:
            return True
    return False


def _is_sensitive_host(host: str, client_domains: list[str] | None) -> bool:
    host = host.lower().strip(".")
    if not host:
        return False
    if _is_valid_ip(host):
        return True
    if host.rsplit(".", 1)[-1] in _INTERNAL_TLDS or "." not in host:
        return True
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in client_domains or [])


def _has_real_tld(value: str) -> bool:
    return value.rsplit(".", 1)[-1].lower() in _REAL_TLDS


_COMMON_WORDS = {
    "the", "and", "for", "with", "from", "was", "were", "has", "had", "account", "accounts", "user", "users", "login",
    "logins", "logon", "attempts", "activity", "session", "sessions", "admin", "service", "unknown", "none", "null",
    "privileged", "standard", "guest", "multiple", "successful", "failed", "detected", "created", "added", "removed",
    "changed", "disabled", "enabled", "locked", "reset", "compromise", "compromised", "takeover", "is", "in", "on",
}


IT_GROUP_TERMS = re.compile(
    r"(?i)^(?:domain admins?|enterprise admins?|schema admins?|administrators?|local admins?|global admins?|"
    r"help ?desk|service ?desk|security team|it team|soc team|network team|users?|guests?|everyone|authenticated users|"
    r"laptop|desktop|workstation|server|domain controller|exchange|mailbox|inbox|endpoint|firewall|proxy|gateway|"
    r"defender(?: for \w+)?|security center|threat intelligence|incident response|blue team|red team)$"
)
CONTEXT_NAME_RE = re.compile(
    r"(?:\b(?:by|from|to|contact|cc|analyst|manager|assigned to|escalated to|reported by|approved by|owner|"
    r"Mr\.?|Ms\.?|Mrs\.?|Dr\.?)\s+)([A-Z][a-z]+(?:\s+[A-Z][a-z]+|\s+[A-Z]\.){1,2})"
)


# Generic role / security words that NER sometimes tags as a name or organisation at the start of a sentence.
GENERIC_WORDS = {
    "attacker", "attackers", "adversary", "adversaries", "actor", "actors", "threat actor", "victim", "victims", "user",
    "users", "analyst", "analysts", "administrator", "admin", "operator", "employee", "employees", "customer", "client",
    "malware", "ransomware", "phishing", "spoofing", "click-jacking", "clickjacking", "ui redress", "quantum",
    "harvest", "decrypt", "sender", "recipient", "requester", "approver", "owner", "insider", "intruder", "hacker",
    "service account", "bot", "scanner", "crawler", "partner", "vendor", "supplier", "manager", "team", "soc",
}


@lru_cache
def _spacy_models():
    import spacy

    from app.core.config import get_settings

    models = []
    for name in get_settings().ner_models:
        try:
            models.append(spacy.load(name))
        except OSError as exc:
            raise RuntimeError(
                f"Personal-data masking blocked: spaCy model '{name}' is not installed. Run: python -m spacy download {name}"
            ) from exc
    if not models:
        raise RuntimeError("Personal-data masking blocked: no NER model configured (NER_MODELS).")
    return models


def _ner_spans(text: str, protected: list[tuple[int, int]]) -> list[Span]:
    """Names, locations and organisations: union of all configured spaCy models (privacy first)."""
    out: list[Span] = []
    for nlp in _spacy_models():
        for ent in nlp(text).ents:
            s, e, span = ent.start_char, ent.end_char, ent.text
            if _inside(protected, s, e) or IT_GROUP_TERMS.match(span.strip()) or span.lower() in VENDOR_ORGS:
                continue
            if span.lower().strip(" .,:;'\"") in GENERIC_WORDS:
                continue
            if PROTECTED_RE.fullmatch(span.strip()):
                continue
            if ent.label_ == "PERSON":
                if X._is_false_person(span):
                    continue
                out.append(Span(s, e, "PERSON", span, 55))
            elif ent.label_ in {"GPE", "LOC", "FAC"}:
                if X._ALERT_VOCAB_RE.fullmatch(span):
                    continue
                out.append(Span(s, e, "LOCATION", span, 50))
            elif ent.label_ == "ORG":
                if not any(tok.pos_ == "PROPN" for tok in ent):
                    continue  # capitalised verbs/nouns at the start of a clause are not organisations
                low = span.lower().strip()
                if any(v in low for v in VENDOR_ORGS) or X._ALERT_VOCAB_RE.fullmatch(span):
                    continue
                if X._SOC_TECHNICAL_TERMS_RE.search(span) or len(low) < 3 or not any(c.isupper() for c in span):
                    continue
                if re.fullmatch(r"[A-Z]{2,5}", span.strip()) or any(IT_GROUP_TERMS.match(w) for w in span.split()):
                    continue  # short acronyms (DOB, PAN, MAC) and device words are not organisations
                out.append(Span(s, e, "ORG", span, 45))
    for m in CONTEXT_NAME_RE.finditer(text):
        name = m.group(1)
        if not IT_GROUP_TERMS.match(name) and not X._is_false_person(name) and name.lower() not in VENDOR_ORGS:
            out.append(Span(m.start(1), m.end(1), "PERSON", name, 56))
    return out
