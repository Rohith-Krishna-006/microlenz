"""Input / output PII masking with dual folders (masked + unmasked).

LLM only sees masked data. Titles and malware names are protected; hostnames are masked.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import unicodedata
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
MASKED_DIR = BASE_DIR / "masked"
UNMASKED_DIR = BASE_DIR / "unmasked"
SOC_MASKED_DIR = MASKED_DIR / "soc"
NON_SOC_MASKED_DIR = MASKED_DIR / "non_soc"
SOC_UNMASKED_DIR = UNMASKED_DIR / "soc"
NON_SOC_UNMASKED_DIR = UNMASKED_DIR / "non_soc"

try:
    import phonenumbers
except Exception:
    phonenumbers = None

try:
    from presidio_analyzer import AnalyzerEngine
    from presidio_anonymizer import AnonymizerEngine
    from presidio_analyzer.nlp_engine import NlpEngineProvider

    _provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": "en_core_web_sm"}],
        }
    )
    _analyzer = AnalyzerEngine(nlp_engine=_provider.create_engine(), supported_languages=["en"])
    _anonymizer = AnonymizerEngine()
    PRESIDIO_OK = True
except Exception:
    _analyzer = _anonymizer = None
    PRESIDIO_OK = False

# PERSON/LOCATION often false-positive on SOC text — filter heavily
PII_ENTITIES = [
    "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD", "US_SSN",
    "PERSON", "IP_ADDRESS", "IBAN_CODE",
]

KEEP_IP_FOR_ANALYSIS = False  # Mask IP addresses before any phone-number detection.

# Never treat these as PERSON (alert types, techniques, products)
_SOC_TERM_BLOCK = re.compile(
    r"^(cryptominer|ransomware|malware|phishing|beaconing|wiper|rootkit|"
    r"spyware|adware|trojan|backdoor|exploit|ransomware|lateral|movement|"
    r"bruteforce|brute.?force|pass.?the.?hash|pass.?the.?ticket|skeleton|"
    r"webshell|web.?shell|miner|c2|cnc|mimikatz|cobalt|empire|"
    r"sql.?injection|xss|ssrf|lfi|rfi|rdp|smb|vpn|mfa|oauth|"
    r"defender|sentinel|rapid7|azure|microsoft|office.?365)$",
    re.I,
)

_EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_IPV4_CANDIDATE_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.(?=\d))")
_PHONE_RE = re.compile(
    r"(?<![\w.])(?:\+\d{1,3}[ -]?)?(?:\(?\d{2,4}\)?[ -]?)?\d{3,4}[ -]?\d{3,4}(?![\w.])"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
# hostname / domain — protect from PERSON
_HOST_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,}|xyz|local|internal)\b",
    re.I,
)

# Security vocabulary and common file/data formats must never be treated as PERSON.
# These are protected before NER, then restored verbatim afterwards.
_SOC_TECHNICAL_TERMS_RE = re.compile(
    r"\b(?:"
    r"skeleton\s+key(?:\s+attack)?|cryptminer|cryptominer|ransomware|malware|"
    r"phishing|beaconing|wiper|rootkit|spyware|adware|trojan|backdoor|exploit|"
    r"lateral\s+movement|brute.?force|pass.?the.?hash|pass.?the.?ticket|"
    r"web.?shell|miner|mimikatz|cobalt(?:\s+strike)?|empire|sql.?injection|"
    r"xss|ssrf|lfi|rfi|rdp|smb|vpn|mfa|oauth|defender|sentinel|rapid7|azure|"
    r"microsoft|office.?365|json|xml|csv|pdf|yaml|yml|html|http|https|api|"
    r"ioc|siem|edr|xdr|lsass|kerberos|ntlm|powershell|python|bash"
    r")\b",
    re.I,
)
# Machine/device hostnames must be masked in LLM-facing text, not merely
# protected from PERSON NER. Examples: AMERI-SRV-36, AMERI-LT-695, server-01.
_HOSTNAME_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?=[A-Za-z0-9-]*\d)[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+(?![A-Za-z0-9_])",
    re.I,
)
_HOST_FIELD_RE = re.compile(r"(?:^|[_\-])(host|hostname|host_name|computer|device_name|machine_name)(?:$|[_\-])", re.I)
# Candidate spans are accepted as phone numbers only when they contain 10-15 digits.
_PHONE_CANDIDATE_RE = re.compile(r"(?<![\w.])\+?\d[\d\s().-]{7,}\d(?![\w.])")

def _protect_spans(text: str, pattern: re.Pattern, prefix: str = "SOCPROT") -> tuple[str, dict[str, str]]:
    protected: dict[str, str] = {}

    def repl(m: re.Match[str]) -> str:
        token = f"⟦{prefix}{len(protected):04d}⟧"
        protected[token] = m.group(0)
        return token

    return pattern.sub(repl, text), protected

def _restore(text: str, protected: dict[str, str]) -> str:
    for token, val in protected.items():
        text = text.replace(token, val)
    return text

def _protect_ipv4_addresses(text: str) -> tuple[str, dict[str, str]]:
    protected: dict[str, str] = {}

    def replace(match: re.Match[str]) -> str:
        candidate = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            return candidate
        token = f"SOCIPKEEP{len(protected):04d}X"
        protected[token] = candidate
        return token

    return _IPV4_CANDIDATE_RE.sub(replace, text), protected

def _mask_ipv4_addresses(text: str) -> tuple[str, bool]:
    found = False

    def replace(match: re.Match[str]) -> str:
        nonlocal found
        candidate = match.group(0)
        try:
            ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            return candidate
        found = True
        return "<IP_ADDRESS>"

    return _IPV4_CANDIDATE_RE.sub(replace, text), found

def _is_false_person(span: str) -> bool:
    """Reject obvious SOC vocabulary, formats, and machine identifiers as PERSON."""
    s = (span or "").strip()
    if not s:
        return True
    if _SOC_TECHNICAL_TERMS_RE.fullmatch(s):
        return True
    compact = re.sub(r"\s+", " ", s).strip()
    if _SOC_TECHNICAL_TERMS_RE.fullmatch(compact):
        return True
    if _HOSTNAME_RE.fullmatch(s) and s.upper() == s:
        return True
    if "." in s and " " not in s:
        return True
    words = re.findall(r"[A-Za-z0-9]+", s)
    if words and all(w.lower() in _ALERT_VOCAB for w in words):
        return True  # e.g. "Email Spoofing" is an alert type, not a person
    # A single technical token is more likely an alert/product term than a person's name.
    if " " not in s and (s.islower() or (s[0].isupper() and s[1:].islower())):
        if len(s) <= 3:
            return True
    return False


def _mask_hostname_spans(text: str) -> tuple[str, bool]:
    found = False
    def replace(match: re.Match[str]) -> str:
        nonlocal found
        found = True
        return "<HOSTNAME>"
    return _HOSTNAME_RE.sub(replace, text), found


# ---------------------------------------------------------------------------
# Obfuscation-resistant masking helpers (zero-width / full-width characters,
# defanged IPs and e-mails, IPv6) and alert-type vocabulary protection.
# ---------------------------------------------------------------------------
def _normalise_text(text: str) -> str:
    """NFKC-normalise (full-width -> ASCII) and drop invisible format characters (zero-width etc.)."""
    t = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in t if unicodedata.category(ch) != "Cf")

_DEFANGED_DOT_RE = re.compile(r"(?<=\d)\s*[\[\(\{]\s*(?:\.|dot)\s*[\]\)\}]\s*(?=\d)", re.I)

def _refang_ip_dots(text: str) -> str:
    """66[.]172[.]41[.]7 -> 66.172.41.7 so the normal IP masker can see it."""
    return _DEFANGED_DOT_RE.sub(".", text)

_BR_DOT = r"(?:\s*[\[\(\{]\s*(?:dot|\.)\s*[\]\)\}]\s*|\.)"
_BR_AT = r"\s*[\[\(\{]\s*at\s*[\]\)\}]\s*"
_OBF_EMAIL_RES = (
    # bob[at]corp[.]com / bob(at)corp.com / bob [at] corp [dot] com
    re.compile(rf"\b[\w%+-]+(?:{_BR_DOT}[\w%+-]+)*{_BR_AT}[A-Za-z0-9-]+(?:{_BR_DOT}[A-Za-z0-9-]+)+\b", re.I),
    # bob@corp[.]com / bob@corp(dot)com
    re.compile(r"\b[\w%+-]+(?:\.[\w%+-]+)*\s*@\s*[A-Za-z0-9-]+(?:\s*[\[\(\{]\s*(?:dot|\.)\s*[\]\)\}]\s*[A-Za-z0-9-]+)+\b", re.I),
    # bob @ corp . com  (spaces on both sides of @ and of every dot)
    re.compile(r"\b[\w%+-]+(?:\.[\w%+-]+)*\s+@\s+[A-Za-z0-9-]+(?:\s+\.\s+[A-Za-z0-9-]+)+\b"),
)

def _mask_obfuscated_emails(text: str) -> tuple[str, bool]:
    found = False
    for pattern in _OBF_EMAIL_RES:
        text, n = pattern.subn("<EMAIL_ADDRESS>", text)
        found = found or n > 0
    return text, found

_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3})(?![\w:])"
)

def _mask_ipv6_addresses(text: str) -> tuple[str, bool]:
    found = False

    def replace(match: re.Match[str]) -> str:
        nonlocal found
        candidate = match.group(0)
        if not candidate.strip(":"):
            return candidate
        try:
            ipaddress.IPv6Address(candidate)  # rejects times (10:30:15), MACs and other colon strings
        except ValueError:
            return candidate
        found = True
        return "<IP_ADDRESS>"

    return _IPV6_CANDIDATE_RE.sub(replace, text), found

# Alert-type words (e.g. "Email Spoofing") must never be read as a person's name by the NER model.
_ALERT_VOCAB = frozenset("""
email e-mail mail mailbox spoofing spoofed exfiltration exfiltrate forward forwarding auto based takeover compromise compromised
credential credentials password passwords spraying spray stuffing brute force session sessions hijacking cookie cookies theft token tokens
privilege escalation persistence reconnaissance scanning scan port network tunnelling tunneling dns injection traversal redirect open
cross site scripting server side request forgery remote file inclusion local tampering clearing log logs process mass download downloads
encryption stage detection fileless memory macro malware office documents document npm pypi package malicious suspicious unusual anomalous
impossible travel login signin sign access unauthorized unauthorised admin administrative api group membership modification shadow copy deletion
uac bypass powershell encoded downgrade sharepoint onedrive drive calendar meeting invite phishing spear adversary middle aitm consent relay
ticket hash golden silver kerberoasting pass the lateral movement beaconing communication command control c2 vpn rdp smb mfa fatigue push bombing
ransomware wiper cryptominer miner trojan backdoor rootkit spyware azure defender identity endpoint cloud apps protection rapid7 insightidr
sentinel waf firewall web application sql xss ssrf lfi rfi bec business via attack activity alert incident event events by of in to and or on
vssadmin wmic psexec mimikatz certutil bitsadmin rundll32 regsvr32 mshta netsh schtasks wevtutil nltest cscript wscript msiexec sysmon lsass ntds dcsync bloodhound
""".split())
_ALERT_VOCAB_RE = re.compile(
    r"\b(?:" + "|".join(sorted((re.escape(w) for w in _ALERT_VOCAB if len(w) > 3), key=len, reverse=True)) + r")\b",
    re.I,
)

def _mask_phone_candidates(text: str) -> tuple[str, bool]:
    found = False
    def replace(match: re.Match[str]) -> str:
        nonlocal found
        candidate = match.group(0)
        digits = re.sub(r"\D", "", candidate)
        if not 10 <= len(digits) <= 15:
            return candidate
        # A leading ISO date ("2026-10-29 12:30") is a timestamp, not a phone number.
        if re.match(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?!\d)", candidate.strip()):
            return candidate
        # Do not reinterpret common date/time strings as phone numbers.
        if re.fullmatch(r"\d{4}[-/.]\d{1,2}[-/.]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?", candidate.strip()):
            return candidate
        # When available, use libphonenumber's possibility check to reduce false positives.
        if phonenumbers is not None:
            possible = False
            regions = [None] if candidate.strip().startswith("+") else ["US", "IN", "GB", "CA", "AU"]
            for region in regions:
                try:
                    parsed = phonenumbers.parse(candidate, region)
                    if phonenumbers.is_possible_number(parsed):
                        possible = True
                        break
                except Exception:
                    continue
            if not possible:
                return candidate
        found = True
        return "<PHONE_NUMBER>"
    return _PHONE_CANDIDATE_RE.sub(replace, text), found


def _regex_mask(text: str, keep_ips: bool = KEEP_IP_FOR_ANALYSIS) -> tuple[str, list[str]]:
    """Deterministic masking: IPs first, then validated-length phone candidates."""
    found: list[str] = []
    text = _refang_ip_dots(_normalise_text(text))
    text, obf_email = _mask_obfuscated_emails(text)
    if obf_email:
        found.append("EMAIL_ADDRESS")
    if not keep_ips:
        text, ip_found = _mask_ipv4_addresses(text)
        text, ip6_found = _mask_ipv6_addresses(text)
        if ip_found or ip6_found:
            found.append("IP_ADDRESS")
    else:
        text, protected_ips = _protect_ipv4_addresses(text)
    if _EMAIL_RE.search(text):
        found.append("EMAIL_ADDRESS")
        text = _EMAIL_RE.sub("<EMAIL_ADDRESS>", text)
    if _SSN_RE.search(text):
        found.append("US_SSN")
        text = _SSN_RE.sub("<US_SSN>", text)
    # Mask machine hostnames before checking phone candidates, so suffixes
    # such as -695 are not misidentified as phone numbers.
    text, hostname_found = _mask_hostname_spans(text)
    if hostname_found:
        found.append("HOSTNAME")
    if _CARD_RE.search(text):
        found.append("CREDIT_CARD")
        text = _CARD_RE.sub("<PAYMENT_CARD>", text)
    text, phone_found = _mask_phone_candidates(text)
    if phone_found:
        found.append("PHONE_NUMBER")
    if keep_ips:
        text = _restore(text, protected_ips)
    return text, list(dict.fromkeys(found))


def mask_text(
    text: str,
    keep_ips: bool = KEEP_IP_FOR_ANALYSIS,
    field_name: str | None = None,
) -> tuple[str, list[str]]:
    """Mask structured PII and machine hostnames; use NER for contextual names.

    Security alert titles are treated as labels: PERSON NER is not run on titles.
    SOC vocabulary is protected before NER; machine hostnames are replaced.
    """
    if not text or not isinstance(text, str):
        return text or "", []

    entities: list[str] = []
    # Defeat simple obfuscation first: full-width characters, zero-width characters, 66[.]172[.]41[.]7.
    working = _refang_ip_dots(_normalise_text(text))
    working, obf_email = _mask_obfuscated_emails(working)
    if obf_email:
        entities.append("EMAIL_ADDRESS")

    # IP addresses must be handled before phone patterns. Default is to mask IPs.
    protected_ips: dict[str, str] = {}
    if keep_ips:
        working, protected_ips = _protect_ipv4_addresses(working)
    else:
        working, ip_found = _mask_ipv4_addresses(working)
        working, ip6_found = _mask_ipv6_addresses(working)
        if ip_found or ip6_found:
            entities.append("IP_ADDRESS")

    if _EMAIL_RE.search(working):
        entities.append("EMAIL_ADDRESS")
        working = _EMAIL_RE.sub("<EMAIL_ADDRESS>", working)
    if _SSN_RE.search(working):
        entities.append("US_SSN")
        working = _SSN_RE.sub("<US_SSN>", working)

    # Mask hostnames before phone detection so suffixes like -695 are not
    # candidates. Structured host/hostname fields are fully masked below too.
    working, hostname_found = _mask_hostname_spans(working)
    if hostname_found:
        entities.append("HOSTNAME")
    if _CARD_RE.search(working):
        entities.append("CREDIT_CARD")
        working = _CARD_RE.sub("<PAYMENT_CARD>", working)
    working, phone_found = _mask_phone_candidates(working)
    if phone_found:
        entities.append("PHONE_NUMBER")

    # Protect dotted domains and known SOC terms before NER.
    working, domain_prot = _protect_spans(working, _HOST_RE, "SOCDOM")
    working, soc_term_prot = _protect_spans(working, _SOC_TECHNICAL_TERMS_RE, "SOCTERM")
    working, vocab_prot = _protect_spans(working, _ALERT_VOCAB_RE, "SOCVOC")

    if PRESIDIO_OK and _analyzer and _anonymizer:
        try:
            # Structured PII is already handled above. NER is used only for PERSON.
            results = _analyzer.analyze(text=working, language="en", entities=["PERSON"])
            kept = []
            for r in sorted(results, key=lambda x: (x.start, -(x.end - x.start), -x.score)):
                span = working[r.start:r.end]
                if _is_false_person(span):
                    continue
                if all(r.end <= k.start or r.start >= k.end for k in kept):
                    kept.append(r)
            if kept:
                entities.extend("PERSON" for _ in kept)
                working = _anonymizer.anonymize(text=working, analyzer_results=kept).text
        except Exception as exc:
            # Do not silently claim success when name detection unexpectedly errors.
            raise RuntimeError(f"PII name detection failed: {exc}") from exc

    working = _restore(working, vocab_prot)
    working = _restore(working, soc_term_prot)
    working = _restore(working, domain_prot)
    if keep_ips:
        working = _restore(working, protected_ips)
    return working, list(dict.fromkeys(entities))

def load_raw_source(alert: dict[str, Any], data_dirs: list[Path] | None = None) -> dict[str, Any] | None:
    src = alert.get("source_file")
    if not src:
        return None
    name = Path(str(src)).name
    roots = data_dirs or [BASE_DIR / "data", Path.cwd() / "data", BASE_DIR]
    for root in roots:
        candidate = root / name
        if candidate.is_file():
            try:
                raw = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return raw
                if isinstance(raw, list) and raw and isinstance(raw[0], dict):
                    return raw[0]
            except Exception:
                return None
    return None

def build_unmasked_record(alert: dict[str, Any], raw: dict[str, Any] | None) -> dict[str, Any]:
    unmasked = json.loads(json.dumps(alert, default=str))
    if not raw:
        return unmasked
    for key in ("title", "description", "severity", "product", "type", "timestamp", "alert_id"):
        if key in raw and raw[key] not in (None, ""):
            unmasked[key] = raw[key]
    unmasked["source_raw_restored"] = True
    unmasked["analyst_note"] = "Unmasked from original source file for analyst review"
    return unmasked

def mask_record_recursive(value: Any, field_name: str | None = None) -> tuple[Any, list[str]]:
    """Mask string values throughout an alert, including nested dict/list fields.

    Fail closed when Presidio's PERSON/entity detector is unavailable: regex-only
    masking cannot reliably detect names and must not be treated as complete PII masking.
    """
    if not PRESIDIO_OK or _analyzer is None or _anonymizer is None:
        raise RuntimeError(
            "PII masking blocked: Presidio analyzer/anonymizer with the configured English model is unavailable. "
            "Install requirements and the en_core_web_sm spaCy model before processing alerts for LLM use."
        )
    found: list[str] = []
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            # Preserve stable IDs, classification results, and technical metadata.
            # Apply PII detection to user-/attacker-controlled free-text fields instead.
            key_lower = str(key).lower()
            if _HOST_FIELD_RE.search(key_lower):
                if isinstance(item, str) and item.strip():
                    out[key] = "<HOSTNAME>"
                    found.append("HOSTNAME")
                else:
                    out[key], ents = mask_record_recursive(item, str(key))
                    found.extend(ents)
                continue
            if key_lower in {
                "alert_id",
                "tenant_id",
                "incident_id",
                "timestamp",
                "product",
                "mitre_category",
                "severity",
                "source_format",
                "extraction_method",
                "source_file",
                "classification",
                "initial_classification",
                "final_classification",
                "soc_score",
                "non_soc_score",
                "classification_reason",
                "matched_signals",
                "text_validation_warnings",
                "pii_entities_detected",
                "_pii_masked",
                "_pii_masking_method",
                "_pii_masking_status",
                "_pii_entities_masked",
            }:
                out[key] = item
            else:
                out[key], ents = mask_record_recursive(item, str(key))
                found.extend(ents)
        return out, list(dict.fromkeys(found))
    if isinstance(value, list):
        out = []
        for item in value:
            masked_item, ents = mask_record_recursive(item, field_name)
            out.append(masked_item)
            found.extend(ents)
        return out, list(dict.fromkeys(found))
    if isinstance(value, str):
        masked, ents = mask_text(value, field_name=field_name)
        return masked, ents
    return value, []

def mask_alert(alert: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    """Return masked and unmasked copies. Never reload original source into an already-masked record."""
    already_masked = bool(alert.get("_pii_masked"))
    unmasked = json.loads(json.dumps(alert, default=str))
    # The ingestion pipeline creates the authoritative unmasked copy. For a masked
    # record, do not attempt source-file restoration: that would reintroduce PII.
    if already_masked:
        masked = json.loads(json.dumps(alert, default=str))
        return masked, unmasked, []
    masked, entities = mask_record_recursive(unmasked)
    if isinstance(masked, dict):
        masked["_pii_masked"] = True
        masked["_pii_masking_method"] = "hybrid_rules_and_presidio_person_ner"
    return masked, unmasked, entities

def ensure_folders() -> None:
    for folder in (MASKED_DIR, UNMASKED_DIR, SOC_MASKED_DIR, NON_SOC_MASKED_DIR,
                   SOC_UNMASKED_DIR, NON_SOC_UNMASKED_DIR):
        folder.mkdir(parents=True, exist_ok=True)

def _safe_alert_id(alert_id: str) -> str:
    return re.sub(r"[^\w\-]", "_", str(alert_id))[:80] or "unknown"

def _category_dirs(category: str | None):
    category_key = str(category or "soc").lower().replace("-", "_")
    if category_key in {"non_soc", "nonsoc"}:
        return NON_SOC_MASKED_DIR, NON_SOC_UNMASKED_DIR
    return SOC_MASKED_DIR, SOC_UNMASKED_DIR

def write_unmasked(alert_id: str, unmasked: dict, category: str | None = None) -> Path:
    ensure_folders()
    _, unmasked_dir = _category_dirs(category)
    u_path = unmasked_dir / f"{_safe_alert_id(alert_id)}.json"
    u_path.write_text(json.dumps(unmasked, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return u_path

def write_dual(alert_id: str, masked: dict, unmasked: dict, category: str | None = None) -> tuple[Path, Path]:
    ensure_folders()
    masked_dir, unmasked_dir = _category_dirs(category or masked.get("classification") or unmasked.get("classification"))
    safe_id = _safe_alert_id(alert_id)
    m_path = masked_dir / f"{safe_id}.json"
    u_path = unmasked_dir / f"{safe_id}.json"
    m_path.write_text(json.dumps(masked, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    u_path.write_text(json.dumps(unmasked, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return m_path, u_path


def clear_folders() -> None:
    """Remove prior masked/unmasked outputs so stale alerts cannot survive a rerun."""
    for d in (MASKED_DIR, UNMASKED_DIR):
        if d.exists():
            shutil.rmtree(d)
    ensure_folders()
