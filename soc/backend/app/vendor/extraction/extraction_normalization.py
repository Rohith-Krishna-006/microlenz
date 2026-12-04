"""Extract, normalize and classify SOC/non-SOC alerts using alert CONTENT only.
Supported inputs: JSON, PDF, XLS/XLSX and CSV.; Filenames are used only for traceability and never passed to the classifier.
"""
# 1. IMPORTS AND OPTIONAL DEPENDENCIES
from __future__ import annotations; import hashlib; import json; import re
from datetime import datetime, timezone; from pathlib import Path; from typing import Optional, Literal; import pandas as pd
import pdfplumber; import nltk; from nltk.tokenize import word_tokenize; NLTK_AVAILABLE = True
from pydantic import BaseModel, field_validator
try:
    from better_profanity import profanity; profanity.load_censor_words()
except Exception:
    profanity = None
PROFANITY_AVAILABLE = profanity is not None; _NLTK_DOWNLOAD_ATTEMPTED = False
REJECT_MSG = 'Content does not appear to be a valid cybersecurity/SOC alert.'
# Text quality validation
def validate_alert_text(title: str, description: str) -> list[str]:
    warnings = []; title = str(title or '').strip(); description = str(description or '').strip()
    if not title:
        warnings.append('Alert title is empty.')
    if not description:
        warnings.append('Alert description is empty.')
    combined = f'{title} {description}'.strip()
    if combined:
        try:
            tokens = word_tokenize(combined)
        except LookupError:
            global _NLTK_DOWNLOAD_ATTEMPTED
            if not _NLTK_DOWNLOAD_ATTEMPTED:
                _NLTK_DOWNLOAD_ATTEMPTED = True
                for resource in ('punkt', 'punkt_tab'):
                    try:
                        nltk.download(resource, quiet=True)
                    except Exception:
                        pass
            try:
                tokens = word_tokenize(combined)
            except LookupError:
                tokens = re.findall('\\w+|[^\\w\\s]', combined)
        words = [token for token in tokens if token.isalpha()]
        if len(words) < 3:
            warnings.append('Alert text is short or contains fewer than three alphabetic words.')
        if tokens and len(words) / len(tokens) < 0.15:
            warnings.append('Alert text contains a low proportion of alphabetic words.')
        if profanity is not None:
            try:
                if profanity.contains_profanity(combined):
                    warnings.append('Profanity detected in alert text; review recommended.')
            except Exception as exc:
                warnings.append(f'Profanity check could not run: {exc}')
    return warnings
# Optional Presidio/spaCy initialization
try:
    from presidio_analyzer import AnalyzerEngine; from presidio_analyzer.nlp_engine import NlpEngineProvider
    from presidio_anonymizer import AnonymizerEngine
    _nlp_provider = NlpEngineProvider(nlp_configuration={'nlp_engine_name': 'spacy', 'models': [{'lang_code': 'en', 'model_name': 'en_core_web_sm'}]})
    _nlp_engine = _nlp_provider.create_engine(); _PII_ANALYZER = AnalyzerEngine(nlp_engine=_nlp_engine, supported_languages=['en'])
    _PII_ANONYMIZER = AnonymizerEngine()
except Exception as _pii_init_error:
    _PII_ANALYZER = None; _PII_ANONYMIZER = None
    print(f'[PII WARNING] Presidio guardrail is unavailable: {_pii_init_error}. Install the PII dependencies and English spaCy model.')
PII_AVAILABLE = _PII_ANALYZER is not None and _PII_ANONYMIZER is not None
PII_ENTITIES = ['EMAIL_ADDRESS', 'PHONE_NUMBER', 'CREDIT_CARD', 'IP_ADDRESS', 'US_SSN', 'IBAN_CODE']
# Optional PII detection and guardrails
def apply_pii_guardrail(text: str) -> tuple[str, list[str]]:
    if not text or _PII_ANALYZER is None or _PII_ANONYMIZER is None:
        return (text, [])
    try:
        results = _PII_ANALYZER.analyze(text=text, language='en', entities=PII_ENTITIES)
        if not results:
            return (text, [])
        kept = []
        for result in sorted(results, key=lambda r: (r.start, -(r.end - r.start), -r.score)):
            if all((result.end <= item.start or result.start >= item.end for item in kept)):
                kept.append(result)
        detected = list(dict.fromkeys((r.entity_type for r in kept)))
        return (_PII_ANONYMIZER.anonymize(text=text, analyzer_results=kept).text, detected)
    except Exception as exc:
        print(f'[PII WARNING] Could not scan text; leaving it unchanged: {exc}')
        return (text, [])
def detect_pii_entities(text: str) -> list[str]:
    """Detect PII without modifying text; masking is deferred until source preservation."""
    if not text or _PII_ANALYZER is None:
        return []
    try:
        results = _PII_ANALYZER.analyze(text=text, language='en', entities=PII_ENTITIES)
        return list(dict.fromkeys((result.entity_type for result in results)))
    except Exception as exc:
        print(f'[PII WARNING] Could not detect PII: {exc}')
        return []

# 4a. OBFUSCATION-RESISTANT TEXT NORMALISATION (used by the classifier and the Non-SOC revalidation)
import unicodedata
_CONFUSABLES = str.maketrans({
    # Cyrillic look-alikes
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'i',
    'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ԛ': 'q', 'ԝ': 'w', 'к': 'k', 'м': 'm',
    'т': 't', 'в': 'b', 'н': 'h', 'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M',
    'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T', 'Х': 'X', 'У': 'Y', 'І': 'I',
    # Greek look-alikes
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'ι': 'i', 'κ': 'k', 'τ': 't', 'υ': 'u',
    'χ': 'x', 'ε': 'e', 'β': 'b', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ο': 'O', 'Ρ': 'P',
})
_MIXED_SCRIPT_WORD = re.compile(r'\b(?=\w*[A-Za-z])(?=\w*[Ͱ-ϿЀ-ӿ])\w+\b')
def normalise_for_matching(text: str) -> tuple[str, bool]:
    """Return (text with look-alikes/invisible characters removed, whether any hiding trick was seen)."""
    text = str(text or '')
    tricks = bool(_MIXED_SCRIPT_WORD.search(text)) or any(unicodedata.category(ch) == 'Cf' for ch in text)
    nfkc = unicodedata.normalize('NFKC', text)
    cleaned = ''.join(ch for ch in nfkc if unicodedata.category(ch) != 'Cf').translate(_CONFUSABLES)
    return cleaned, tricks
def match_variants(text: str) -> tuple[list[str], bool]:
    """All readings of the text a human would see: normalised, with ran-somware / r a n s o m w a r e joined."""
    cleaned, tricks = normalise_for_matching(text)
    joined_hyphens = re.sub(r'(?<=[A-Za-z])[\-_.*·•]+(?=[A-Za-z])', '', cleaned)
    joined_letters = re.sub(r'\b(?:[A-Za-z]\s){3,}[A-Za-z]\b', lambda m: m.group(0).replace(' ', ''), cleaned)
    spaced_underscores = re.sub(r'_+', ' ', cleaned)  # pass_the_hash, brute_force
    return [cleaned, joined_hyphens, joined_letters, spaced_underscores], tricks
def deobfuscated_text(text: str) -> str:
    """Single string holding every reading; used where only 'does it mention X' matters."""
    return '\n'.join(match_variants(text)[0])

# 4. CONTENT-BASED SOC CLASSIFICATION RULES
# Content-based SOC classification patterns
SOC_PATTERNS = {'malware_or_payload': '\\b(malware|ransomware|trojan|wiper malware|spyware|malicious payload|web[- ]?shell|fileless malware)\\b', 'phishing_or_email_threat': '\\b(phishing|spear[- ]phishing|credential phishing|email spoofing|mailbox takeover|business email compromise|\\bbec\\b|malicious attachment|malicious link)\\b', 'identity_or_authentication_attack': '\\b(pass[- ]the[- ]hash|pass[- ]the[- ]ticket|password spray(?:ing)?|brute[- ]force|mfa fatigue|push bombing|impossible travel|account compromise|credential dumping|unauthorized login|suspicious login|token theft|suspicious token|unusual token|token misuse|token replay|authentication token|access token|refresh token|session hijack(?:ing)?|cookie theft|vpn compromise|credential theft|credential stuffing|skeleton key|ntlm relay|kerberoast|golden ticket|silver ticket)\\b', 'intrusion_or_execution': '\\b(process injection|remote code execution|command injection|privilege escalation|uac bypass|persistence|lateral movement|defense evasion|command[- ]and[- ]control|\\bc2\\b|data exfiltration|exfiltrat(?:e|ion)|unauthorized access|intrusion detected|log clearing|log tampering|security event log|remote file inclusion|\\brfi\\b|typosquat(?:ted|ting)?|malicious npm|malicious package|dns tunnell?ing|dns beaconing|beaconing c2|unusual admin api calls|unusual administrative api calls|privileged api calls|administrative api calls|anomalous api activity)\\b', 'web_or_app_attack': '\\b(sql injection|sqli|cross[- ]site scripting|\\bxss\\b|open redirect|server[- ]side request forgery|\\bssrf\\b|path traversal|directory traversal|deserialization exploit|exploit attempt|vulnerability exploitation|remote file inclusion|\\brfi\\b)\\b', 'security_control_or_detection': '\\b(edr tampering|av[- ]edr tampering|antivirus tampering|endpoint tampering|tampering with endpoint protection|tamper(?:ing|ed)? with security controls|disable(?:d|s|ing)? endpoint protection|disable(?:d|s|ing)? security services|security settings modification|security control disabled|endpoint protection disabled|suspicious powershell|encoded powershell|threat detected|attack detected|malicious activity|indicators? of compromise|\\bioc\\b|\\bcve-\\d{4}-\\d+\\b|security incident|alert triggered|blocked malicious|quarantined malware|log clearing|log tampering|security event log|remote file inclusion|\\brfi\\b|typosquat(?:ted|ting)?|malicious npm|malicious package|dns tunnell?ing)\\b', 'security_technique': '\\b(reconnaissance|credential access|initial access|privilege escalation|defense evasion|credential access|discovery|collection|impact|exfiltration|command and control|execution|persistence|lateral movement)\\b'}
SOC_REGEX = {key: re.compile(pattern, re.I) for key, pattern in SOC_PATTERNS.items()}
NON_SECURITY_CONTEXT = re.compile('\\b(fruit basket|birthday celebration|movie recommendation|gym membership|photo contest|painting competition|cricket match|quiz night|book club|team outing|salad bar|recipe for|diwali celebration|weather forecast|training calendar|laptop bag giveaway|office seating|printer out of paper|elevator maintenance|singing contest|meeting room booking|lunch menu|social event|festival schedule)\\b', re.I)
def classify_soc_content(title: str, description: str, product: str='', mitre_category: str='') -> dict:
    """Return an explainable content-only SOC/NON_SOC decision and confidence-like scores.
    Scores are heuristic indicators, not calibrated probabilities. Review borderline cases.
    """
    raw_content = ' '.join((str(x or '') for x in (title, description, product, mitre_category))).strip()
    content = raw_content.lower()
    if not content:
        return {'label': 'NON_SOC', 'soc_score': 0.0, 'non_soc_score': 1.0, 'reason': 'No alert content was available.', 'matched_signals': [], 'borderline': True, 'obfuscation_detected': False}
    variants, tricks = match_variants(raw_content)
    readings = [content] + [v.lower() for v in variants]
    matched = [name for name, pattern in SOC_REGEX.items() if any(pattern.search(r) for r in readings)]
    matched_plain = [name for name, pattern in SOC_REGEX.items() if pattern.search(content)]
    obfuscated = bool(set(matched) - set(matched_plain)) or (tricks and bool(matched))
    content = ' '.join(readings)  # context rules below also see every reading
    if matched:
        score = min(0.99, 0.78 + 0.06 * (len(matched) - 1))  # computed before 'obfuscated_text' is appended
        if NON_SECURITY_CONTEXT.search(content) and len(matched) == 1:
            score = 0.7
        label = 'SOC'; reason = 'Matched security indicators in alert content: ' + ', '.join(matched)
        if obfuscated:
            reason += '. Text used hidden/look-alike characters or split keywords (possible evasion); matched after normalisation'
            matched = matched + ['obfuscated_text']
    else:
        score = 0.08 if NON_SECURITY_CONTEXT.search(content) else 0.18; label = 'NON_SOC'
        reason = 'No security threat indicators found; content matches a routine/general notification pattern.' if NON_SECURITY_CONTEXT.search(content) else 'No recognized cybersecurity threat, attack, or security-monitoring indicators found in content.'
    return {'label': label, 'soc_score': round(score, 4), 'non_soc_score': round(1.0 - score, 4), 'reason': reason, 'matched_signals': matched, 'borderline': 0.4 <= score <= 0.72, 'obfuscation_detected': obfuscated}
def validate_soc_relevance(title: str, description: str='', product: str='', mitre_category: str=''):
    """Compatibility wrapper: returns (label, SOC score, non-SOC score, details)."""
    result = classify_soc_content(title, description, product, mitre_category)
    details = {'rechecked': result['borderline'], 'reason': result['reason'], 'matched_signals': result['matched_signals'], 'method': 'content_keyword_hybrid_v1'}
    return (result['label'], result['soc_score'], result['non_soc_score'], details)
# 5. NORMALIZATION HELPERS AND ALERT SCHEMA
# Normalization helpers and schema
def clean(value):
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, default=str)
    result = str(value).strip(); return None if result.lower() in {'', 'nan', 'none', 'null', 'nat'} else result
def _first(raw: dict, *keys):
    for key in keys:
        value = clean(raw.get(key))
        if value is not None:
            return value
    return None
def _fallback_id(record: dict) -> str:
    basis = '|'.join((str(record.get(k) or '') for k in ('title', 'description', 'product', 'timestamp')))
    return 'gen-' + hashlib.sha256(basis.encode('utf-8')).hexdigest()[:16]
def _timestamp(value, fallback=None):
    """Return a parsed datetime, or None when missing/unparseable (the caller records the default)."""
    if value is None:
        return fallback
    parsed = pd.to_datetime(value, errors='coerce', utc=True)
    if pd.isna(parsed):
        return fallback
    return parsed.to_pydatetime()
# Placeholder values used when a source field is missing. Every use is recorded in `defaulted_fields`.
DEFAULTS = {'product': 'Unknown', 'mitre_category': 'Unspecified', 'severity': 'Low'}
def apply_defaults(normalized: dict) -> list[str]:
    """Fill missing fields with placeholders, never silently: returns the list of defaulted field names."""
    defaulted = []
    if normalized.get('timestamp') is None:
        normalized['timestamp'] = datetime.now(timezone.utc); defaulted.append('timestamp')
    for key, placeholder in DEFAULTS.items():
        value = normalized.get(key)
        if value is None or str(value).strip() == '':
            normalized[key] = placeholder; defaulted.append(key)
    return defaulted
SEVERITY_MAP = {'informational': 'Low', 'info': 'Low', 'low': 'Low', 'med': 'Medium', 'medium': 'Medium', 'moderate': 'Medium', 'high': 'High', 'critical': 'Critical', 'severe': 'Critical'}
class NormalizedAlert(BaseModel):
    alert_id: str; timestamp: datetime; product: str; mitre_category: str
    severity: Literal['Low', 'Medium', 'High', 'Critical']; title: str; description: str; tenant_id: Optional[str] = None
    incident_id: Optional[str] = None; entities: list[str] = []; source_format: Literal['json', 'excel', 'pdf']
    extraction_method: Literal['direct_parse', 'tabular_parse', 'regex_from_text']; source_file: str; classification: Literal['SOC', 'NON_SOC'] = 'SOC'
    soc_score: float = 0.0; non_soc_score: float = 1.0; classification_reason: str = ''; matched_signals: list[str] = []
    text_validation_warnings: list[str] = []; pii_entities_detected: list[str] = []
    defaulted_fields: list[str] = []  # fields that were missing/unparseable in the source and filled with a placeholder
    @field_validator('severity', mode='before')
    @classmethod
    def normalize_severity(cls, value):
        if isinstance(value, str):
            return SEVERITY_MAP.get(value.strip().lower(), value.strip().title() if value.strip().title() in {'Low', 'Medium', 'High', 'Critical'} else 'Low')
        return 'Low'
    @field_validator('entities', mode='before')
    @classmethod
    def normalize_entities(cls, value):
        if value is None:
            return []
        if isinstance(value, str):
            return [value] if value.strip() else []
        return [str(x).strip() for x in value if x is not None and str(x).strip()]
    @field_validator('alert_id', 'product', 'mitre_category', 'title', 'description', 'source_file')
    @classmethod
    def required_text(cls, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError('Required field cannot be empty.')
        return value.strip()
# 6. JSON LOADING AND NORMALIZATION
# JSON input
def load_json(path: Path) -> list[dict]:
    with open(path, 'r', encoding='utf-8-sig') as file:
        data = json.load(file)
    records = None
    if isinstance(data, dict):
        for key in ('alerts', 'records', 'data', 'items', 'results'):
            if isinstance(data.get(key), list):
                records = [x for x in data[key] if isinstance(x, dict)]
                break
        else:
            records = [data]
    elif isinstance(data, list):
        records = [x for x in data if isinstance(x, dict)]
    else:
        raise ValueError('JSON root must be an object or a list of objects.')
    if not records:
        # Never accept a file silently with zero alerts: the pipeline reports it as a load failure.
        raise ValueError('JSON file contains no alert objects (empty list, empty "alerts" array, or non-object items).')
    return records
def normalize_json(raw: dict, path: Path) -> dict:
    source = raw.get('source_json') or {}
    return {'alert_id': _first(raw, 'alert_id', 'alertId', 'id', 'Alert ID'), 'timestamp': _timestamp(_first(raw, 'timestamp', 'time', 'detected_time', 'created_at')), 'product': _first(raw, 'product', 'alert_product', 'product_name'), 'mitre_category': _first(raw, 'type', 'mitre_category', 'alert_category', 'category', 'tactic', 'technique'), 'severity': _first(raw, 'severity', 'alert_severity'), 'title': _first(raw, 'title', 'alert_title', 'name'), 'description': _first(raw, 'description', 'alert_description', 'message', 'details'), 'tenant_id': clean(source.get('tenant_id')) if isinstance(source, dict) else None, 'incident_id': clean(source.get('incident_id')) if isinstance(source, dict) else None, 'entities': raw.get('entities') or [], 'source_format': 'json', 'extraction_method': 'direct_parse', 'source_file': path.name}
# 7. EXCEL AND CSV LOADING AND NORMALIZATION
# Excel and CSV input
COLUMN_ALIASES = {'alert_id': 'alert_id', 'alert id': 'alert_id', 'alertid': 'alert_id', 'id': 'alert_id', 'timestamp': 'timestamp', 'time': 'timestamp', 'detected_time': 'timestamp', 'created_at': 'timestamp', 'product': 'product', 'alert_product': 'product', 'product_name': 'product', 'alert_category': 'alert_category', 'mitre_category': 'alert_category', 'category': 'alert_category', 'type': 'alert_category', 'tactic': 'alert_category', 'technique': 'alert_category', 'title': 'title', 'alert_title': 'title', 'name': 'title', 'severity': 'severity', 'alert_severity': 'severity', 'description': 'description', 'alert_description': 'description', 'message': 'description', 'details': 'description', 'affected_user': 'affected_user', 'affected_device': 'affected_device', 'tenant_id': 'tenant_id', 'incident_id': 'incident_id', 'entities': 'entities'}
EXPECTED_COLUMNS = {'alert_id', 'timestamp', 'product', 'alert_category', 'title', 'severity', 'description'}
def _parse_sheet(df: pd.DataFrame) -> list[dict]:
    df = df.dropna(how='all')
    if df.empty:
        return []
    header_idx, best = (None, 0)
    for idx, row in df.iterrows():
        canonical = {COLUMN_ALIASES.get(str(v).strip().lower()) for v in row if pd.notna(v)} - {None}; score = len(canonical & EXPECTED_COLUMNS)
        if score > best:
            header_idx, best = (idx, score)
    if header_idx is None or best < 3:
        return []
    headers, used = ([], set())
    for i, value in enumerate(df.loc[header_idx]):
        name = str(value).strip().lower() if pd.notna(value) else f'column_{i}'; name = COLUMN_ALIASES.get(name, name)
        if name in used:
            name = f'{name}_{i}'
        used.add(name); headers.append(name)
    body = df.loc[df.index > header_idx].copy(); body.columns = headers; return body.dropna(how='all').to_dict(orient='records')
def load_excel(path: Path) -> list[dict]:
    if path.suffix.lower() in ('.xlsx', '.xls'):
        sheets = list(pd.read_excel(path, header=None, sheet_name=None).values())
    else:
        sheets = [pd.read_csv(path, header=None)]
    records = []
    for sheet in sheets:
        records.extend(_parse_sheet(sheet))
    if not records:
        raise ValueError('Could not identify a header row or records in this Excel/CSV file.')
    return records
def normalize_excel(raw: dict, path: Path) -> dict:
    entities = [v for v in (clean(raw.get('affected_user')), clean(raw.get('affected_device'))) if v]; extra = raw.get('entities')
    if extra:
        entities.extend(extra if isinstance(extra, list) else [extra])
    return {'alert_id': _first(raw, 'alert_id', 'id') or _fallback_id(raw), 'timestamp': _timestamp(_first(raw, 'timestamp', 'time', 'detected_time', 'created_at')), 'product': _first(raw, 'product', 'alert_product', 'product_name'), 'mitre_category': _first(raw, 'alert_category', 'mitre_category', 'category', 'type', 'tactic', 'technique'), 'severity': _first(raw, 'severity', 'alert_severity'), 'title': _first(raw, 'title', 'alert_title', 'name'), 'description': _first(raw, 'description', 'alert_description', 'message', 'details'), 'tenant_id': clean(raw.get('tenant_id')), 'incident_id': clean(raw.get('incident_id')), 'entities': entities, 'source_format': 'excel', 'extraction_method': 'tabular_parse', 'source_file': path.name}
# 8. PDF TEXT EXTRACTION AND NORMALIZATION
# PDF input
def load_pdf(path: Path) -> list[dict]:
    with pdfplumber.open(path) as pdf:
        text = '\n'.join((page.extract_text() or '' for page in pdf.pages))
    if not text.strip():
        raise ValueError('PDF has no extractable text; scanned PDFs require OCR.')
    def field(pattern):
        match = re.search(pattern, text, re.I | re.M); return match.group(1).strip() if match else None
    def section(start, ends):
        end_pattern = '|'.join((re.escape(x) for x in ends)); match = re.search(f'(?is){re.escape(start)}\\s*:?\\s*(.*?)\\s*(?={end_pattern}|$)', text)
        return re.sub('\\s+', ' ', match.group(1)).strip(' \t:-') if match else None
    lines = [line.strip() for line in text.splitlines() if line.strip()]; title = field('^\\s*(?:Alert title|Title)\\s*:\\s*(.+)$')
    if not title:
        title = lines[2] if len(lines) > 2 else lines[0] if lines else None
    description = section('Description', ['Alert product names', 'Product', 'Entities', 'Tactics and techniques', 'Alert ID:'])
    product = section('Alert product names', ['Entities', 'Tactics and techniques', 'Alert ID:', 'Description']) or field('^\\s*Product\\s*:\\s*(.+)$')
    entities_text = section('Entities', ['Tactics and techniques', 'Alert ID:', 'Description'])
    entities = [x.strip('• \t-') for x in re.split('[\\n;]', entities_text or '') if x.strip('• \t-')]
    tactic = section('Tactics and techniques', ['Alert ID:', 'Tenant:', 'Incident ID:', 'Description', 'Entities'])
    severity = field('(?:Severity|Alert severity)\\s*:\\s*([^\\n|]+)') or field('Severity\\s+Status\\s+Owner\\s*\\n\\s*(Informational|Low|Medium|High|Critical)\\b'); alert_id = field('Alert ID\\s*:\\s*([^\\n|]+)')
    created = field('Creation time\\s*\\n?\\s*(\\d{1,2}/\\d{1,2}/\\d{4},?\\s*\\d{1,2}:\\d{2}:\\d{2}\\s*[AP]M)')
    tenant = field('Tenant\\s*:\\s*([^\\n|]+)'); incident_id = field('Incident ID\\s*:\\s*([^\\n|]+)')
    return [{'alert_id': alert_id, 'timestamp': created, 'product': product, 'mitre_category': tactic, 'severity': severity, 'title': title, 'description': description or text[:4000], 'tenant_id': tenant, 'incident_id': incident_id, 'entities': entities}]
def normalize_pdf(raw: dict, path: Path) -> dict:
    return {'alert_id': clean(raw.get('alert_id')), 'timestamp': _timestamp(raw.get('timestamp')), 'product': clean(raw.get('product')), 'mitre_category': clean(raw.get('mitre_category')), 'severity': clean(raw.get('severity')), 'title': clean(raw.get('title')), 'description': clean(raw.get('description')), 'tenant_id': clean(raw.get('tenant_id')), 'incident_id': clean(raw.get('incident_id')), 'entities': raw.get('entities') or [], 'source_format': 'pdf', 'extraction_method': 'regex_from_text', 'source_file': path.name}
LOADER_MAP = {'.json': (load_json, normalize_json), '.xlsx': (load_excel, normalize_excel), '.xls': (load_excel, normalize_excel), '.csv': (load_excel, normalize_excel), '.pdf': (load_pdf, normalize_pdf)}
# 9. MAIN EXTRACTION, VALIDATION, CLASSIFICATION, AND ROUTING
# Main extraction and classification flow
def extract_and_normalize(path: Path, raw_records: list[dict] | None=None):
    """Return (SOC alerts, failures, borderline cases); NON_SOC rows are kept in failures.
    Every successfully normalized row gets a label. For NON_SOC rows, failure dictionaries
    include `normalized_record`, so the full classification result is not lost.
    """
    path = Path(path); suffix = path.suffix.lower()
    if suffix not in LOADER_MAP:
        raise ValueError(f'Unsupported file type: {suffix}')
    loader, normalizer = LOADER_MAP[suffix]
    if raw_records is None:
        raw_records = loader(path)
    passed, failed, borderline = ([], [], [])
    for raw in raw_records:
        alert_id = None
        try:
            normalized = normalizer(raw, path)
            if not normalized.get('title') and (not normalized.get('description')):
                failed.append({'file': path.name, 'alert_id': normalized.get('alert_id'), 'stage': 'text_validation', 'errors': ['Alert has neither a title nor a description.'], 'ground_truth': None})
                continue
            id_missing = not normalized.get('alert_id')
            normalized['alert_id'] = normalized.get('alert_id') or _fallback_id(normalized)  # id first: it must not depend on the placeholder timestamp
            defaulted = apply_defaults(normalized) + (['alert_id'] if id_missing else []); normalized['title'] = normalized.get('title') or 'Untitled alert'
            normalized['description'] = normalized.get('description') or 'No description extracted'; alert = NormalizedAlert(**normalized)
            alert_id = alert.alert_id; alert.text_validation_warnings = validate_alert_text(alert.title, alert.description); alert.defaulted_fields = defaulted
            alert.text_validation_warnings += [f"Field '{f}' was missing or unreadable in the source and was filled with a placeholder; review recommended." for f in defaulted]
            result = classify_soc_content(alert.title, alert.description, alert.product, alert.mitre_category); alert.classification = result['label']
            alert.soc_score = result['soc_score']; alert.non_soc_score = result['non_soc_score']; alert.classification_reason = result['reason']
            alert.matched_signals = result['matched_signals']
            if result.get('obfuscation_detected'):
                alert.text_validation_warnings.append('Alert text contains hidden/look-alike characters or split keywords (possible evasion); it was analysed after normalisation.')
            if result['borderline']:
                borderline.append({'file': path.name, 'alert_id': alert_id, 'classification': result['label'], 'soc_score': result['soc_score'], 'non_soc_score': result['non_soc_score'], 'reason': result['reason'], 'title': alert.title[:300], 'description': alert.description[:500]})
            title_pii = detect_pii_entities(alert.title); description_pii = detect_pii_entities(alert.description)
            alert.pii_entities_detected = sorted(set(title_pii + description_pii))
            if result['label'] == 'NON_SOC':
                failed.append({'file': path.name, 'alert_id': alert_id, 'stage': 'soc_relevance', 'final_classification': 'NON_SOC', 'soc_score': result['soc_score'], 'non_soc_score': result['non_soc_score'], 'classification_reason': result['reason'], 'normalized_record': alert.model_dump(mode='json'), 'errors': [REJECT_MSG, 'Classified as NON_SOC based on alert content; record retained for classification output.']})
                continue
            passed.append(alert)
        except Exception as exc:
            failed.append({'file': path.name, 'alert_id': alert_id, 'stage': 'normalization', 'errors': [str(exc)]})
    return (passed, failed, borderline)
