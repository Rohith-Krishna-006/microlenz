"""Privacy and quality guards around every LLM call."""
from __future__ import annotations

import json
import re
from typing import Any

from app.privacy import detectors as D
from app.privacy.registry import get_registry
from app.privacy.tokenizer import TOKEN_RE

ANALYSIS_DEFAULTS: dict[str, Any] = {
    "summary": "", "severity_assessment": "", "business_impact": "Not established by the available evidence.",
    "verdict_explanation": "", "supporting_evidence": [], "weakening_evidence": [], "alternative_explanation": "",
    "what_would_change": "", "key_findings": [], "factors": {}, "recommended_steps": [],
    "sir": {"synopsis": "", "sections": [], "recommendations": []},
}
FACTOR_KEYS = ["why_suspicious", "attack_technique", "alternative_explanation", "account_or_asset_compromise",
               "lateral_movement", "privilege_escalation", "data_exfiltration", "control_effectiveness"]
STRENGTHS = {"Confirmed", "Suspicious", "Negative finding", "Unverified"}
_HARD_KINDS = {"EMAIL", "IP", "SECRET", "PHONE", "GOVID", "FINANCIAL", "MAC", "CLIENT", "DOMAIN", "URL"}


class PrivacyViolation(RuntimeError):
    pass


def check_prompt(prompt: str, known_values: list[tuple[str, str]] | list[str]) -> None:
    """Refuse to send a prompt that contains a known personal value or detectable structured PII.

    known_values: (kind, value) pairs from the incident's vault (plain strings are accepted too).
    """
    plain = TOKEN_RE.sub(" ", prompt)
    for item in known_values:
        kind, v = item if isinstance(item, tuple) else ("value", item)
        if len(v) >= 4 and re.search(rf"(?i)(?<![\w]){re.escape(v)}(?![\w])", plain):
            raise PrivacyViolation(f"prompt contains a vault value ({kind})")
    reg = get_registry()
    hits = [s.kind for s in D.detect(prompt, client_names=reg.all_names(), client_domains=reg.all_domains(), person_ner=False)
            if s.kind in _HARD_KINDS]
    if hits:
        raise PrivacyViolation("prompt contains personal data: " + ", ".join(sorted(set(hits))))


def validate_analysis(content: dict[str, Any], allowed_tokens: set[str]) -> tuple[dict[str, Any], list[str]]:
    """Fill missing keys, normalise types, and remove anything the LLM invented (unknown tokens, raw PII)."""
    issues: list[str] = []
    out = {**ANALYSIS_DEFAULTS, **{k: v for k, v in content.items() if k in ANALYSIS_DEFAULTS}}
    for k in ("supporting_evidence", "weakening_evidence", "recommended_steps"):
        out[k] = [str(x) for x in out[k]] if isinstance(out[k], list) else ([str(out[k])] if out[k] else [])
    findings = []
    for f in out["key_findings"] if isinstance(out["key_findings"], list) else []:
        if isinstance(f, dict) and f.get("finding"):
            strength = f.get("strength") if f.get("strength") in STRENGTHS else "Unverified"
            findings.append({"finding": str(f["finding"]), "strength": strength, "source": str(f.get("source", "")),
                             "conclusion": str(f.get("conclusion", ""))})
    out["key_findings"] = findings
    factors = out["factors"] if isinstance(out["factors"], dict) else {}
    out["factors"] = {k: str(factors.get(k) or "No evidence in the available data.") for k in FACTOR_KEYS}
    sir = out["sir"] if isinstance(out["sir"], dict) else {}
    out["sir"] = {"synopsis": str(sir.get("synopsis", "")),
                  "sections": [s for s in sir.get("sections", []) if isinstance(s, dict) and s.get("title")],
                  "recommendations": [str(r) for r in sir.get("recommendations", [])]}

    # Tokens the LLM made up -> replaced; structured PII in the output -> redacted.
    reg = get_registry()

    def scrub(text: str) -> str:
        def fix_token(m: re.Match) -> str:
            base = f"[{m.group(1)}_{m.group(2)}]"
            if base not in allowed_tokens:
                issues.append(f"unknown token {base} removed")
                return f"[{m.group(1)}]"
            return m.group(0)
        text = TOKEN_RE.sub(fix_token, text)
        spans = [s for s in D.detect(text, client_names=reg.all_names(), client_domains=reg.all_domains(), person_ner=False)
                 if s.kind in _HARD_KINDS]
        for s in sorted(spans, key=lambda s: -s.start):
            issues.append(f"{s.kind} in model output redacted")
            text = text[:s.start] + f"[{s.kind}]" + text[s.end:]
        return text

    out = json.loads(json.dumps(out), object_hook=lambda d: d)
    return _walk(out, scrub), issues


def validate_overview(content: dict[str, Any], counts: dict[str, int]) -> list[str] | None:
    """Accept the LLM's sentences only if each one states the right number (or 'No' for zero)."""
    lines = content.get("lines")
    if not isinstance(lines, list) or len(lines) != 4:
        return None
    order = ["true_positives", "false_positives", "new_incidents", "pending"]
    for line, key in zip(lines, order):
        if not isinstance(line, str) or len(line) > 160:
            return None
        n = counts[key]
        nums = [int(x) for x in re.findall(r"\b\d+\b", line)]
        if (n == 0 and not (nums == [] or nums == [0])) or (n > 0 and nums[:1] != [n]) or len(set(nums)) > 1:
            return None
    return [str(x).strip() for x in lines]


def _walk(o: Any, fn) -> Any:
    if isinstance(o, dict):
        return {k: _walk(v, fn) for k, v in o.items()}
    if isinstance(o, list):
        return [_walk(v, fn) for v in o]
    if isinstance(o, str):
        return fn(o)
    return o
