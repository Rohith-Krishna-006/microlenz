"""
Independent second-pass revalidation for records initially classified NON_SOC.

This module intentionally does not change the primary classifier. It reads
non_soc_alerts_output.json and writes separate revalidation artifacts.
Only two final labels are emitted: SOC and NON_SOC. When content is missing
or suspicious/ambiguous security evidence is present, the conservative outcome
is SOC to reduce false negatives (at the cost of possible false positives).

Run:
    python non_soc_revalidation.py
Optional:
    python non_soc_revalidation.py --input non_soc_alerts_output.json --output-dir revalidation_output
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent

# These are independent second-pass patterns. They are deliberately broad:
# this layer challenges Non-SOC decisions, rather than replacing the primary
# content-only classifier. Filenames are never included in the scan text.
SOC_INDICATORS: dict[str, tuple[str, ...]] = {
    "malware_or_payload": (
        r"\bmalware\b", r"\bransomware\b", r"\btrojan\b", r"\bspyware\b",
        r"\bkeylogger\b", r"\bcryptominer\b", r"\bweb[- ]shell\b",
        r"\bmalicious (?:payload|file|attachment|package|script|binary)\b",
    ),
    "phishing_or_social_engineering": (
        r"\bphishing\b", r"\bspear[- ]phishing\b", r"\bcredential harvesting\b",
        r"\bmalicious (?:link|url|attachment)\b", r"\bemail spoofing\b",
        r"\bbusiness email compromise\b", r"\bBEC\b",
    ),
    "identity_or_authentication": (
        r"\bbrute[- ]force\b", r"\bpassword spray(?:ing)?\b",
        r"\bcredential stuffing\b", r"\bcredential dumping\b",
        r"\btoken (?:theft|misuse|replay|abuse)\b",
        r"\bsuspicious (?:access|authentication|login|token|session)\b",
        r"\bunauthori[sz]ed (?:login|access|authentication)\b",
        r"\baccount compromise\b", r"\bMFA fatigue\b", r"\bimpossible travel\b",
        r"\bsession hijack(?:ing)?\b", r"\bcookie theft\b",
    ),
    "intrusion_or_execution": (
        r"\blateral movement\b", r"\bprivilege escalation\b",
        r"\bremote code execution\b", r"\bcommand injection\b",
        r"\bprocess injection\b", r"\bpersistence mechanism\b",
        r"\bcommand[- ]and[- ]control\b", r"\bC2 beacon(?:ing)?\b",
        r"\bDNS (?:tunnell?ing|beaconing)\b", r"\bdata exfiltrat(?:ion|e)\b",
        r"\bunauthori[sz]ed (?:admin|administrator|API|remote)\b",
        r"\bsuspicious PowerShell\b", r"\bencoded PowerShell\b",
        r"\bexploit(?:ation)? attempt\b", r"\bintrusion detected\b",
        r"\blog (?:clearing|tampering)\b",
    ),
    "network_or_application_attack": (
        r"\bSQL injection\b", r"\bcross[- ]site scripting\b", r"\bXSS\b",
        r"\bpath traversal\b", r"\bdirectory traversal\b",
        r"\bserver[- ]side request forgery\b", r"\bSSRF\b",
        r"\bDNS exfiltration\b", r"\bport scan(?:ning)?\b",
        r"\bcommand injection\b", r"\bDDoS\b", r"\bdenial[- ]of[- ]service attack\b",
    ),
    "security_control_tampering": (
        r"\b(?:EDR|antivirus|endpoint protection) tampering\b",
        r"\bdisable(?:d|s|ing)? (?:EDR|antivirus|endpoint protection|security service)\b",
        r"\btampering with (?:security controls|endpoint protection|logs)\b",
        r"\bsecurity control(?:s)? disabled\b",
    ),
    "suspicious_indicators": (
        r"\bindicator of compromise\b", r"\bIOC\b", r"\bthreat detected\b",
        r"\bsecurity alert\b", r"\bmalicious activity\b",
        r"\bsuspicious activity\b", r"\bthreat intelligence match\b",
        r"\bquarantined (?:file|payload|message)\b",
    ),
}

# Context that signals an alert may be security-relevant even when the exact
# attack name is absent. This is a conservative safety net, not a full detector.
SECURITY_CONTEXT = (
    r"\b(?:alert|incident|detection|event|investigation)\b.{0,50}"
    r"\b(?:suspicious|anomalous|unauthori[sz]ed|malicious|compromis(?:e|ed)|"
    r"exfiltrat(?:ion|e)|exploit|intrusion|credential|endpoint|firewall|"
    r"authentication|privilege|beacon(?:ing)?|quarantin)\b",
    r"\b(?:suspicious|anomalous|unauthori[sz]ed|malicious|compromis(?:e|ed)|"
    r"exfiltrat(?:ion|e)|exploit|intrusion|credential|endpoint|firewall|"
    r"authentication|privilege|beacon(?:ing)?|quarantin)\b.{0,50}"
    r"\b(?:alert|incident|detection|event|activity|attempt|login|process|traffic)\b",
)

COMPILED = {
    group: tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns)
    for group, patterns in SOC_INDICATORS.items()
}
COMPILED_CONTEXT = tuple(re.compile(p, re.IGNORECASE) for p in SECURITY_CONTEXT)


def _content_text(record: dict[str, Any]) -> str:
    """Build searchable text from alert content; never include source_file/filename."""
    parts: list[str] = []
    for key in (
        "title", "description", "message", "details", "raw_text", "event_type",
        "mitre_category", "product", "severity", "category", "subcategory",
    ):
        value = record.get(key)
        if isinstance(value, (str, int, float)) and str(value).strip():
            parts.append(str(value))
    entities = record.get("entities")
    if isinstance(entities, list):
        parts.extend(str(x) for x in entities if isinstance(x, (str, int, float)))
    elif isinstance(entities, dict):
        parts.extend(f"{k}: {v}" for k, v in entities.items())
    text = "\n".join(parts).strip()
    try:  # also read hidden/look-alike characters and split keywords the way a human would
        from .extraction_normalization import deobfuscated_text
        return deobfuscated_text(text).strip()
    except Exception:
        return text


def revalidate(record: dict[str, Any]) -> dict[str, Any]:
    text = _content_text(record)
    matched: list[str] = []
    evidence: list[str] = []

    for group, patterns in COMPILED.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                matched.append(group)
                evidence.append(match.group(0))
                break

    context_matches = [p.search(text).group(0) for p in COMPILED_CONTEXT if p.search(text)]
    evidence.extend(context_matches)

    title = str(record.get("title") or "").strip()
    description = str(record.get("description") or "").strip()
    missing_content = not title or not description

    if matched or context_matches or missing_content:
        final = "SOC"
        if missing_content:
            reason = "Missing title/description; conservatively retained as SOC to avoid silently losing a possible alert."
        else:
            reason = "Independent second-pass security indicators/context found; conservatively classified as SOC."
    else:
        final = "NON_SOC"
        reason = "No second-pass security indicators found in available alert content; original NON_SOC decision retained."

    result = dict(record)
    result["initial_classification"] = record.get("classification", "NON_SOC")
    result["revalidation"] = {
        "method": "independent_conservative_pattern_scan_v1",
        "matched_indicator_groups": sorted(set(matched)),
        "evidence_snippets": list(dict.fromkeys(evidence))[:20],
        "missing_title_or_description": missing_content,
        "reason": reason,
    }
    result["final_classification"] = final
    result["classification"] = final
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Revalidate records initially classified as NON_SOC.")
    parser.add_argument("--input", default=str(ROOT / "non_soc_alerts_output.json"))
    parser.add_argument("--output-dir", default=str(ROOT / "revalidation_output"))
    args = parser.parse_args()

    input_path = Path(args.input)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        payload = json.loads(input_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read input JSON: {exc}")
        return 1
    if not isinstance(payload, list):
        print("ERROR: expected input JSON to contain a list of alert records.")
        return 1

    results = [revalidate(r) for r in payload if isinstance(r, dict)]
    invalid_records = len(payload) - len(results)
    recovered = [r for r in results if r["final_classification"] == "SOC"]
    retained = [r for r in results if r["final_classification"] == "NON_SOC"]

    (output_dir / "revalidated_soc_alerts.json").write_text(
        json.dumps(recovered, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (output_dir / "revalidated_non_soc_alerts.json").write_text(
        json.dumps(retained, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (output_dir / "revalidation_results.json").write_text(
        json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    report = {
        "input_file": str(input_path.name),
        "method": "independent_conservative_pattern_scan_v1",
        "input_non_soc_records": len(payload),
        "records_revalidated": len(results),
        "reclassified_non_soc_to_soc": len(recovered),
        "remaining_non_soc": len(retained),
        "invalid_non_object_records": invalid_records,
        "reconciliation_passed": len(results) + invalid_records == len(payload)
            and len(recovered) + len(retained) == len(results),
        "final_categories": ["SOC", "NON_SOC"],
        "limitations": [
            "Pattern-based revalidation cannot guarantee zero false negatives.",
            "Conservative SOC defaults may increase false positives.",
            "Validate recovered alerts against analyst-reviewed ground truth.",
        ],
    }
    (output_dir / "revalidation_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print("NON-SOC REVALIDATION COMPLETE")
    print(f"Input records:                 {len(payload)}")
    print(f"Records revalidated:           {len(results)}")
    print(f"Reclassified as SOC:           {len(recovered)}")
    print(f"Remaining Non-SOC:              {len(retained)}")
    print(f"Invalid records:                {invalid_records}")
    print(f"Reconciliation passed:          {report['reconciliation_passed']}")
    print(f"Output directory:               {output_dir}")
    return 0 if report["reconciliation_passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
