"""SOC gateway: keep SOC incidents, drop non-SOC records.

Pass 1 and 2 are the data-extraction code unchanged (content classification + conservative revalidation).
Pass 3 adds detection-source wording the first two miss (failed/successful logins, click-jacking, explicit
attacker wording ...). A record is dropped only when all three passes find no security signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from app.vendor.extraction.extraction_normalization import classify_soc_content
from app.vendor.extraction.non_soc_revalidation import revalidate

THIRD_PASS = re.compile(
    r"(?i)\b(?:failed (?:log ?ins?|log ?ons?|sign-?ins?|authentications?|attempts?)|successful (?:log ?in|sign-?in) after|"
    r"login(?:s)? (?:failure|anomal\w+)|click-?jacking|ui redress|attacker|adversary|malicious|suspicious|compromis\w*|"
    r"unauthori[sz]ed|exploit\w*|payload|beacon\w*|exfiltrat\w*|enumeration|harvest(?:ing)?|decrypt later|"
    r"token abuse|forwarding rule|inbox rule|mass (?:export|download)|print-based|impossible travel|"
    r"privilege|persistence|lateral|ransom\w*|phish\w*|spoof\w*|brute|spray\w*|stuffing|mfa)\b"
)


@dataclass
class GatewayResult:
    is_soc: bool
    reason: str
    soc_score: float
    signals: list[str] = field(default_factory=list)
    passes: dict = field(default_factory=dict)


def classify(record: dict) -> GatewayResult:
    title, desc = record.get("title") or "", record.get("description") or ""
    p1 = classify_soc_content(title, desc, record.get("product") or "", record.get("alert_category") or "")
    passes = {"content": {"label": p1["label"], "score": p1["soc_score"], "reason": p1["reason"]}}
    if p1["label"] == "SOC":
        return GatewayResult(True, p1["reason"], p1["soc_score"], p1["matched_signals"], passes)
    p2 = revalidate({"title": title, "description": desc, "classification": "NON_SOC",
                     "mitre_category": record.get("alert_category"), "product": record.get("product")})
    passes["revalidation"] = {"label": p2["final_classification"], "reason": p2["revalidation"]["reason"]}
    if p2["final_classification"] == "SOC":
        return GatewayResult(True, p2["revalidation"]["reason"], 0.6, p2["revalidation"]["matched_indicator_groups"], passes)
    hits = sorted({m.group(0).lower() for m in THIRD_PASS.finditer(f"{title}\n{desc}")})
    passes["detection_wording"] = {"label": "SOC" if hits else "NON_SOC", "hits": hits}
    if hits:
        return GatewayResult(True, "Security detection wording found: " + ", ".join(hits[:6]), 0.55, hits, passes)
    return GatewayResult(False, p1["reason"], p1["soc_score"], [], passes)
