"""Strict data projection for external LLM processing."""

import json

from app.pipeline.llm.guard import PrivacyViolation


SEVERITIES = {
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
    "informational": "Informational",
}

VERDICTS = {"TP", "FP", "NR"}

TECHNIQUES = {
    "T1110", "T1621", "T1566", "T1598",
    "T1021", "T1563", "T1059", "T1071",
    "T1105", "T1204", "T1486", "T1190",
    "T1189", "T1550", "T1558", "T1098",
    "T1003", "T1114", "T1567", "T1041",
    "T1048", "T1530", "T1562", "T1070",
    "T1595", "T1046", "T1133", "T1539",
    "T1185",
}


SIGNALS = {
    "post_activity_suspicious",
    "new_location_for_user",
    "ip_is_anonymizer",
    "executed_or_opened",
    "c2_traffic_observed",
    "lateral_movement_observed",
    "exploit_confirmed",
    "asset_exploitable",
    "broad_permissions",
    "followon_activity",
    "file_signed_trusted",
    "sender_mismatch_return_path",
    "zap_quarantined_before_click",
}

SIGNAL_STATES = {
    "reported_present",
    "reported_absent",
    "text_indication",
    "intel_present",
    "intel_absent",
}

PROBABILITY_BANDS = {
    "low", "moderate", "high", "unknown"
}

EXTERNAL_SYSTEM = """You are a concise SOC investigation assistant.
Use only the supplied standardized security facts.
The ML verdict is advisory, not a final decision.
Reported signals are not independently confirmed evidence.
Text indications are inferred, not confirmed.
An absent signal does not prove an attack did not occur.
Never invent identities, assets, events or evidence.
Return exactly one JSON object with these keys:
summary, severity_assessment, business_impact,
verdict_explanation, supporting_evidence,
weakening_evidence, alternative_explanation,
what_would_change, key_findings, factors,
recommended_steps, sir.

Evidence lists contain strings.
key_findings contains objects with finding, strength,
source and conclusion.
Strength must be Confirmed, Suspicious,
Negative finding or Unverified.

factors contains why_suspicious, attack_technique,
alternative_explanation, account_or_asset_compromise,
lateral_movement, privilege_escalation,
data_exfiltration and control_effectiveness.

sir contains synopsis, sections and recommendations.
Each section contains title and text.

Keep summary under 60 words.
Keep other explanations under 30 words each.
Provide at most 4 key findings and 6 recommended steps.
Keep SIR to at most 3 short sections.
Avoid repeating the same explanation.
Aim for 1000-1500 output tokens."""


def probability_band(value):
    if type(value) not in (int, float):
        return "unknown"

    if not 0 <= value <= 1:
        return "unknown"

    if value < 0.4:
        return "low"

    if value < 0.8:
        return "moderate"

    return "high"


def project_signals(findings):
    projected = {}

    for item in findings:
        if not isinstance(item, dict):
            continue

        field = item.get("field")

        if not isinstance(field, str) or field not in SIGNALS:
            continue

        value = item.get("value")

        # No arbitrary strings or numbers.
        if type(value) not in (bool, int):
            continue

        if value not in (0, 1):
            continue

        source = item.get("source")

        if source == "source record":
            state = "reported_present" if value else "reported_absent"
        elif source == "incident text" and value == 1:
            state = "text_indication"
        elif source == "AbuseIPDB":
            state = "intel_present" if value else "intel_absent"
        else:
            continue

        projected[field] = state

    return projected


def build_external_prompt(incident, ml, context, *, enrichment=()):
    import re

    severity = SEVERITIES.get(
        str(incident.get("severity", "")).lower(),
        "Unknown"
    )

    verdict = ml.get("verdict")

    if not isinstance(verdict, str) or verdict not in VERDICTS:
        verdict = "NR"

    techniques = sorted({
        t for t in re.findall(
            r"\bT[0-9]{4}\b",
            str(incident.get("mitre_techniques") or "").upper()
        )
        if t in TECHNIQUES
    })

    facts = {
        "task": "incident_analysis",
        "severity": severity,
        "ml_verdict": verdict,
        "mitre_techniques": techniques,
        "tp_probability_band": probability_band(
            ml.get("p_true_positive")
        ),
        "security_signals": project_signals(enrichment),
    }

    # Private context is intentionally not transmitted.
    return json.dumps(
        facts, sort_keys=True, separators=(",", ":")
    )


def validate_external_request(system, user):
    if system != EXTERNAL_SYSTEM:
        raise PrivacyViolation("Unapproved external system prompt")

    if not isinstance(user, str) or len(user) > 4096:
        raise PrivacyViolation("Invalid external payload length")

    try:
        facts = json.loads(user)
    except (TypeError, ValueError):
        raise PrivacyViolation("Invalid external JSON")

    expected = {
        "task", "severity", "ml_verdict",
        "mitre_techniques", "tp_probability_band",
        "security_signals"
    }

    if not isinstance(facts, dict) or set(facts) != expected:
        raise PrivacyViolation("Unapproved external fields")

    if facts["task"] != "incident_analysis":
        raise PrivacyViolation("Unapproved external task")

    if facts["severity"] not in list(SEVERITIES.values()) + ["Unknown"]:
        raise PrivacyViolation("Invalid severity")

    if facts["ml_verdict"] not in list(VERDICTS):
        raise PrivacyViolation("Invalid verdict")

    if facts["tp_probability_band"] not in list(PROBABILITY_BANDS):
        raise PrivacyViolation("Invalid probability band")

    techniques = facts["mitre_techniques"]

    if not isinstance(techniques, list):
        raise PrivacyViolation("Invalid techniques")

    if any(
        not isinstance(t, str) or t not in TECHNIQUES
        for t in techniques
    ):
        raise PrivacyViolation("Unapproved technique")

    if techniques != sorted(set(techniques)):
        raise PrivacyViolation("Invalid technique ordering")

    signals = facts["security_signals"]

    if not isinstance(signals, dict):
        raise PrivacyViolation("Invalid signals")

    for key, value in signals.items():
        if key not in SIGNALS:
            raise PrivacyViolation("Unapproved signal")

        if not isinstance(value, str) or value not in SIGNAL_STATES:
            raise PrivacyViolation("Unapproved signal value")

    canonical = json.dumps(
        facts, sort_keys=True, separators=(",", ":")
    )

    if user != canonical:
        raise PrivacyViolation("Noncanonical external payload")
