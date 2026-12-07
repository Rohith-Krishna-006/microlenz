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

EXTERNAL_SYSTEM = """You are a SOC investigation assistant.
Use only the supplied standardized security facts.
Do not invent evidence, people, organizations or assets.
The ML verdict is advisory, not a final decision.
Explain evidence limitations explicitly.
Return one JSON object containing:
summary, severity_assessment, business_impact,
verdict_explanation, supporting_evidence,
weakening_evidence, alternative_explanation,
what_would_change, key_findings, factors,
recommended_steps and sir.
The sir must contain synopsis, sections and recommendations.
Provide generic investigation steps for analyst review.
Do not claim an attack succeeded without supporting evidence."""


def build_external_prompt(incident, ml, context):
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
            r"\\bT[0-9]{4}\\b",
            str(incident.get("mitre_techniques") or "").upper()
        )
        if t in TECHNIQUES
    })

    facts = {
        "task": "incident_analysis",
        "severity": severity,
        "ml_verdict": verdict,
        "mitre_techniques": techniques,
    }

    return json.dumps(
        facts, sort_keys=True, separators=(",", ":")
    )


def validate_external_request(system, user):
    if system != EXTERNAL_SYSTEM:
        raise PrivacyViolation("Unapproved external system prompt")

    try:
        facts = json.loads(user)
    except (TypeError, ValueError):
        raise PrivacyViolation("Invalid external facts")

    expected = {
        "task", "severity", "ml_verdict",
        "mitre_techniques"
    }

    if not isinstance(facts, dict) or set(facts) != expected:
        raise PrivacyViolation("Unapproved external fields")

    if facts["task"] != "incident_analysis":
        raise PrivacyViolation("Unapproved external task")

    if facts["severity"] not in list(SEVERITIES.values()) + ["Unknown"]:
        raise PrivacyViolation("Invalid severity")

    if facts["ml_verdict"] not in list(VERDICTS):
        raise PrivacyViolation("Invalid verdict")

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

    canonical = json.dumps(
        facts, sort_keys=True, separators=(",", ":")
    )

    if user != canonical:
        raise PrivacyViolation("Noncanonical external payload")

