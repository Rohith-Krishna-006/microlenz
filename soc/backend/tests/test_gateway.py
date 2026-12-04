"""SOC gateway: security incidents pass, non-SOC records are dropped (including the cases the original passes missed)."""
import pytest

from app.pipeline.gateway import classify
from app.pipeline.normalize import to_canonical


def _rec(title, desc="", category="CredentialAccess"):
    return to_canonical({"source_ref": "t", "title": title, "description": desc, "alert_category": category,
                         "severity": "High", "product": "RAPID7_INSIGHTIDR"}, "replay")


@pytest.mark.parametrize("title,desc", [
    ("Multiple failed logins followed by a successful login", "27 failed logins then a successful sign-in"),
    ("Click-Jacking / UI Redress attempt on portal", "Transparent iframe overlay detected"),
    ("Credential Phishing email reported", "User reported a phishing email harvesting credentials"),
    ("Impossible Travel Activity Detected", "Sign-ins from two countries within 10 minutes"),
])
def test_security_incidents_pass(title, desc):
    assert classify(_rec(title, desc)).is_soc


def test_non_soc_record_is_dropped(samples):
    rec = next(r for r in samples if r.get("source_ref") == "TEST-NONSOC-1")
    res = classify(to_canonical(rec, "replay"))
    assert not res.is_soc and res.reason
