"""Every kind of personal data is masked, masking is reversible, and the boundary check fails closed."""
import pytest

from app.privacy.tokenizer import MaskingError, assert_clean, detokenize, mask_free_text, mask_incident, strip_hint

PII_TEXTS = {
    "email": "Contact ravi.kumar@helios-bank.com today",
    "email_in_client_domain": "Sent to j.doe@ameri.in by the user",
    "ipv4": "Connection from 185.220.101.47 was blocked",
    "ipv6": "Seen from 2001:db8:85a3::8a2e:370:7334 overnight",
    "phone_intl": "Call him on +91 98450 12345.",
    "phone_us": "Escalate to (415) 555-0132 now",
    "person": "Reported by Priya Sharma from finance",
    "client": "Helios Bank tenant raised it",
    "internal_url": "Open https://portal.ameri.in/hr/payroll?id=7 to review",
    "mac": "Device aa:bb:cc:dd:ee:ff joined the network",
    "secret": "found password=Sup3rS3cret! in the script",
    "jwt": "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U leaked",
    "card": "Card 4111 1111 1111 1111 used",
    "ssn": "SSN 123-45-6789 on file",
    "aadhaar": "Aadhaar 2345 6789 0123 submitted",
    "pan": "PAN ABCPE1234F attached",
    "iban": "IBAN GB82WEST12345698765432 credited",
    "user_path": r"Dropped in C:\Users\rkumar\AppData\Roaming",
    "sid": "SID S-1-5-21-3623811015-3361044348-30300820-1013 logged on",
}
SECRETS_IN = {
    "email": ["ravi.kumar", "helios"], "email_in_client_domain": ["j.doe", "ameri"], "ipv4": ["185.220.101.47"],
    "ipv6": ["2001:db8"], "phone_intl": ["98450"], "phone_us": ["555-0132"], "person": ["Priya", "Sharma"],
    "client": ["Helios"], "internal_url": ["portal.ameri", "payroll"], "mac": ["aa:bb:cc"], "secret": ["Sup3rS3cret"],
    "jwt": ["eyJhbGci"], "card": ["4111 1111"], "ssn": ["123-45-6789"], "aadhaar": ["2345 6789 0123"],
    "pan": ["ABCPE1234F"], "iban": ["GB82WEST"], "user_path": ["rkumar"], "sid": ["3623811015"],
}


@pytest.mark.parametrize("kind", PII_TEXTS)
def test_free_text_pii_is_masked(kind, registry):
    out = mask_free_text(PII_TEXTS[kind], registry)
    for secret in SECRETS_IN[kind]:
        assert secret.lower() not in out.lower(), f"{kind}: {secret!r} leaked in {out!r}"


@pytest.mark.parametrize("text", [
    "MITRE T1110 brute force, CVE-2024-3400 exploited",
    "Hash 44d88612fea8a8f36de82e1278abb02f seen on 2026-12-03T09:02:00Z",
    "Severity High in country IN",
])
def test_security_indicators_are_kept(text, registry):
    out = mask_free_text(text, registry)
    for keep in ("T1110", "CVE-2024-3400", "44d88612fea8a8f36de82e1278abb02f", "High"):
        if keep in text:
            assert keep in out


def test_incident_round_trip(samples, registry):
    rec = next(r for r in samples if r.get("source_ref") == "TEST-PII-1")
    res = mask_incident(rec, registry)
    blob = repr(res.masked)
    for kind, value, _ in res.vault.values():
        assert value not in blob, f"{kind} value leaked into the masked record"
    vault = {strip_hint(t): v for t, (_, v, _) in res.vault.items()}
    assert detokenize(res.masked["description"], vault) == rec["description"]
    assert detokenize(res.masked["affected_user"], vault) == rec["affected_user"]


def test_every_sample_masks_cleanly(samples, registry):
    failures = []
    for rec in samples:
        try:
            res = mask_incident(rec, registry)
            assert_clean(res.masked, res.vault, registry)
        except MaskingError as exc:
            failures.append((rec.get("source_ref"), str(exc)))
    assert not failures, failures


def test_boundary_check_fails_closed(samples, registry):
    rec = next(r for r in samples if r.get("source_ref") == "TEST-PII-1")
    res = mask_incident(rec, registry)
    tampered = dict(res.masked, description=res.masked["description"] + " j.mehta@vertex-logistics.example")
    with pytest.raises(MaskingError):
        assert_clean(tampered, res.vault, registry)


@pytest.mark.parametrize("contents", [None, "clients: []\n", "clients: [{name: ''}]\n"])
def test_production_registry_fails_closed(tmp_path, monkeypatch, contents):
    from app.core.config import get_settings
    from app.privacy.registry import get_registry
    path = tmp_path / "clients.yml"
    if contents is not None:
        path.write_text(contents, encoding="utf-8")
    settings = get_settings()
    with monkeypatch.context() as mp:
        mp.setattr(settings, "environment", "production")
        mp.setattr(settings, "client_registry_file", path)
        get_registry.cache_clear()
        try:
            with pytest.raises(RuntimeError, match="Client privacy registry"):
                get_registry()
        finally:
            get_registry.cache_clear()
