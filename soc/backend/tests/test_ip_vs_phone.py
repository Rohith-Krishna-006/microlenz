"""IP addresses and phone numbers must never be confused with each other."""
import pytest

from app.privacy.tokenizer import mask_incident

CASES = [
    ("Login from 10.20.4.31 blocked", {"IP": ["10.20.4.31"]}),
    ("Host WS-HB-0231 (10.20.4.31) beaconing", {"IP": ["10.20.4.31"], "HOST": ["WS-HB-0231"]}),
    ("Traffic 192.168.100.200 -> 185.220.101.47:443", {"IP": ["192.168.100.200", "185.220.101.47"]}),
    ("Source 203.0.113.77 at 09:15", {"IP": ["203.0.113.77"]}),
    ("Call +91 98450 12345 about it", {"PHONE": ["+91 98450 12345"]}),
    ("Phone 9845012345 then login from 10.0.0.5", {"PHONE": ["9845012345"], "IP": ["10.0.0.5"]}),
    ("Reach (415) 555-0132; device 172.16.254.1", {"PHONE": ["(415) 555-0132"], "IP": ["172.16.254.1"]}),
    ("IPv6 2001:db8::1 and mobile +44 7911 123456", {"IP": ["2001:db8::1"], "PHONE": ["+44 7911 123456"]}),
]


@pytest.mark.parametrize("text,expected", CASES)
def test_ip_and_phone_tagged_correctly(text, expected, registry):
    res = mask_incident({"source_ref": "t", "title": "t", "description": text}, registry)
    by_kind: dict[str, list[str]] = {}
    for kind, value, _ in res.vault.values():
        by_kind.setdefault(kind, []).append(value)
    for kind, values in expected.items():
        for v in values:
            assert v in by_kind.get(kind, []), f"{v!r} should be {kind}, got {by_kind}"
    for ip in expected.get("IP", []):
        assert ip not in by_kind.get("PHONE", []) and not any(ip in p for p in by_kind.get("PHONE", [])), by_kind
    for ph in expected.get("PHONE", []):
        assert ph not in by_kind.get("IP", []), by_kind
    for v in sum(expected.values(), []):
        assert v not in res.masked["description"]
