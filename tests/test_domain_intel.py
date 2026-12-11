"""Domain-intel tests — lookalike checks are local; RDAP is mocked."""
import os
import sys
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.domain_intel import analyse_domains
from app.scanner import lookalike_check, scan_email


def _rules(domain):
    return [r[0] for r in lookalike_check(domain)]


def test_typosquat_micros0ft():
    assert "DOM-04" in _rules("micros0ft-secure.xyz")


def test_typosquat_paypa1():
    assert "DOM-04" in _rules("paypa1.com")


def test_brand_in_non_official_domain():
    assert "DOM-05" in _rules("paypal-support.com")
    assert "DOM-05" in _rules("microsoft-secure.xyz")


def test_official_domains_are_clean():
    assert _rules("paypal.com") == []
    assert _rules("microsoft.com") == []
    assert _rules("login.microsoft.com") == []
    assert _rules("google.com") == []


def test_no_false_positive_on_substring_brand():
    # pineapple.com contains "apple" but not at a token boundary.
    assert _rules("pineapple.com") == []
    assert _rules("example-news.com") == []


def test_punycode_flagged():
    assert "DOM-06" in _rules("xn--pple-43d.com")


def _fake_rdmap(monkeypatch, days_ago=None, status="ok"):
    def fake(domain):
        if status != "ok":
            return {"status": status, "detail": "mocked failure"}
        created = (datetime.now(timezone.utc) - timedelta(days=days_ago)
                   ).isoformat().replace("+00:00", "Z")
        return {"status": "ok", "created": created, "registrar": "Mock Registrar",
                "detail": "mocked"}
    monkeypatch.setattr("app.domain_intel._rdap_lookup", fake)


def test_rdap_new_domain_is_strong_signal(monkeypatch):
    _fake_rdmap(monkeypatch, days_ago=10)
    r = scan_email("body", content="hello", sender_hint="a@brand-new-domain.xyz")
    out = analyse_domains(r, True, "brand-new-domain.xyz")
    assert any(f.rule_id == "DOM-02" and f.points == 10 for f in r.findings)
    assert out[0]["rdap"]["age_days"] == 10


def test_rdap_60_day_domain_is_moderate(monkeypatch):
    _fake_rdmap(monkeypatch, days_ago=60)
    r = scan_email("body", content="hello", sender_hint="a@two-months-old.example")
    analyse_domains(r, True, "two-months-old.example")
    assert any(f.rule_id == "DOM-03" and f.points == 5 for f in r.findings)


def test_rdap_old_domain_passes(monkeypatch):
    _fake_rdmap(monkeypatch, days_ago=400)
    r = scan_email("body", content="hello", sender_hint="a@old.example")
    analyse_domains(r, True, "old.example")
    assert any(f.rule_id == "DOM-00" and f.status == "passed" for f in r.findings)


def test_rdap_failure_is_unavailable_not_clean(monkeypatch):
    _fake_rdmap(monkeypatch, status="unavailable")
    r = scan_email("body", content="hello", sender_hint="a@some.example")
    analyse_domains(r, True, "some.example")
    assert any(f.rule_id == "DOM-07" and f.status == "unavailable" for f in r.findings)
    assert not any(f.rule_id == "DOM-02" for f in r.findings)


def test_rdap_not_run_without_consent(monkeypatch):
    called = []
    monkeypatch.setattr("app.domain_intel._rdap_lookup",
                        lambda d: called.append(d) or {"status": "ok"})
    r = scan_email("body", content="hello", sender_hint="a@some.example")
    out = analyse_domains(r, False, "some.example")
    assert called == []
    assert out[0]["rdap"] is None
