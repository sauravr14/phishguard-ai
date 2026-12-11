"""AI module tests — the provider call is mocked; no network, no key."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest

from app.ai import analyse_with_ai
from app.scanner import scan_email


def _result():
    return scan_email(
        "body",
        content="URGENT: Your account will be closed today. Click here to verify "
                "your password: https://bit.ly/abc123",
        sender_hint="support@micros0ft-secure.xyz",
        subject_hint="Urgent account verification",
    )


def _fake_call(content, model="liquid/lfm-2.5-2.6b:free"):
    def fake(api_key, model_name, system, user):
        assert api_key == "test-key"
        return {"content": content, "model_used": model}
    return fake


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")


def test_ai_phishing_adds_points_and_finding(monkeypatch):
    payload = json.dumps({
        "category": "phishing", "confidence": 92,
        "explanation": "Urgent pressure plus a credential request via a shortened link.",
        "evidence": ["Your account will be closed today", "verify your password"],
        "recommendations": ["Do not click the link."],
    })
    monkeypatch.setattr("app.ai._call_model", _fake_call(payload))
    r = _result()
    before = r.risk_points
    out = analyse_with_ai(r, "URGENT: Your account will be closed today. Click here "
                               "to verify your password: https://bit.ly/abc123", True)
    assert out["status"] == "completed"
    assert out["category"] == "phishing"
    assert out["points_added"] == 10
    assert any(f.rule_id == "AI-01" for f in r.findings)
    assert out["evidence"] == ["Your account will be closed today",
                               "verify your password"]


def test_ai_drops_unverified_evidence(monkeypatch):
    payload = json.dumps({
        "category": "phishing", "confidence": 88,
        "explanation": "Looks like phishing.",
        "evidence": ["Your account will be closed today",
                     "totally invented quote that is not in the email"],
        "recommendations": [],
    })
    monkeypatch.setattr("app.ai._call_model", _fake_call(payload))
    r = _result()
    out = analyse_with_ai(r, "Your account will be closed today.", True)
    assert out["evidence"] == ["Your account will be closed today"]


def test_ai_legitimate_adds_nothing(monkeypatch):
    payload = json.dumps({
        "category": "legitimate", "confidence": 80,
        "explanation": "A routine message with no pressure or credential request.",
        "evidence": [], "recommendations": [],
    })
    monkeypatch.setattr("app.ai._call_model", _fake_call(payload))
    r = scan_email("body", content="Weekly digest is out.")
    out = analyse_with_ai(r, "Weekly digest is out.", True)
    assert out["status"] == "completed"
    assert out["points_added"] == 0
    assert not any(f.rule_id == "AI-01" for f in r.findings)


def test_ai_malformed_response_degrades_to_rules_only(monkeypatch):
    monkeypatch.setattr("app.ai._call_model", _fake_call("not json at all {{{"))
    r = _result()
    out = analyse_with_ai(r, "some body", True)
    assert out["status"] == "unavailable"
    assert out["points_added"] == 0
    assert not any(f.rule_id == "AI-01" for f in r.findings)


def test_ai_provider_error_falls_back_then_unavailable(monkeypatch):
    def failing(api_key, model_name, system, user):
        raise RuntimeError("model unavailable (HTTP 402)")
    monkeypatch.setattr("app.ai._call_model", failing)
    r = _result()
    out = analyse_with_ai(r, "some body", True)
    assert out["status"] == "unavailable"
    assert "402" in out["note"]


def test_ai_off_without_consent(monkeypatch):
    called = []
    monkeypatch.setattr("app.ai._call_model",
                        lambda *a: called.append(1) or {"content": "{}", "model_used": "x"})
    r = _result()
    out = analyse_with_ai(r, "body", False)
    assert out["enabled"] is False
    assert called == []


def test_ai_unavailable_without_key(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY")
    called = []
    monkeypatch.setattr("app.ai._call_model",
                        lambda *a: called.append(1) or {"content": "{}", "model_used": "x"})
    r = _result()
    out = analyse_with_ai(r, "body", True)
    assert out["enabled"] is True
    assert out["status"] == "unavailable"
    assert called == []
