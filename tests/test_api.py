"""API integration tests — uses a temp SQLite DB, no network enrichment."""
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import pytest
from fastapi.testclient import TestClient

_tmp = tempfile.mkdtemp()
os.environ["PHISHGUARD_DB"] = os.path.join(_tmp, "test.db")

from app.main import app  # noqa: E402

client = TestClient(app, raise_server_exceptions=False)


def _wait_complete(scan_id: str, timeout: float = 15.0) -> dict:
    """Poll GET until the background enrichment marks the scan complete."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        r = client.get(f"/api/v1/scans/{scan_id}")
        assert r.status_code == 200, r.text
        last = r.json()
        if last.get("status") == "complete":
            return last
        time.sleep(0.1)
    raise AssertionError(f"scan {scan_id} never completed: {last}")


def test_healthz():
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_body_scan_and_retrieve_and_delete():
    r = client.post("/api/v1/scans", json={
        "input_type": "body",
        "content": "URGENT: Your Microsoft account will be closed today. Verify your "
                   "password and enter your OTP now at https://bit.ly/x",
        "subject": "Urgent Microsoft account verification", "sender": "a@b.xyz",
        "consent_reputation": False, "consent_ai": False,
    })
    assert r.status_code == 202, r.text
    data = r.json()
    assert data["scan_id"]
    # POST returns fast with the rules-only verdict; enrichment completes
    # in the background.
    assert data["status"] == "preliminary"
    assert data["verdict"] in ("Suspicious", "High risk", "Likely phishing")
    assert data["coverage_percent"] > 0
    assert data["ai"]["enabled"] is False

    data = _wait_complete(data["scan_id"])
    assert data["status"] == "complete"
    assert data["verdict"] in ("Suspicious", "High risk", "Likely phishing")

    got = client.get(f"/api/v1/scans/{data['scan_id']}")
    assert got.status_code == 200
    assert got.json()["scan_id"] == data["scan_id"]

    pdf = client.get(f"/api/v1/scans/{data['scan_id']}/report.pdf")
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")

    js = client.get(f"/api/v1/scans/{data['scan_id']}/report")
    assert js.status_code == 200
    assert js.json()["verdict"] == data["verdict"]

    dele = client.delete(f"/api/v1/scans/{data['scan_id']}")
    assert dele.status_code == 200
    assert client.get(f"/api/v1/scans/{data['scan_id']}").status_code == 404


def test_eml_upload():
    path = os.path.join(os.path.dirname(__file__), "fixtures", "legit_newsletter.eml")
    with open(path, "rb") as fh:
        r = client.post("/api/v1/scans", files={"file": ("test.eml", fh, "message/rfc822")},
                        data={"consent_reputation": "false"})
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "preliminary"
    data = _wait_complete(r.json()["scan_id"])
    assert data["status"] == "complete"
    assert data["verdict"] == "Low observed risk"


def test_unknown_scan_404():
    assert client.get("/api/v1/scans/doesnotexist").status_code == 404
    assert client.delete("/api/v1/scans/doesnotexist").status_code == 404


def test_invalid_input_400():
    r = client.post("/api/v1/scans", json={"input_type": "bogus", "content": "x"})
    assert r.status_code == 400


def test_frontend_served():
    r = client.get("/")
    assert r.status_code == 200
    assert b"PhishGuard" in r.content


def test_enrichment_off_by_default_reports_not_run():
    r = client.post("/api/v1/scans", json={
        "input_type": "body", "content": "See https://example.com/x",
        "consent_reputation": False})
    assert r.status_code == 202
    data = _wait_complete(r.json()["scan_id"])
    providers = {p["provider"]: p["status"] for p in data["provider_results"]}
    assert providers.get("URLhaus") == "not_run"


def test_ai_consent_without_key_degrades_to_rules_only(monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    r = client.post("/api/v1/scans", json={
        "input_type": "body", "content": "Hello, weekly digest here.",
        "consent_reputation": False, "consent_ai": True})
    assert r.status_code == 202, r.text
    # Preliminary: AI is pending, not yet decided.
    assert r.json()["ai"]["status"] == "pending"
    data = _wait_complete(r.json()["scan_id"])
    ai = data["ai"]
    assert ai["enabled"] is True
    assert ai["status"] == "unavailable"
    assert ai["points_added"] == 0


def test_preliminary_reports_pending_enrichment_then_completes(monkeypatch):
    """POST returns fast with status preliminary and pending AI/providers;
    polling upgrades the same scan to complete."""
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    r = client.post("/api/v1/scans", json={
        "input_type": "body", "content": "See https://example.com/x",
        "consent_reputation": True, "consent_ai": True})
    assert r.status_code == 202, r.text
    first = r.json()
    assert first["status"] == "preliminary"
    assert first["ai"]["status"] == "pending"
    assert {p["provider"]: p["status"] for p in first["provider_results"]} == {
        "URLhaus": "pending", "ThreatFox": "pending"}
    data = _wait_complete(first["scan_id"])
    assert data["status"] == "complete"
    # Verdict is set by the rules up front and must not disappear.
    assert data["verdict"] == first["verdict"]


def test_background_enrichment_failure_still_completes(monkeypatch):
    """If the background step throws, the scan must still land on
    complete (rules-only) — never stuck on preliminary."""
    import app.main as main_mod

    def boom(*a, **k):
        raise RuntimeError("provider exploded")

    monkeypatch.setattr(main_mod, "enrich", boom)
    r = client.post("/api/v1/scans", json={
        "input_type": "body", "content": "Hello, weekly digest here.",
        "consent_reputation": True, "consent_ai": False})
    assert r.status_code == 202, r.text
    data = _wait_complete(r.json()["scan_id"])
    assert data["status"] == "complete"
    assert data["verdict"] == "Low observed risk"
    assert any("Background enrichment failed" in lim
               for lim in data["limitations"])


def test_domain_intel_present_in_report():
    r = client.post("/api/v1/scans", json={
        "input_type": "body",
        "content": "Verify your password at https://micros0ft-secure.xyz/login",
        "sender": "support@micros0ft-secure.xyz",
        "consent_reputation": False})
    assert r.status_code == 202
    # Lookalike records are local, so they are already in the preliminary
    # report; the completed report must keep them.
    data = _wait_complete(r.json()["scan_id"])
    assert "domain_intel" in data
    assert any(d["domain"] == "micros0ft-secure.xyz" for d in data["domain_intel"])
    assert any(lk["rule_id"] == "DOM-04"
               for d in data["domain_intel"] for lk in d["lookalike"])


def test_rate_limit_429(monkeypatch):
    import app.main as main_mod
    monkeypatch.setattr(main_mod, "RATE_LIMIT_MAX", 2)
    monkeypatch.setattr(main_mod, "RATE_LIMIT_WINDOW", 600)
    main_mod._rate_buckets.clear()
    payload = {"input_type": "body", "content": "hello"}
    assert client.post("/api/v1/scans", json=payload).status_code == 202
    assert client.post("/api/v1/scans", json=payload).status_code == 202
    r = client.post("/api/v1/scans", json=payload)
    assert r.status_code == 429
    assert "Retry-After" in r.headers
    main_mod._rate_buckets.clear()
    monkeypatch.setattr(main_mod, "RATE_LIMIT_MAX", 30)
