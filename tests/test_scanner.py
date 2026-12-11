"""Scanner unit tests — synthetic fixtures only, no live URLs fetched."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.scanner import defang, scan_email

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def _load(name):
    with open(os.path.join(FIX, name), "rb") as fh:
        return fh.read()


def test_legit_newsletter_is_low():
    r = scan_email("eml", raw_bytes=_load("legit_newsletter.eml"))
    assert r.verdict == "Low observed risk"
    assert r.risk_points < 25
    assert r.coverage_percent >= 80


def test_password_reset_is_low():
    r = scan_email("eml", raw_bytes=_load("password_reset.eml"))
    # A plain reset link is a credential-adjacent signal, but alone it must
    # not push a legitimate reset into Suspicious.
    assert r.verdict == "Low observed risk"
    assert r.risk_points < 25


def test_phishing_credential_is_high_or_likely():
    r = scan_email("eml", raw_bytes=_load("phishing_credential.eml"))
    assert r.verdict in ("High risk", "Likely phishing")
    assert r.risk_points >= 40  # High-risk override band (spec section 8)
    ids = {f.rule_id for f in r.findings if f.status in ("detected", "failed")}
    assert "AUTH-01" in ids  # spf/dkim/dmarc fail reported
    assert "SOC-02" in ids  # credential request
    assert "SOC-04" in ids  # Microsoft impersonation
    assert any(ioc["type"] == "url" for ioc in r.iocs)


def test_invoice_scam_is_high():
    r = scan_email("eml", raw_bytes=_load("invoice_scam.eml"))
    assert r.verdict in ("High risk", "Likely phishing")
    assert r.attachments, "attachment should be extracted"
    assert r.attachments[0]["filename"] == "invoice.pdf.exe"
    assert r.attachments[0]["sha256"]
    ids = {f.rule_id for f in r.findings if f.status == "detected"}
    assert "ATT-01" in ids or "ATT-03" in ids
    assert "SOC-03" in ids  # payment / invoice theme


def test_malformed_mime_does_not_crash():
    r = scan_email("eml", raw_bytes=_load("malformed.eml"))
    assert r.verdict in ("Low observed risk", "Suspicious", "Insufficient evidence")
    assert isinstance(r.risk_points, int)


def test_missing_headers_reduces_coverage_and_flags():
    r = scan_email("eml", raw_bytes=_load("missing_headers.eml"))
    ids = {f.rule_id for f in r.findings}
    assert "AUTH-01" in ids  # no Authentication-Results -> unavailable
    assert r.verdict in ("Low observed risk", "Insufficient evidence", "Suspicious")


def test_body_only_is_insufficient_or_low_with_limited_coverage():
    r = scan_email("body", content="Hi, just checking in about tomorrow's meeting.")
    assert r.coverage_percent <= 60
    assert r.verdict in ("Low observed risk", "Insufficient evidence")
    assert any("Body-only" in lim for lim in r.limitations)


def test_body_phishing_text_scores():
    r = scan_email(
        "body",
        content="URGENT: Your account will be closed today. Click here to verify "
                "your password and enter your OTP now: https://bit.ly/abc123",
        sender_hint="support@micros0ft-secure.xyz",
        subject_hint="Urgent account verification - Microsoft",
    )
    assert r.risk_points >= 25
    assert r.verdict in ("Suspicious", "High risk", "Likely phishing")


def test_lenient_case_fixture_is_high():
    """Regression: the urgency + credential + mismatched reply-to +
    suspicious-link combination used to score Low (15 pts) as body-only.
    As a full email it must land High / Likely phishing."""
    r = scan_email("eml", raw_bytes=_load("phishing_body_lenient.eml"))
    assert r.verdict in ("High risk", "Likely phishing")
    assert r.risk_points >= 40
    ids = {f.rule_id for f in r.findings if f.status in ("detected", "failed")}
    assert "SOC-01" in ids  # urgency
    assert "SOC-02" in ids  # credential request
    assert "AUTH-02" in ids  # Reply-To domain differs from From
    assert "URL-02" in ids  # shortener
    assert "DOM-04" in ids or "DOM-05" in ids  # typosquat / brand-in-domain


def test_body_only_urgency_plus_credential_is_not_low():
    """The exact old lenient case: body-only urgency + credential request
    scored Low at 15 points. It must now be at least Suspicious."""
    r = scan_email(
        "body",
        content="URGENT: Your account will be closed today. Click here to "
                "verify your password and sign in now.",
    )
    assert r.risk_points >= 20
    assert r.verdict in ("Suspicious", "High risk", "Likely phishing")


def test_defang():
    assert defang("https://evil.example.com/x") == "hxxps://evil[.]example[.]com/x"
    assert defang("http://a.b") == "hxxp://a[.]b"


def test_misleading_link_text():
    html = ('<html><body><a href="https://evil.example.com/login">'
            'https://paypal.com/login</a></body></html>')
    r = scan_email("raw", content=f"From: x@y.com\nContent-Type: text/html\n\n{html}")
    ids = {f.rule_id for f in r.findings if f.status == "detected"}
    assert "URL-01" in ids


def test_no_urls_no_crash_and_no_false_url_findings():
    r = scan_email("body", content="Hello, no links here at all.")
    assert not any(f.rule_id.startswith("URL-0") and f.status == "detected"
                   for f in r.findings if f.rule_id != "URL-00")
