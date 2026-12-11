"""Free threat-intelligence enrichment (Slice 2, opt-in only).

Providers: URLhaus (URL reputation, no key) and ThreatFox (IOC by hash, no key).
No VirusTotal (needs an API key). Any provider failure, timeout or missing
result is reported as "unavailable" — never as clean. Submitted URLs are
never fetched or visited; only the URL string / hash is sent to the provider.
"""
from __future__ import annotations

import hashlib

import httpx

TIMEOUT = 8.0
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
THREATFOX_URL = "https://threatfox-api.abuse.ch/v1/"


def _client() -> httpx.Client:
    return httpx.Client(timeout=TIMEOUT, follow_redirects=False)


def check_urlhaus(url: str) -> dict:
    """Return {status, detail}. status: malicious | not_listed | unavailable."""
    try:
        with _client() as c:
            r = c.post(URLHAUS_URL, data={"url": url})
        data = r.json()
    except Exception as exc:
        return {"provider": "URLhaus", "status": "unavailable",
                "detail": f"Provider request failed: {type(exc).__name__}"}
    qs = data.get("query_status")
    if qs == "ok":
        threat = data.get("threat", "malicious")
        return {"provider": "URLhaus", "status": "malicious",
                "detail": f"Listed as {threat}; first seen {data.get('firstseen', 'unknown')}."}
    if qs in ("no_results", "invalid_url"):
        return {"provider": "URLhaus", "status": "not_listed",
                "detail": "URL is not in the URLhaus database. Not listed is not proof of safety."}
    return {"provider": "URLhaus", "status": "unavailable",
            "detail": f"Unexpected provider response ({qs})."}


def check_threatfox_sha256(sha256: str) -> dict:
    try:
        with _client() as c:
            r = c.post(THREATFOX_URL, json={"query": "search_ioc", "search_term": sha256})
        data = r.json()
    except Exception as exc:
        return {"provider": "ThreatFox", "status": "unavailable",
                "detail": f"Provider request failed: {type(exc).__name__}"}
    qs = data.get("query_status")
    if qs == "ok" and data.get("data"):
        first = data["data"][0]
        return {"provider": "ThreatFox", "status": "malicious",
                "detail": f"IOC known to ThreatFox: {first.get('threat_type', '')} "
                          f"{first.get('malware', '')} "
                          f"(confidence {first.get('confidence_level', '?')})."}
    if qs == "no_result":
        return {"provider": "ThreatFox", "status": "not_listed",
                "detail": "Hash is not in the ThreatFox database. Not listed is not proof of safety."}
    return {"provider": "ThreatFox", "status": "unavailable",
            "detail": f"Unexpected provider response ({qs})."}


def enrich(result, consent: bool) -> list:
    """Run opt-in enrichment against a ScanResult; returns provider results.

    A malicious provider hit adds a URL-01/ATT finding and re-scores.
    """
    if not consent:
        return [{"provider": "URLhaus", "status": "not_run",
                 "detail": "Reputation checks were not consented to."},
                {"provider": "ThreatFox", "status": "not_run",
                 "detail": "Reputation checks were not consented to."}]
    from .scanner import Finding

    out = []
    for ioc in result.iocs:
        if ioc["type"] != "url":
            continue
        res = check_urlhaus(ioc["value"])
        res["indicator"] = ioc["value"]
        out.append(res)
        if res["status"] == "malicious":
            result.findings.append(Finding(
                "URL-04", "url_reputation", "critical", "detected",
                "URL is listed as malicious by URLhaus",
                res["detail"], ioc["value"], points=25, mitre="T1566.002"))
    for att in result.attachments:
        res = check_threatfox_sha256(att["sha256"])
        res["indicator"] = att["filename"]
        out.append(res)
        if res["status"] == "malicious":
            result.findings.append(Finding(
                "ATT-04", "attachment", "critical", "detected",
                "Attachment hash is known malicious (ThreatFox)",
                res["detail"], att["filename"], points=15, mitre="T1566.001"))
    if not out:
        out.append({"provider": "URLhaus", "status": "not_run",
                    "detail": "No URLs or attachments to check."})
    # Re-score after enrichment findings.
    from .scanner import _score, _verdict
    points, per_cat = _score(result.findings)
    result.risk_points = points
    result.category_points = per_cat
    result.verdict = _verdict(points, result.coverage_percent, result.findings)
    return out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
