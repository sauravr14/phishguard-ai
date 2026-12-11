"""Domain / scam-domain intelligence (v1.1).

Two parts:

1. Lookalike / typosquat / homoglyph checks live in scanner.py
   (lookalike_check) and run inside scan_email on every scan — they are
   purely local, no data leaves the server. This module reuses the same
   check only to fill the per-domain report record (findings are NOT
   duplicated here).
2. RDAP: with reputation consent, the domain is looked up at rdap.org for
   its registration date and registrar. Newly-registered domains are a
   strong phishing signal (<30 days) or a moderate one (<90 days). Any
   lookup failure is reported as "unavailable" — never as clean.

Nothing here visits the domain or fetches the URL.
"""
from __future__ import annotations

from datetime import datetime, timezone

import httpx

from .scanner import Finding, defang, lookalike_check

RDAP_URL = "https://rdap.org/domain/"
RDAP_TIMEOUT = 8.0
MAX_DOMAINS = 8


def _rdap_lookup(domain: str) -> dict:
    """Query rdap.org for one domain. Returns {status, created, registrar, detail}."""
    try:
        with httpx.Client(timeout=RDAP_TIMEOUT, follow_redirects=True) as c:
            r = c.get(RDAP_URL + domain, headers={"Accept": "application/json"})
        if r.status_code == 404:
            return {"status": "not_found",
                    "detail": "RDAP reports no registration record for this domain."}
        if r.status_code != 200:
            return {"status": "unavailable",
                    "detail": f"RDAP returned HTTP {r.status_code}."}
        data = r.json()
    except Exception as exc:
        return {"status": "unavailable",
                "detail": f"RDAP lookup failed: {type(exc).__name__}"}
    created = None
    for ev in data.get("events", []) or []:
        if ev.get("eventAction") == "registration" and ev.get("eventDate"):
            created = ev["eventDate"]
            break
    registrar = None
    for ent in data.get("entities", []) or []:
        if "registrar" in (ent.get("roles") or []):
            for v in ent.get("vcardArray", [None, []])[1] or []:
                if v and v[0] == "fn":
                    registrar = v[3]
                    break
            if registrar:
                break
    return {"status": "ok", "created": created, "registrar": registrar,
            "detail": "RDAP record retrieved."}


def _domain_age_days(created: str | None) -> int | None:
    if not created:
        return None
    try:
        dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).days
    except Exception:
        return None


def analyse_domains(result, consent_reputation: bool,
                    sender_domain: str = "") -> list:
    """RDAP age checks (consent only) for the domains in a ScanResult,
    plus lookalike records for the report. Appends RDAP findings to
    result; lookalike findings were already added by scan_email.
    Returns a list of per-domain intel records. Caller re-scores."""
    domains: list = []
    seen = set()

    def add(dom, source):
        dom = (dom or "").lower().strip().rstrip(".")
        if dom and "." in dom and dom not in seen and len(domains) < MAX_DOMAINS:
            seen.add(dom)
            domains.append({"domain": dom, "source": source})

    if sender_domain:
        add(sender_domain, "sender")
    for ioc in result.iocs:
        if ioc.get("type") == "domain":
            add(ioc.get("value", ""), ioc.get("source", "link"))

    out = []
    rdap_cache: dict = {}
    for entry in domains:
        dom = entry["domain"]
        rec = {"domain": dom, "defanged": defang(dom), "source": entry["source"],
               "lookalike": [], "rdap": None}
        for rule_id, sev, title, expl, ev, pts in lookalike_check(dom):
            rec["lookalike"].append({"rule_id": rule_id, "title": title,
                                     "points": pts})
        if consent_reputation:
            if dom not in rdap_cache:
                rdap_cache[dom] = _rdap_lookup(dom)
            rd = rdap_cache[dom]
            rec["rdap"] = rd
            age = _domain_age_days(rd.get("created"))
            if rd.get("status") == "ok" and age is not None:
                rec["rdap"]["age_days"] = age
                who = f"Registered {age} day(s) ago" + (
                    f" via {rd['registrar']}" if rd.get("registrar") else "")
                if age < 30:
                    result.findings.append(Finding(
                        "DOM-02", "domain", "high", "detected",
                        f"Newly-registered domain ({age} days old)",
                        "Domains registered very recently are a strong "
                        "phishing signal: scam domains are typically created "
                        "days before a campaign and abandoned after.",
                        f"{defang(dom)} — {who}", points=10,
                        mitre="T1566.002"))
                elif age < 90:
                    result.findings.append(Finding(
                        "DOM-03", "domain", "medium", "detected",
                        f"Recently-registered domain ({age} days old)",
                        "This domain was registered less than 90 days ago. "
                        "Legitimate brands rarely send mail from such young "
                        "domains.",
                        f"{defang(dom)} — {who}", points=5))
                else:
                    result.findings.append(Finding(
                        "DOM-00", "domain", "low", "passed",
                        f"Domain registered {age} days ago",
                        "An established registration age is a weak positive "
                        "signal; it does not prove the message is safe.",
                        f"{defang(dom)} — {who}"))
            elif rd.get("status") == "not_found":
                result.findings.append(Finding(
                    "DOM-07", "domain", "low", "unavailable",
                    "No RDAP record for domain",
                    "No registration record exists for this domain in RDAP. "
                    "This is unusual for a real sender domain.",
                    defang(dom)))
            else:
                result.findings.append(Finding(
                    "DOM-07", "domain", "low", "unavailable",
                    "RDAP lookup unavailable for domain",
                    "The domain's registration age could not be checked: "
                    f"{rd.get('detail', 'lookup failed')}. Reported as "
                    "unavailable, never as clean.",
                    defang(dom)))
        out.append(rec)
    return out
