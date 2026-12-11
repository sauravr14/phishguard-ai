# PhishGuard AI — MVP (Slice 1)

Explainable email threat investigation platform. Paste an email body, raw
source, or upload an EML file and get a verdict with evidence, coverage,
and limitations — without visiting any link or executing any attachment.

**Status:** local MVP, built and tested 2026-12-11. Not deployed anywhere.

## What is implemented (Slice 1 + Slice 2 enrichment)

- **FastAPI backend + SQLite** — no Redis/Celery/Postgres in the MVP.
- **Static frontend** served by the backend (`/`) — landing text, scanner tabs
  (paste body / raw source / EML upload), results with verdict, points,
  findings grouped by module, defanged IOCs, recommendations, JSON/PDF export.
- **Deterministic scanner** (`app/scanner.py`, rule version 1.0.0):
  - Headers/auth: From / Reply-To / Return-Path mismatches, missing
    Message-ID / Received, Authentication-Results *as reported* (SPF/DKIM/
    DMARC pass/fail) — never claimed as independently verified.
  - URLs/domains: visible + HTML href extraction, misleading link text,
    shorteners, suspicious TLDs, IP-literal URLs, deep subdomains, punycode,
    sender-domain TLD.
  - Attachments: SHA-256, risky extensions, extension/content mismatch,
    double extensions. Never executed, never uploaded anywhere.
  - Social engineering: urgency, credential/OTP requests, payment diversion
    / invoice, impersonation (brand mentioned vs sender domain), BEC / job scams.
  - Scoring per spec §8 weights (auth 20, malicious URL 25, impersonation 15,
    social engineering 15, attachment 15, domain 10), per-category caps,
    verdict bands Low / Suspicious / High / Likely phishing, plus
    **Insufficient evidence** when coverage is sparse, and a documented
    high-risk override (40+ points, a strong finding, 3+ modules).
- **Free enrichment, opt-in only** (`app/enrichment.py`): URLhaus (URL) and
  ThreatFox (hash). No VirusTotal (needs a key). Provider failure/timeout
  returns `unavailable`, never `clean`. AI is **OFF** — the API accepts
  `consent_ai` but ignores it.
- **API:** `POST /api/v1/scans`, `GET /api/v1/scans/{id}`,
  `GET /api/v1/scans/{id}/report` (JSON), `GET /api/v1/scans/{id}/report.pdf`,
  `DELETE /api/v1/scans/{id}`, `GET /healthz`.
- **Privacy/retention:** raw email content is never stored — only the derived
  report. Reports are private by random scan ID and expire after 24h; the
  delete endpoint removes them earlier.

## How to run locally

```bash
cd ~/workspace/phishguard-ai
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python run.py        # or: .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open http://127.0.0.1:8000 — scan a sample from `tests/fixtures/`
(e.g. `phishing_credential.eml` should come back High risk;
`legit_newsletter.eml` Low observed risk).

Run the tests:

```bash
.venv/bin/python -m pytest tests/ -q
# 18 passed (2026-12-11)
```

## Honest limits

- No live DNS/DKIM verification: authentication is only what the submitted
  headers *report*; pasted headers can be forged.
- No URL fetching: reputation is only via opt-in provider lookups of the URL
  string / hash. "Not listed" is not proof of safety.
- Rules only — no AI classifier, no labelled-data evaluation, no accuracy
  claims. A low score never guarantees safety.
- Single local SQLite file; no accounts, no auth beyond the random scan ID;
  do not expose this as-is on the public internet.
- Enrichment needs outbound internet to abuse.ch; offline it degrades to
  `unavailable` and the scan still completes.

## NOT implemented (later slices)

- Gmail Chrome extension (Slice 3)
- AI-assisted analysis (opt-in, provider abstraction)
- Accounts / private scan history
- Telegram bot, SIEM integrations
- Deployment (Docker Compose, GCP VPS, HTTPS, domain) — see spec §13

## Layout

```
app/
  main.py        FastAPI app + API routes
  scanner.py     deterministic detection engine + scoring
  enrichment.py  URLhaus / ThreatFox (opt-in, free, no key)
  store.py       SQLite report storage, 24h expiry
  report.py      minimal pure-stdlib PDF writer
  static/        frontend (index.html, vanilla JS)
tests/
  fixtures/      synthetic emails (newsletter, password reset, phishing,
                 invoice scam, malformed MIME, missing headers)
  test_scanner.py  test_api.py
```
