# PhishGuard AI — v1.2.0 (real-world patterns + fast preliminary verdict)

## 🔗 Live links

- **Try it now (live app): https://mechanism-openings-constraint-trademarks.trycloudflare.com** — backend on Saurav's GCP VPS, served through a Cloudflare tunnel. Paste an email body, raw source, or upload an EML file and get a verdict with evidence.
- **Backend API (same host):** `https://mechanism-openings-constraint-trademarks.trycloudflare.com/healthz` — `{"status":"ok","rule_version":"1.2.0","ai_configured":true}`
- **Vercel frontend:** not live yet — deployment is blocked by a Vercel team-scope 403 (`manrisky73-gmailcoms-projects`: "You must re-authenticate to this scope"). The Vercel-ready files are in `vercel/` (synced with the v1.2 frontend, API rewrites point at the GCP backend); redeploy once team access is re-authorised. The tunnel link above is the working public link meanwhile, but note it changes when the tunnel restarts — see `PUBLIC_URL.txt` for the current one.
- **GitHub:** https://github.com/sauravr14/phishguard-ai

## What it does

PhishGuard AI is an explainable email threat investigation platform. Paste
an email body, raw source, or upload an EML file and get a verdict
(Low / Suspicious / High / Likely phishing, or Insufficient evidence)
with the evidence behind it, coverage, and limitations — without visiting
any link or executing any attachment. It combines deterministic checks
(headers/auth, URLs/domains, attachments, social engineering), free
threat-intel enrichment (URLhaus, ThreatFox, RDAP domain age), and
opt-in AI analysis via free OpenRouter models that reads the mail like a
human and explains its reasoning with exact quoted lines.

**Status:** v1.2.0 built and tested 2026-12-11 (53 tests passed);
deployed on GCP VPS (Docker Compose + Cloudflare quick tunnel).
Public URL in `PUBLIC_URL.txt`.

## How to run it

```bash
git clone https://github.com/sauravr14/phishguard-ai.git
cd phishguard-ai
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env        # optional: add OPENROUTER_API_KEY for opt-in AI
.venv/bin/python run.py     # http://127.0.0.1:8000
```

Or with Docker Compose (as deployed on the GCP VPS):

```bash
docker compose up -d --build
```

Scan a sample from `tests/fixtures/` (e.g. `phishing_credential.eml`
should come back High risk; `legit_newsletter.eml` Low observed risk).
Run the tests with `.venv/bin/python -m pytest tests/ -q`.

## What is new in v1.2

- **Nine new detection rules from real-world phishing patterns** (rules
  `SOC-07`–`SOC-15` in `app/scanner.py`, each with a synthetic fixture in
  `tests/fixtures/` and a test asserting its verdict). Pattern inspiration
  — no example text copied — from Hook Security's
  [Phishing Email Examples With Red Flags](https://www.hooksecurity.co/phishing-email-examples)
  (its ten patterns: MFA sign-in approval push, fake invoice, CEO
  "are you at your desk?", missed parcel delivery, HR handbook,
  shared document, direct-deposit/payroll, open enrolment, social-proof
  training nudge, password expiry) and Hook Security's
  [QR Code Phishing Scams](https://www.hooksecurity.co/blog/qr-code-phishing)
  plus Keepnet's
  [10 Real-Life Quishing Attack Examples](https://keepnetlabs.com/blog/10-real-life-quishing-attack-examples-to-strengthen-your-cybersecurity)
  (MFA re-enrolment QR, voicemail-with-PDF QR). New coverage:
  password-expiry lure, MFA approval fatigue, missed-delivery/parcel,
  HR/payroll/direct-deposit, shared-document/e-signature (DocuSign now a
  known brand for lookalike checks), QR-code lure (quishing), voicemail
  lure, tax/government refund, calendar-invite lure. Fake-invoice and
  CEO gift-card patterns were already covered (`SOC-03`/`SOC-06`). Each
  new rule is deliberately moderate — a legitimate expiry notice,
  delivery update, voicemail alert, ticket QR code or calendar invite
  still scores Low on its own (tested); the verdict moves only when the
  pattern combines with other signals.
- **Whitespace normalisation in the content matcher:** real mail wraps
  lines mid-phrase ("sign in\nto join"), which previously defeated
  space-joined patterns. `_analyse_content` now collapses whitespace
  before matching.
- **Fast preliminary verdict + background full report:** `POST
  /api/v1/scans` now returns immediately with the rules-only verdict
  (`status: "preliminary"`), while URLhaus/ThreatFox, RDAP domain age and
  opt-in AI run in a background thread and upgrade the stored report to
  `status: "complete"`. The frontend shows the verdict/score ring at
  once with a "Preliminary — full report compiling" label, polls
  `GET /api/v1/scans/{id}` every second, and progressively reveals AI,
  domain-intel and export buttons when complete. If the background step
  fails, the scan is still marked `complete` as rules-only — a scan is
  never left stuck on preliminary, and no final verdict is shown before
  the rules finish (they always run synchronously first).

## What is implemented (v1.1)

- **FastAPI backend + SQLite** — no Redis/Celery/Postgres.
- **Redesigned frontend** (`app/static/index.html`, vanilla CSS/JS, no CDN):
  dark SOC-tool theme, animated risk-score ring, staged scan progress,
  findings grouped by module, defanged IOC chips with copy buttons, sample
  emails, AI + reputation opt-ins, browser-local scan history, shareable
  report link, JSON/PDF export, mobile responsive. v1.2: shows the
  preliminary verdict immediately with a "compiling" indicator and polls
  for the full report; sample buttons added for MFA approval, missed
  parcel delivery and password expiry.
- **Deterministic scanner** (`app/scanner.py`, rule version 1.2.0):
  - Headers/auth: From / Reply-To / Return-Path mismatches, missing
    Message-ID / Received, Authentication-Results *as reported* (SPF/DKIM/
    DMARC pass/fail) — never claimed as independently verified.
  - URLs/domains: visible + HTML href extraction, misleading link text,
    shorteners, suspicious TLDs, IP-literal URLs, deep subdomains, punycode,
    sender-domain TLD.
  - Lookalike / typosquat / homoglyph (`DOM-04/05/06`): edit-distance and
    token-boundary brand checks against ~60 brands, punycode/confusable
    detection. Purely local, runs on every scan.
  - Attachments: SHA-256, risky extensions, extension/content mismatch,
    double extensions. Never executed, never uploaded anywhere.
  - Social engineering: urgency, credential/OTP requests, payment diversion
    / invoice, impersonation (brand mentioned vs sender domain), BEC / job scams,
    plus the v1.2 real-world types listed above (`SOC-07`–`SOC-15`).
  - Scoring (retuned v1.1 — the old weights scored a clear phishing body as
    Low, 15 pts): auth 20, malicious URL 25, impersonation 15,
    social engineering 25, attachment 15, domain 15, AI 10; verdict bands
    Suspicious 20 / High 40 / Likely phishing 65, plus **Insufficient
    evidence** when coverage is sparse, and a documented high-risk override
    (35+ points, a strong finding, 3+ modules).
- **Domain intelligence** (`app/domain_intel.py`): RDAP lookups (opt-in with
  reputation consent) for sender/link domain registration date + registrar;
  &lt;30 days = strong signal (+10), &lt;90 days = moderate (+5). Any failure
  is `unavailable`, never clean.
- **Free enrichment, opt-in only** (`app/enrichment.py`): URLhaus (URL) and
  ThreatFox (hash). No VirusTotal (needs a key). Provider failure/timeout
  returns `unavailable`, never `clean`.
- **AI analysis, opt-in only** (`app/ai.py`): OpenRouter free models
  (default `nvidia/nemotron-3.5-lightning:free`, verified live 2026-12-11,
  with a free-model fallback chain on 402/429/404 — the `:free` catalogue
  rotates, so stale slugs are skipped automatically). The model receives
  only redacted/minimized excerpts + rule findings; its JSON answer is
  schema-validated and every evidence excerpt is verified verbatim against
  the source text. AI can only ADD points (max +10, `AI-01`); it never
  overrides a rule finding, and any failure degrades to rules-only. Key
  comes from the server environment (`OPENROUTER_API_KEY`) — never in the
  repo, chat, or reports.
- **Rate limiting:** 30 scans per IP per 10 minutes (in-memory sliding
  window; `RATE_LIMIT_MAX_REQUESTS` / `RATE_LIMIT_WINDOW_SECONDS`).
- **API:** `POST /api/v1/scans` (returns the preliminary rules-only
  report immediately; poll `GET /api/v1/scans/{id}` until `status` is
  `"complete"`), `GET /api/v1/scans/{id}`,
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
# 53 passed (2026-12-11, v1.2)
```

## Honest limits

- No live DNS/DKIM verification: authentication is only what the submitted
  headers *report*; pasted headers can be forged.
- No URL fetching: reputation is only via opt-in provider lookups of the URL
  string / hash. "Not listed" is not proof of safety.
- Rules only — no labelled-data evaluation, no accuracy claims. A low score
  never guarantees safety. AI is a second opinion on redacted excerpts, not
  a verdict override.
- Single local SQLite file; no accounts, no auth beyond the random scan ID;
  do not expose this as-is on the public internet.
- Enrichment needs outbound internet to abuse.ch; offline it degrades to
  `unavailable` and the scan still completes.

## NOT implemented (later slices)

- Gmail Chrome extension (Slice 3)
- Accounts / private scan history
- Telegram bot, SIEM integrations

## Deployment (GCP VPS, Docker Compose + Cloudflare quick tunnel)

```bash
# on the VPS, in ~/phishguard-ai (code is synced from this repo)
docker compose up -d --build     # rebuilds phishguard-ai; tunnel container stays up
docker logs phishguard-tunnel    # current https://*.trycloudflare.com URL
```

Server-side `.env` (never committed) holds `OPENROUTER_API_KEY` for the
opt-in AI. The tunnel URL changes when the tunnel restarts — update
`PUBLIC_URL.txt` after redeploy. Vercel frontend: blocked, team-scope
403 (see "Live links" above); `vercel/` holds the ready files.

## Layout

```
app/
  main.py        FastAPI app + API routes + rate limiting
  scanner.py     deterministic detection engine + scoring + lookalike checks
  enrichment.py  URLhaus / ThreatFox (opt-in, free, no key)
  domain_intel.py  RDAP domain-age checks (opt-in) + lookalike report records
  ai.py          OpenRouter free-model analysis (opt-in, redacted input only)
  store.py       SQLite report storage, 24h expiry
  report.py      minimal pure-stdlib PDF writer
  static/        frontend (index.html, vanilla JS)
tests/
  fixtures/      synthetic emails (newsletter, password reset, phishing,
                 invoice scam, malformed MIME, missing headers, lenient case,
                 plus v1.2: password expiry, MFA approval, delivery,
                 payroll, doc-share, QR code, voicemail, tax refund,
                 calendar invite)
  test_scanner.py  test_api.py  test_domain_intel.py  test_ai.py
```
