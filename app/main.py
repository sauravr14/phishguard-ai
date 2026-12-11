"""PhishGuard AI — FastAPI backend + static frontend.

Endpoints:
  GET  /healthz
  POST /api/v1/scans            JSON body scan, or multipart EML upload
  GET  /api/v1/scans/{id}       stored report (shareable report link)
  GET  /api/v1/scans/{id}/report        JSON download
  GET  /api/v1/scans/{id}/report.pdf    PDF download
  DELETE /api/v1/scans/{id}

Scan flow (v1.2): POST runs the deterministic rules synchronously and
returns immediately with status "preliminary" and the rules-only verdict.
Enrichment (URLhaus/ThreatFox, RDAP domain age, opt-in AI) then runs in a
background thread and upgrades the stored report to status "complete";
clients poll GET /api/v1/scans/{id} (~1s) until then. If the background
step fails, the scan is still marked "complete" as rules-only — a scan is
never left stuck on preliminary, and no final verdict is shown before the
rules finish (they always finish synchronously first).

Rate limiting: 30 scans per IP per 10 minutes (in-memory, sliding window).
AI analysis is opt-in per scan (consent_ai) via OpenRouter free models;
without consent or without a configured key the scan is rules-only.
"""
from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import store
from .ai import analyse_with_ai
from .domain_intel import analyse_domains
from .enrichment import enrich
from .report import build_pdf
from .scanner import RULE_VERSION, _score, _verdict, finding_to_dict, scan_email

MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))
RATE_LIMIT_WINDOW = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "600"))
RATE_LIMIT_MAX = int(os.environ.get("RATE_LIMIT_MAX_REQUESTS", "30"))

app = FastAPI(title="PhishGuard AI", version="1.2.0",
              description="Explainable email threat investigation. "
                          "Deterministic rules first; opt-in AI via OpenRouter "
                          "free models, RDAP domain age and lookalike checks.")

# ---- simple in-memory per-IP rate limiting (sliding window) -------------
_rate_lock = threading.Lock()
_rate_buckets: dict = {}


def _check_rate_limit(ip: str) -> int | None:
    """Return seconds to wait when over the limit, else None."""
    now = time.time()
    with _rate_lock:
        bucket = _rate_buckets.setdefault(ip, [])
        bucket[:] = [t for t in bucket if now - t < RATE_LIMIT_WINDOW]
        if len(bucket) >= RATE_LIMIT_MAX:
            return int(RATE_LIMIT_WINDOW - (now - bucket[0])) + 1
        bucket.append(now)
    return None


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


class ScanRequest(BaseModel):
    input_type: str = Field(pattern="^(body|raw)$")
    content: str = ""
    subject: str = ""
    sender: str = ""
    consent_reputation: bool = False
    consent_ai: bool = False  # opt-in per scan; default off


def _rescore(result) -> None:
    points, per_cat = _score(result.findings)
    result.risk_points = points
    result.category_points = per_cat
    result.verdict = _verdict(points, result.coverage_percent, result.findings)


def _public_report(scan_id: str, result, input_type: str, provider_results: list,
                   ai_block: dict, domain_intel: list, status: str = "complete",
                   created_at: str | None = None) -> dict:
    return {
        "scan_id": scan_id,
        "status": status,
        "created_at": created_at or datetime.now(timezone.utc).isoformat(),
        "input_type": input_type,
        "subject": result.subject,
        "sender": result.sender,
        "verdict": result.verdict,
        "risk_points": result.risk_points,
        "coverage_percent": result.coverage_percent,
        "category_points": result.category_points,
        "rule_version": RULE_VERSION,
        "summary": result.summary,
        "findings": [finding_to_dict(f) for f in result.findings],
        "iocs": result.iocs,
        "attachments": result.attachments,
        "headers": result.headers,
        "provider_results": provider_results,
        "domain_intel": domain_intel,
        "limitations": result.limitations,
        "recommendations": result.recommendations,
        "ai": ai_block,
    }


def _ai_not_requested_block() -> dict:
    return {"enabled": False, "status": "not_run", "model": None,
            "category": None, "confidence": None, "explanation": None,
            "evidence": [], "recommendations": [], "points_added": 0,
            "note": "AI analysis was not requested for this scan."}


def _ai_pending_block() -> dict:
    block = _ai_not_requested_block()
    block.update({"enabled": True, "status": "pending",
                  "note": "AI analysis is running in the background; this "
                          "report updates when it finishes."})
    return block


def _providers_not_run() -> list:
    return [{"provider": "URLhaus", "status": "not_run",
             "detail": "Reputation checks were not consented to."},
            {"provider": "ThreatFox", "status": "not_run",
             "detail": "Reputation checks were not consented to."}]


def _providers_pending() -> list:
    return [{"provider": "URLhaus", "status": "pending",
             "detail": "Reputation check running in the background."},
            {"provider": "ThreatFox", "status": "pending",
             "detail": "Reputation check running in the background."}]


def _sender_domain(result) -> str:
    if "@" in (result.sender or ""):
        return result.sender.split("@")[-1].strip().lower()
    return ""


def _build_preliminary(result, input_type: str,
                       consent_reputation: bool, consent_ai: bool) -> dict:
    """Rules-only report, saved immediately. Local lookalike records are
    included (no network, instant); RDAP / providers / AI are pending."""
    domain_intel = analyse_domains(result, False, _sender_domain(result))
    ai_block = _ai_pending_block() if consent_ai else _ai_not_requested_block()
    provider_results = (_providers_pending() if consent_reputation
                        else _providers_not_run())
    report = _public_report("", result, input_type, provider_results,
                            ai_block, domain_intel, status="preliminary")
    scan_id = store.save(report, input_type)
    report["scan_id"] = scan_id
    store.update(scan_id, report)
    return report


def _complete_scan(scan_id: str, result, input_type: str, body_text: str,
                   consent_reputation: bool, consent_ai: bool,
                   created_at: str) -> None:
    """Background enrichment: providers, RDAP, opt-in AI, then re-score and
    upgrade the stored report to "complete". Never raises and never leaves
    a scan on preliminary: any failure degrades to a complete rules-only
    report with the failure noted."""
    try:
        provider_results = enrich(result, consent_reputation)
        domain_intel = analyse_domains(result, consent_reputation,
                                       _sender_domain(result))
        ai_block = analyse_with_ai(result, body_text, consent_ai)
        _rescore(result)
        report = _public_report(scan_id, result, input_type, provider_results,
                                ai_block, domain_intel, status="complete",
                                created_at=created_at)
    except Exception as exc:  # fallback: complete, rules-only, failure noted
        result.limitations.append(
            "Background enrichment failed (" + type(exc).__name__ + "); "
            "this report is rules-only.")
        _rescore(result)
        domain_intel = analyse_domains(result, False, _sender_domain(result))
        ai_block = _ai_not_requested_block()
        ai_block.update({"enabled": bool(consent_ai), "status": "unavailable",
                         "note": "Background enrichment failed; scan is "
                                 "rules-only."})
        report = _public_report(scan_id, result, input_type,
                                _providers_not_run(), ai_block, domain_intel,
                                status="complete", created_at=created_at)
    store.update(scan_id, report)


def _start_completion(scan_id: str, result, input_type: str, body_text: str,
                      consent_reputation: bool, consent_ai: bool,
                      created_at: str) -> None:
    threading.Thread(target=_complete_scan,
                     args=(scan_id, result, input_type, body_text,
                           consent_reputation, consent_ai, created_at),
                     daemon=True).start()


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "phishguard-ai", "rule_version": RULE_VERSION,
            "ai_configured": bool(os.environ.get("OPENROUTER_API_KEY"))}


@app.post("/api/v1/scans", status_code=202)
async def create_scan(request: Request):
    wait = _check_rate_limit(_client_ip(request))
    if wait is not None:
        raise HTTPException(429, f"Rate limit: {RATE_LIMIT_MAX} scans per "
                                 f"{RATE_LIMIT_WINDOW // 60} minutes. "
                                 f"Retry in ~{wait}s.",
                            headers={"Retry-After": str(wait)})
    content_type = request.headers.get("content-type", "")
    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("file")
        if upload is None:
            raise HTTPException(400, "No file uploaded (field 'file').")
        raw = await upload.read()
        if len(raw) > MAX_UPLOAD_BYTES:
            raise HTTPException(413, "File exceeds the 5 MB limit.")
        consent = str(form.get("consent_reputation", "false")).lower() in ("true", "1", "yes")
        consent_ai = str(form.get("consent_ai", "false")).lower() in ("true", "1", "yes")
        result = scan_email("eml", raw_bytes=raw)
        body_text = raw.decode("utf-8", "replace")
        report = _build_preliminary(result, "eml", consent, consent_ai)
        _start_completion(report["scan_id"], result, "eml", body_text,
                          consent, consent_ai, report["created_at"])
        return report

    body = await request.json()
    try:
        req = ScanRequest(**body)
    except Exception as exc:
        raise HTTPException(400, f"Invalid request: {exc}")
    if len(req.content.encode("utf-8", "replace")) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Content exceeds the 5 MB limit.")
    result = scan_email(req.input_type, content=req.content,
                        subject_hint=req.subject, sender_hint=req.sender)
    report = _build_preliminary(result, req.input_type,
                                req.consent_reputation, req.consent_ai)
    _start_completion(report["scan_id"], result, req.input_type, req.content,
                      req.consent_reputation, req.consent_ai,
                      report["created_at"])
    return report


@app.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: str):
    report = store.get(scan_id)
    if report is None:
        raise HTTPException(404, "Scan not found or expired (reports expire after 24h).")
    return report


@app.get("/api/v1/scans/{scan_id}/report")
def get_report_json(scan_id: str):
    report = store.get(scan_id)
    if report is None:
        raise HTTPException(404, "Scan not found or expired.")
    return JSONResponse(report, headers={
        "Content-Disposition": f'attachment; filename="phishguard-{scan_id}.json"'})


@app.get("/api/v1/scans/{scan_id}/report.pdf")
def get_report_pdf(scan_id: str):
    report = store.get(scan_id)
    if report is None:
        raise HTTPException(404, "Scan not found or expired.")
    pdf = build_pdf(report)
    return Response(pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="phishguard-{scan_id}.pdf"'})


@app.delete("/api/v1/scans/{scan_id}")
def delete_scan(scan_id: str):
    if not store.delete(scan_id):
        raise HTTPException(404, "Scan not found or already deleted.")
    return {"deleted": True, "scan_id": scan_id}


# Static frontend (served last so API routes take precedence).
STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
if os.path.isdir(STATIC_DIR):
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="static")
