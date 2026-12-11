"""PhishGuard AI MVP — FastAPI backend + static frontend.

Endpoints:
  GET  /healthz
  POST /api/v1/scans            JSON body scan, or multipart EML upload
  GET  /api/v1/scans/{id}       stored report
  GET  /api/v1/scans/{id}/report        JSON download
  GET  /api/v1/scans/{id}/report.pdf    PDF download
  DELETE /api/v1/scans/{id}
"""
from __future__ import annotations

import os
from datetime import datetime, timezone

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import store
from .enrichment import enrich
from .report import build_pdf
from .scanner import RULE_VERSION, finding_to_dict, scan_email

MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_BYTES", str(5 * 1024 * 1024)))

app = FastAPI(title="PhishGuard AI", version="1.0.0",
              description="Explainable email threat investigation (MVP, deterministic rules only; AI off).")


class ScanRequest(BaseModel):
    input_type: str = Field(pattern="^(body|raw)$")
    content: str = ""
    subject: str = ""
    sender: str = ""
    consent_reputation: bool = False
    consent_ai: bool = False  # accepted but ignored: AI is OFF in the MVP


def _public_report(scan_id: str, result, input_type: str, provider_results: list) -> dict:
    return {
        "scan_id": scan_id,
        "created_at": datetime.now(timezone.utc).isoformat(),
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
        "limitations": result.limitations,
        "recommendations": result.recommendations,
        "ai": {"enabled": False, "note": "AI-assisted analysis is OFF in this MVP; "
               "all findings are deterministic rules."},
    }


@app.get("/healthz")
def healthz():
    return {"status": "ok", "service": "phishguard-ai", "rule_version": RULE_VERSION}


@app.post("/api/v1/scans", status_code=202)
async def create_scan(request: Request):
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
        result = scan_email("eml", raw_bytes=raw)
        provider_results = enrich(result, consent)
        report = _public_report("", result, "eml", provider_results)
        scan_id = store.save(report, "eml")
        report["scan_id"] = scan_id
        with store.connect() as conn:
            conn.execute("UPDATE scans SET report_json=? WHERE id=?",
                         (__import__("json").dumps(report), scan_id))
            conn.commit()
        return {"scan_id": scan_id, "status": "completed", **report}

    body = await request.json()
    try:
        req = ScanRequest(**body)
    except Exception as exc:
        raise HTTPException(400, f"Invalid request: {exc}")
    if len(req.content.encode("utf-8", "replace")) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Content exceeds the 5 MB limit.")
    result = scan_email(req.input_type, content=req.content,
                        subject_hint=req.subject, sender_hint=req.sender)
    provider_results = enrich(result, req.consent_reputation)
    report = _public_report("", result, req.input_type, provider_results)
    scan_id = store.save(report, req.input_type)
    report["scan_id"] = scan_id
    import json
    with store.connect() as conn:
        conn.execute("UPDATE scans SET report_json=? WHERE id=?",
                     (json.dumps(report), scan_id))
        conn.commit()
    return {"scan_id": scan_id, "status": "completed", **report}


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
