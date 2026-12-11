"""Opt-in AI analysis via OpenRouter (free models only, v1.1).

Rules of this module:
- AI is OFF unless the caller passes consent_ai=True for the scan AND an
  OPENROUTER_API_KEY is configured. The key is read from the environment
  only; it is never logged, echoed, or stored in any report.
- The model receives only minimized, redacted input: subject, sender
  domain (local part removed), defanged URLs, rule findings, and a
  truncated, redacted slice of the body. No attachments, no raw headers,
  no full addresses.
- The model must answer with strict JSON matching AI_SCHEMA. Evidence
  excerpts are verified against the source text; any excerpt not found
  verbatim is dropped. The AI never claims authentication results and
  never overrides a verified rule finding.
- AI can only ADD points (category "ai", capped at 10): when it calls the
  message phishing with confidence >= 70 it adds +10. When it says
  legitimate or is uncertain it adds 0. A rules High stays High.
- Any provider failure (timeout, 402/429, malformed JSON, unknown model)
  falls back to the next free model in the chain, then degrades to
  rules-only with status "unavailable". The scan never fails because AI
  failed.
"""
from __future__ import annotations

import json
import os
import re

import httpx

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
TIMEOUT = 25.0

# First entry honours the env override; the rest are free models verified
# live against this key on 2026-12-11 (the :free catalogue rotates — older
# slugs like llama-3.3-70b-instruct:free now 404 "unavailable for free").
# A model that answers 402/429/404 is skipped and the next one is tried.
MODEL_CHAIN = [
    os.environ.get("OPENROUTER_MODEL") or "nvidia/nemotron-3.5-lightning:free",
    "meta/muse-ember-1.1:free",
    "recursive/flint-v1.1:free",
    "liquid/lfm-3-1.7b:free",
    "google/gemma-4-26b-a4b-it:free",
]

AI_SCHEMA = {
    "category": "phishing | legitimate | uncertain",
    "confidence": "integer 0-100",
    "explanation": "plain-language explanation, max 3 sentences",
    "evidence": ["short verbatim excerpts from the email, max 4"],
    "recommendations": ["short actions for the reader, max 3"],
}

SYSTEM_PROMPT = (
    "You are a phishing analyst helping a SOC analyst triage an email. "
    "You receive only redacted, minimized excerpts plus deterministic rule "
    "findings. Answer with STRICT JSON only, no markdown, no extra text, "
    "matching this schema: " + json.dumps(AI_SCHEMA) + " "
    "Rules: (1) 'evidence' must be verbatim excerpts from the email text "
    "you were given — never invent quotes. (2) Never claim anything about "
    "SPF, DKIM, DMARC or domain registration age — you cannot verify those. "
    "(3) If the rule findings and the text disagree, say 'uncertain' and "
    "explain why. (4) Keep the explanation in plain language."
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
LONG_NUM_RE = re.compile(r"\b\d{6,}\b")
TOKEN_RE = re.compile(r"(?i)(token|secret|password|api[_-]?key)[=:]\s*\S+")
URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.I)


def _redact(text: str, limit: int = 1500) -> str:
    text = EMAIL_RE.sub("[email redacted]", text or "")
    text = TOKEN_RE.sub(r"\1=[redacted]", text)
    text = LONG_NUM_RE.sub("[number redacted]", text)
    return text[:limit]


def _build_user_prompt(result, body_text: str) -> str:
    findings = [
        {"rule_id": f.rule_id, "title": f.title, "severity": f.severity,
         "points": f.points}
        for f in result.findings
        if f.status in ("detected", "failed") and f.points
    ]
    urls = [ioc["value"] for ioc in result.iocs if ioc["type"] == "url"][:5]
    sender = result.sender or ""
    sender_dom = sender.split("@")[-1] if "@" in sender else sender
    payload = {
        "subject": _redact(result.subject, 200),
        "sender_domain": sender_dom,
        "verdict_rules_only": result.verdict,
        "risk_points_rules_only": result.risk_points,
        "rule_findings": findings,
        "urls_defanged": [u.replace("http", "hxxp").replace(".", "[.]")
                          for u in urls],
        "body_excerpt": _redact(body_text),
    }
    return ("Analyse this email for phishing. Reply with strict JSON only.\n"
            + json.dumps(payload, indent=1))


def _extract_json(text: str):
    text = (text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("no JSON object in model reply")
    return json.loads(text[start:end + 1])


def _validate(raw: dict, source_text: str) -> dict:
    category = str(raw.get("category", "")).strip().lower()
    if category not in ("phishing", "legitimate", "uncertain"):
        raise ValueError(f"bad category: {category!r}")
    try:
        confidence = int(raw.get("confidence", 0))
    except (TypeError, ValueError):
        raise ValueError("bad confidence")
    confidence = max(0, min(100, confidence))
    explanation = str(raw.get("explanation", "")).strip()[:600]
    if not explanation:
        raise ValueError("empty explanation")
    # Evidence must appear verbatim in the source text.
    src = (source_text or "").lower()
    evidence = []
    for ex in raw.get("evidence", []) or []:
        ex = str(ex).strip()
        if ex and len(ex) <= 200 and ex.lower() in src:
            evidence.append(ex)
        if len(evidence) >= 4:
            break
    recs = [str(r).strip()[:200] for r in (raw.get("recommendations", []) or [])
            if str(r).strip()][:3]
    return {"category": category, "confidence": confidence,
            "explanation": explanation, "evidence": evidence,
            "recommendations": recs}


def _call_model(api_key: str, model: str, system: str, user: str) -> dict:
    with httpx.Client(timeout=TIMEOUT) as c:
        r = c.post(OPENROUTER_URL,
                   headers={"Authorization": f"Bearer {api_key}",
                            "Content-Type": "application/json",
                            "HTTP-Referer": "https://phishguard-ai/",
                            "X-Title": "PhishGuard AI"},
                   json={"model": model,
                         "messages": [{"role": "system", "content": system},
                                      {"role": "user", "content": user}],
                         "temperature": 0.2,
                         # Generous budget: the current :free models are
                         # reasoning models that spend tokens thinking; 800
                         # tokens ended mid-reasoning with content=null.
                         "max_tokens": 4096})
    if r.status_code in (402, 429, 404):
        raise RuntimeError(f"model unavailable (HTTP {r.status_code})")
    if r.status_code != 200:
        raise RuntimeError(f"provider HTTP {r.status_code}")
    data = r.json()
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise ValueError("unexpected provider response shape")
    return {"content": content,
            "model_used": data.get("model", model)}


def analyse_with_ai(result, body_text: str, consent_ai: bool) -> dict:
    """Run opt-in AI analysis. Returns the 'ai' report block. Never raises:
    every failure degrades to rules-only with status 'unavailable'."""
    base = {"enabled": False, "status": "not_run", "model": None,
            "category": None, "confidence": None, "explanation": None,
            "evidence": [], "recommendations": [], "points_added": 0,
            "note": "AI analysis was not requested for this scan."}
    if not consent_ai:
        return base
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if not api_key:
        base.update({"enabled": True, "status": "unavailable",
                     "note": "AI was requested but no OpenRouter API key is "
                             "configured on the server; scan is rules-only."})
        return base
    base["enabled"] = True
    user_prompt = _build_user_prompt(result, body_text)
    last_error = "unknown error"
    tried = []
    for model in dict.fromkeys(MODEL_CHAIN):
        tried.append(model)
        try:
            out = _call_model(api_key, model, SYSTEM_PROMPT, user_prompt)
            parsed = _validate(_extract_json(out["content"]),
                               (result.subject or "") + "\n" + (body_text or ""))
            break
        except Exception as exc:  # try next model, then degrade gracefully
            last_error = f"{type(exc).__name__}: {exc}"
            parsed = None
            continue
    if parsed is None:
        base.update({"status": "unavailable",
                     "note": "AI analysis failed (tried: "
                             + ", ".join(tried) + f"; last error: {last_error}). "
                             "Scan is rules-only.",
                     "model": tried[-1] if tried else None})
        return base
    points_added = 0
    if parsed["category"] == "phishing" and parsed["confidence"] >= 70:
        points_added = 10
        from .scanner import Finding
        result.findings.append(Finding(
            "AI-01", "ai", "high", "detected",
            "AI analysis agrees: likely phishing",
            "The opt-in AI review of the redacted email independently "
            "concluded phishing with high confidence. It adds points only; "
            "it never overrides a verified rule finding.",
            parsed["explanation"][:200], points=points_added))
    base.update({"status": "completed", "model": out["model_used"],
                 "category": parsed["category"],
                 "confidence": parsed["confidence"],
                 "explanation": parsed["explanation"],
                 "evidence": parsed["evidence"],
                 "recommendations": parsed["recommendations"],
                 "points_added": points_added,
                 "note": "AI reviewed redacted excerpts only; its evidence "
                         "was verified against the source text. AI adds "
                         "points but never overrides rule findings."})
    return base
