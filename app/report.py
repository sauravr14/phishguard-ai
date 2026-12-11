"""Minimal PDF report writer (pure standard library, no extra dependency).

Produces a simple one-column PDF with the verdict, score, findings and IOCs.
All text is escaped; links are rendered as defanged inert text.
"""
from __future__ import annotations

import re


def _esc(text: str) -> str:
    text = re.sub(r"[^\x20-\x7e]", "?", str(text))
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _wrap(text: str, width: int = 95) -> list:
    words = text.split()
    lines, cur = [], ""
    for w in words:
        while len(w) > width:
            lines.append(w[:width])
            w = w[width:]
        if len(cur) + len(w) + 1 > width:
            lines.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        lines.append(cur)
    return lines or [""]


def build_pdf(report: dict) -> bytes:
    lines = []
    lines.append("PhishGuard AI - Email Threat Report")
    lines.append("=" * 60)
    lines.append(f"Scan ID: {report.get('scan_id', '')}")
    lines.append(f"Created (UTC): {report.get('created_at', '')}")
    lines.append(f"Input type: {report.get('input_type', '')}")
    lines.append(f"Subject: {report.get('subject', '')}")
    lines.append(f"Sender: {report.get('sender', '')}")
    lines.append("")
    lines.append(f"Verdict: {report.get('verdict', '')}")
    lines.append(f"Risk points: {report.get('risk_points', 0)} / 100")
    lines.append(f"Evidence coverage: {report.get('coverage_percent', 0)}%")
    lines.append(f"Rule version: {report.get('rule_version', '')}")
    lines.append("")
    lines.append("Summary:")
    lines.extend(_wrap(report.get("summary", "")))
    lines.append("")
    lines.append("Findings:")
    for f in report.get("findings", []):
        lines.append(f"- [{f.get('rule_id')}] {f.get('title')} "
                     f"({f.get('severity')}, {f.get('status')}, +{f.get('points')} pts)")
        lines.extend("  " + l for l in _wrap(f.get("explanation", ""), 92))
        if f.get("evidence"):
            lines.extend("  Evidence: " + l for l in _wrap(str(f["evidence"])[:300], 84))
    lines.append("")
    lines.append("Indicators of compromise (defanged, inert):")
    for ioc in report.get("iocs", []):
        lines.append(f"- {ioc.get('type')}: {ioc.get('defanged', ioc.get('value', ''))}")
    lines.append("")
    lines.append("Attachments:")
    for a in report.get("attachments", []):
        lines.append(f"- {a.get('filename')} ({a.get('size_bytes')} bytes, "
                     f"sha256 {a.get('sha256', '')})")
    lines.append("")
    lines.append("Limitations:")
    for lim in report.get("limitations", []):
        lines.extend("  * " + l for l in _wrap(lim, 92))
    lines.append("")
    ai = report.get("ai") or {}
    if ai.get("enabled"):
        lines.append("AI analysis (opt-in, OpenRouter free model):")
        lines.append(f"  Model: {ai.get('model') or 'n/a'} | Status: {ai.get('status')}")
        if ai.get("category"):
            lines.append(f"  Category: {ai.get('category')} "
                         f"(confidence {ai.get('confidence')}%)")
        if ai.get("explanation"):
            lines.extend("  " + l for l in _wrap(str(ai["explanation"]), 92))
        if ai.get("points_added"):
            lines.append(f"  Points added by AI: +{ai['points_added']}")
        lines.append("")
    intel = report.get("domain_intel") or []
    if intel:
        lines.append("Domain intelligence (RDAP + lookalike):")
        for rec in intel:
            rd = rec.get("rdap") or {}
            age = rd.get("age_days")
            age_txt = f", registered {age} days ago" if age is not None else ""
            lines.append(f"- {rec.get('defanged', rec.get('domain'))}{age_txt}"
                         + (f" (registrar: {rd['registrar']})"
                            if rd.get("registrar") else ""))
            for lk in rec.get("lookalike", []):
                lines.append(f"  * {lk.get('title')} (+{lk.get('points')} pts)")
        lines.append("")
    lines.append("Recommendations:")
    for r in report.get("recommendations", []):
        lines.extend("  * " + l for l in _wrap(r, 92))
    lines.append("")
    lines.append("A low score never guarantees safety. Verify through official channels.")

    # Build a minimal PDF: one page per ~45 lines.
    pages = [lines[i:i + 45] for i in range(0, len(lines), 45)] or [[]]
    objects = []
    # 1: catalog, 2: pages, then per page: page obj + content obj, then font.
    n_pages = len(pages)
    font_id = 3 + 2 * n_pages
    content_parts = []
    page_objs = []
    for i, page_lines in enumerate(pages):
        content = "BT /F1 11 Tf 14 TL 0 770 Td "
        for ln in page_lines:
            content += f"({_esc(ln)}) Tj T* "
        content += "ET"
        content_bytes = content.encode("ascii", "replace")
        content_parts.append(content_bytes)
        page_id = 3 + 2 * i
        content_id = 4 + 2 * i
        page_objs.append(
            f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_id} 0 R >> >> /Contents {content_id} 0 R >>\nendobj\n")
    objects.append("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(n_pages))
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {n_pages} >>\nendobj\n")
    for i, c in enumerate(content_parts):
        objects.append(page_objs[i])
        objects.append(f"{4 + 2 * i} 0 obj\n<< /Length {len(c)} >>\nstream\n".encode() + c + b"\nendstream\nendobj\n")
    objects.append(f"{font_id} 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for obj in objects:
        if isinstance(obj, str):
            obj = obj.encode("ascii", "replace")
        offsets.append(len(out))
        out += obj
    xref_pos = len(out)
    total = font_id + 1
    out += f"xref\n0 {total}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {total} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n").encode()
    return bytes(out)
