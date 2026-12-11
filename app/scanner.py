"""PhishGuard AI — deterministic email scanner (Slice 1).

No URLs are fetched or visited, no attachments are executed, no AI is used.
All checks are deterministic rules over the submitted text / MIME bytes.
Enrichment (URLhaus / ThreatFox) lives in enrichment.py and is opt-in only.
"""
from __future__ import annotations

import hashlib
import html as html_mod
import re
import unicodedata
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from urllib.parse import urlparse

RULE_VERSION = "1.2.0"
MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_PARTS = 50

# Category caps from spec section 8 (social_engineering raised 15 -> 25 in
# v1.1: the old cap let urgency + credential + OTP collapse to 15 points,
# which scored a clear phishing body as Low).
CATEGORY_CAPS = {
    "authentication": 20,
    "url_reputation": 25,
    "impersonation": 15,
    "social_engineering": 25,
    "attachment": 15,
    "domain": 15,
    "ai": 10,
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "shorte.st", "cutt.ly", "rb.gy", "s.id", "rebrand.ly",
    "tiny.cc", "bitly.is", "shorturl.at", "v.gd", "qr.ae", "trib.al",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "zip", "mov", "ru", "su", "tk", "ml",
    "ga", "cf", "gq", "buzz", "work", "live", "online", "site", "fun",
}
RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".js", ".jar", ".msi", ".ps1",
    ".hta", ".lnk", ".iso", ".img", ".apk", ".com", ".pif", ".zip", ".rar",
    ".7z", ".docm", ".xlsm", ".pptm",
}
# Brand names used only to flag *sender-domain mismatch* impersonation signals
# and lookalike / typosquat domains (see domain_intel.py).
KNOWN_BRANDS = {
    "microsoft", "google", "apple", "amazon", "paypal", "netflix", "facebook",
    "meta", "instagram", "linkedin", "github", "dropbox", "whatsapp", "visa",
    "mastercard", "hsbc", "chase", "barclays", "icici", "hdfc", "sbi",
    "razorpay", "paytm", "flipkart", "ola", "zomato", "swiggy",
    "bankofamerica", "wellsfargo", "citibank", "axis", "kotak", "phonepe",
    "binance", "coinbase", "spotify", "adobe", "zoom", "slack", "telegram",
    "steam", "irctc", "dhl", "fedex", "ups", "americanexpress", "amex",
    "discover", "stripe", "ledger", "gmail", "outlook", "yahoo",
    "meesho", "ajio", "myntra", "snapdeal", "payu", "ccavenue",
    "airtel", "jio", "vodafone", "idea", "bsnl", "docusign",
}
# Official domains for the brands above (subset that matters for lookalike
# checks). A domain that is exactly one of these is legitimate; anything
# merely *containing* the brand name is suspicious.
OFFICIAL_DOMAINS = {
    "microsoft": {"microsoft.com", "outlook.com", "live.com", "hotmail.com",
                  "office.com", "windows.com", "xbox.com"},
    "google": {"google.com", "gmail.com", "youtube.com", "google.co.in"},
    "apple": {"apple.com", "icloud.com", "me.com", "mac.com"},
    "amazon": {"amazon.com", "amazon.in", "aws.amazon.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "meta": {"meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "whatsapp": {"whatsapp.com"},
    "visa": {"visa.com"},
    "mastercard": {"mastercard.com"},
    "hsbc": {"hsbc.com", "hsbc.co.in"},
    "chase": {"chase.com", "jpmorganchase.com"},
    "barclays": {"barclays.com", "barclays.co.in"},
    "icici": {"icicibank.com"},
    "hdfc": {"hdfcbank.com"},
    "sbi": {"sbi.co.in", "onlinesbi.com"},
    "razorpay": {"razorpay.com"},
    "paytm": {"paytm.com"},
    "flipkart": {"flipkart.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.co.in"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "phonepe": {"phonepe.com"},
    "binance": {"binance.com"},
    "coinbase": {"coinbase.com"},
    "spotify": {"spotify.com"},
    "adobe": {"adobe.com"},
    "zoom": {"zoom.us"},
    "slack": {"slack.com"},
    "telegram": {"telegram.org"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "irctc": {"irctc.co.in"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "stripe": {"stripe.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "gmail": {"gmail.com"},
    "outlook": {"outlook.com"},
    "yahoo": {"yahoo.com"},
}
MAGIC = {
    b"%PDF": ".pdf",
    b"PK\x03\x04": ".zip",
    b"\x89PNG": ".png",
    b"\xff\xd8\xff": ".jpg",
    b"GIF8": ".gif",
    b"MZ": ".exe",
    b"\xd0\xcf\x11\xe0": ".doc",
}

URGENCY_PATTERNS = [
    r"urgent", r"immediate(ly)? (action|attention)", r"act (now|immediately)",
    r"within 24 hours", r"account (will be )?(closed|suspended|locked|deleted)",
    r"verify (your|this) account", r"final (notice|warning)", r"expires (today|in \d+)",
    r"limited time", r"do not ignore", r"respond (immediately|now)",
]
CREDENTIAL_PATTERNS = [
    r"(verify|confirm|update|validate) (your )?(password|credentials|account|login)",
    r"(enter|provide|submit) (your )?(password|otp|one[- ]time passcode|verification code)",
    r"sign in (to|here|below)", r"log ?in (to|here|below)", r"reset your password",
    r"click (here|below) to (verify|confirm|login|sign in)",
]
PAYMENT_PATTERNS = [
    r"(wire|bank) transfer", r"change (the )?(bank|payment) details",
    r"update (your )?(payment|bank|billing) (details|information|method)",
    r"(pay|payment) (now|immediately|overdue|pending)", r"invoice (attached|overdue|due)",
    r"gift ?card", r"(buy|purchase).{0,30}gift card", r"send (money|payment) to",
]
OTP_PATTERNS = [r"\botp\b", r"one[- ]time (password|passcode|code)", r"verification code"]
BEC_PATTERNS = [
    r"(ceo|cfo|director|manager).{0,40}(request|ask|need|urgent)",
    r"confidential.{0,30}(transfer|payment|wire)",
    r"are you (available|free|at your desk)",
]
JOB_SCAM_PATTERNS = [
    r"(earn|make).{0,20}(rs\.?|₹|\$).{0,20}(per day|daily|from home)",
    r"work from home.{0,40}(earn|salary|payment)",
    r"job offer.{0,40}(fee|deposit|payment|investment)",
]

# v1.2: patterns learned from real-world phishing examples (Hook Security
# "Phishing Email Examples With Red Flags" — ten patterns — and their
# QR-code phishing write-up; see README). Each list feeds one SOC rule
# below. All are deliberately moderate: a legitimate password-expiry
# notice, delivery update, voicemail alert or calendar invite must stay
# Low on its own — these only push the verdict when combined with other
# signals (urgency, credential request, suspicious domain, auth failure).
PASSWORD_EXPIRY_PATTERNS = [
    r"password (will )?expire[sd]?",
    r"your password expires?",
    r"keep your (current )?password",
    r"extend your password",
    r"retain your password",
    r"password (expiry|expiration)",
]
MFA_APPROVAL_PATTERNS = [
    r"approve (this|the|your|that) (sign-?in|login|log-?in|request|attempt)",
    r"unusual sign-?in",
    r"sign-?in (was )?(blocked|denied)",
    r"tap (approve|allow)",
    r"approve or deny",
    r"(multi[- ]factor|mfa|two[- ]factor).{0,50}(re-?enrol|re-?authenticat|expir|set ?up again)",
    r"did you (just )?(try to )?sign in",
    r"verify (this|that|the) sign-?in (attempt|request)",
]
DELIVERY_PATTERNS = [
    r"(parcel|package|shipment|delivery) (could not|failed to|was not|was unable to) (be )?deliver",
    r"delivery (failed|attempt failed|could not be completed)",
    r"reschedule (your )?(delivery|parcel|shipment|package)",
    r"pay (a )?(redelivery|delivery) fee",
    r"missed (a )?(delivery|parcel|package)",
    r"redelivery fee",
]
HR_PAYROLL_PATTERNS = [
    r"(direct deposit|payroll).{0,40}(update|change|details)",
    r"update your (direct deposit|payroll)",
    r"open enrollment (closes|ends|deadline)",
    r"benefits (enrollment|enrolment).{0,20}(closes|ends|deadline)",
    r"acknowledge (the )?(updated )?(handbook|policy|policies)",
    r"salary (account|details|payment).{0,30}(update|change)",
]
DOCSHARE_PATTERNS = [
    r"shared (a )?document with you",
    r"a document (has been|was) shared",
    r"review and sign",
    r"sign (the|this|your) document",
    r"docusign",
    r"view (the )?shared (document|file)",
    r"open the shared (document|file)",
]
QR_CODE_PATTERNS = [
    r"qr ?code",
    r"scan (this|the|that|a|your) code (to|with|below|and|using)",
    r"scan to (verify|sign ?in|pay|view|continue|play|listen)",
]
VOICEMAIL_PATTERNS = [
    r"new voicemail",
    r"you have (a )?new voice ?message",
    r"listen to (your )?(voicemail|voice message)",
    r"missed (a )?voicemail",
    r"voice ?message (attached|waiting|from)",
    r"play (your )?(voicemail|voice message)",
]
TAX_PATTERNS = [
    r"(income )?tax refund",
    r"tax (refund|rebate).{0,20}(claim|due|pending|eligible)",
    r"claim (your )?(tax )?refund",
    r"\birs\b.{0,30}(refund|payment|owed|due)",
    r"hmrc.{0,30}(refund|payment|owed)",
    r"income tax department",
    r"unpaid (income )?tax",
]
CALENDAR_INVITE_PATTERNS = [
    r"calendar (invite|invitation)",
    r"you('ve| have) been invited to",
    r"accept (this|the) (meeting )?invite",
    r"invitation to (join|attend)",
    r"you are invited to (a |the )?meeting",
]

URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str  # low | medium | high | critical
    status: str    # detected | not_detected | passed | failed | not_applicable | unavailable | inconclusive
    title: str
    explanation: str
    evidence: str = ""
    points: int = 0
    mitre: str = ""


@dataclass
class ScanResult:
    verdict: str
    risk_points: int
    coverage_percent: int
    findings: list = field(default_factory=list)
    iocs: list = field(default_factory=list)  # {type, value, defanged}
    attachments: list = field(default_factory=list)
    headers: dict = field(default_factory=dict)
    subject: str = ""
    sender: str = ""
    limitations: list = field(default_factory=list)
    summary: str = ""
    recommendations: list = field(default_factory=list)
    category_points: dict = field(default_factory=dict)


def defang(value: str) -> str:
    return (value.replace("http://", "hxxp://").replace("https://", "hxxps://")
            .replace(".", "[.]"))


def _domain_of(url: str) -> str:
    try:
        return urlparse(url).netloc.lower().split("@")[-1].split(":")[0]
    except Exception:
        return ""


def _tld(domain: str) -> str:
    parts = domain.rsplit(".", 1)
    return parts[1] if len(parts) == 2 else ""


def _strip_html(text: str) -> str:
    text = re.sub(r"<script.*?</script>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<style.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return html_mod.unescape(re.sub(r"\s+", " ", text)).strip()


def _extract_urls(text: str, html_body: str) -> list:
    urls: list = []
    seen = set()

    def add(url, source):
        url = url.rstrip(".,;!?)")
        if url and url not in seen:
            seen.add(url)
            urls.append({"url": url, "source": source})

    for m in URL_RE.finditer(text or ""):
        add(m.group(0), "visible_text")
    for m in re.finditer(r'href\s*=\s*["\']([^"\']+)["\']', html_body or "", re.I):
        add(m.group(1), "html_href")
    return urls


def _parse_email_bytes(raw: bytes):
    """Parse MIME with bounded recursion/part count. Returns (msg, error)."""
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError("Input exceeds 5 MB limit.")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return msg


def _walk_parts(msg):
    parts = []
    if msg.is_multipart():
        for part in msg.walk():
            parts.append(part)
            if len(parts) > MAX_PARTS:
                raise ValueError("Too many MIME parts (limit 50).")
    else:
        parts.append(msg)
    return parts


def _analyse_headers(msg, input_type: str, findings: list, headers_out: dict):
    """Header/auth analysis. Never claims verification we cannot do."""
    def get(name):
        v = msg.get(name) if msg is not None else None
        return str(v).strip() if v else ""

    frm = get("From")
    reply_to = get("Reply-To")
    return_path = get("Return-Path")
    message_id = get("Message-ID")
    auth_results = get("Authentication-Results")
    received = msg.get_all("Received", []) if msg is not None else []

    headers_out.update({
        "from": frm, "reply_to": reply_to, "return_path": return_path,
        "message_id": message_id,
        "authentication_results": auth_results,
        "received_count": len(received),
    })

    if input_type == "body":
        findings.append(Finding("AUTH-00", "authentication", "low", "unavailable",
                                "No headers available",
                                "Only the message body was pasted, so no header or "
                                "authentication evidence exists for this scan.",
                                ""))
        headers_out["note"] = "Body-only input: headers unavailable."
        return frm

    # AUTH-01: Authentication-Results as *reported* evidence only.
    if auth_results:
        low = auth_results.lower()
        spf = "pass" if re.search(r"spf=pass", low) else ("fail" if re.search(r"spf=fail", low) else "unknown")
        dkim = "pass" if re.search(r"dkim=pass", low) else ("fail" if re.search(r"dkim=fail", low) else "unknown")
        dmarc = "pass" if re.search(r"dmarc=pass", low) else ("fail" if re.search(r"dmarc=fail", low) else "unknown")
        headers_out.update({"spf_reported": spf, "dkim_reported": dkim, "dmarc_reported": dmarc})
        if spf == "fail" or dkim == "fail" or dmarc == "fail":
            findings.append(Finding("AUTH-01", "authentication", "high", "failed",
                                    "Authentication-Results reports a failure",
                                    "The receiving server reported SPF/DKIM/DMARC as "
                                    f"spf={spf}, dkim={dkim}, dmarc={dmarc}. This is "
                                    "receiver-reported evidence, not an independent "
                                    "verification by PhishGuard.",
                                    auth_results[:300], points=12,
                                    mitre="T1566.002"))
        else:
            findings.append(Finding("AUTH-01", "authentication", "low", "passed",
                                    "Authentication-Results reports no failure",
                                    f"Receiver-reported results: spf={spf}, dkim={dkim}, "
                                    f"dmarc={dmarc}. A pass does not prove the message "
                                    "is safe; headers can be forged in pasted source.",
                                    auth_results[:300]))
    else:
        findings.append(Finding("AUTH-01", "authentication", "medium", "detected",
                                "No Authentication-Results header",
                                "Authentication (SPF/DKIM/DMARC) cannot be assessed: "
                                "no Authentication-Results header is present, and "
                                "PhishGuard does not perform live DNS/DKIM verification.",
                                "", points=6))

    def _addr_domain(addr: str) -> str:
        m = EMAIL_RE.search(addr or "")
        return m.group(0).split("@")[-1].lower() if m else ""

    from_dom = _addr_domain(frm)
    # DOM-01: sender domain itself uses a suspicious TLD.
    if _tld(from_dom) in SUSPICIOUS_TLDS:
        findings.append(Finding("DOM-01", "domain", "medium", "detected",
                                f"Sender domain uses suspicious TLD .{_tld(from_dom)}",
                                "The sender's own domain uses a TLD that is "
                                "disproportionately used in phishing and scam "
                                "campaigns. A signal, not proof.",
                                from_dom, points=5))
    # AUTH-02: Reply-To domain differs from From domain.
    if reply_to and _addr_domain(reply_to) and _addr_domain(reply_to) != from_dom:
        findings.append(Finding("AUTH-02", "authentication", "medium", "detected",
                                "Reply-To domain differs from From domain",
                                "Replies would go to a different domain than the "
                                "apparent sender. This is sometimes legitimate "
                                "(mailing lists, support desks) but is a common "
                                "phishing signal.",
                                f"From: {frm[:120]} | Reply-To: {reply_to[:120]}",
                                points=8, mitre="T1566.002"))
    # AUTH-03: Return-Path domain differs.
    if return_path and _addr_domain(return_path) and _addr_domain(return_path) != from_dom:
        findings.append(Finding("AUTH-03", "authentication", "low", "detected",
                                "Return-Path domain differs from From domain",
                                "The envelope sender differs from the visible From "
                                "address. Can be legitimate (forwarding, mailing "
                                "lists); treat as a signal, not proof.",
                                f"Return-Path: {return_path[:120]}", points=4))
    # AUTH-04: missing Message-ID / Received.
    if not message_id:
        findings.append(Finding("AUTH-04", "authentication", "low", "detected",
                                "Missing Message-ID header",
                                "Legitimate mail servers normally add a Message-ID. "
                                "Its absence is unusual but not conclusive.",
                                "", points=4))
    if not received:
        findings.append(Finding("AUTH-04b", "authentication", "low", "detected",
                                "No Received headers",
                                "No Received headers were found, so the delivery path "
                                "cannot be traced.", "", points=2))
    return frm


def _analyse_urls(urls: list, body_text: str, html_body: str, findings: list, iocs: list):
    for u in urls:
        url = u["url"]
        dom = _domain_of(url)
        if not dom:
            continue
        iocs.append({"type": "url", "value": url, "defanged": defang(url),
                     "source": u["source"]})
        iocs.append({"type": "domain", "value": dom, "defanged": defang(dom),
                     "source": u["source"]})
        tld = _tld(dom)
        # URL-02 shortener
        if dom in SHORTENERS or dom.startswith("bit.ly"):
            findings.append(Finding("URL-02", "domain", "medium", "detected",
                                    "URL shortener used",
                                    "Shortened links hide the real destination. "
                                    "PhishGuard does not follow redirects.",
                                    defang(url), points=5, mitre="T1566.002"))
        # URL-03 suspicious structure
        if tld in SUSPICIOUS_TLDS:
            findings.append(Finding("URL-03", "domain", "medium", "detected",
                                    f"Suspicious top-level domain .{tld}",
                                    "This TLD is disproportionately used in phishing "
                                    "and scam campaigns. It is a signal, not proof.",
                                    defang(dom), points=5))
        if re.match(r"^\d+\.\d+\.\d+\.\d+$", dom):
            findings.append(Finding("URL-03b", "domain", "high", "detected",
                                    "URL uses a bare IP address instead of a domain",
                                    "Legitimate services rarely link to bare IP "
                                    "addresses.", defang(url), points=7,
                                    mitre="T1566.002"))
        if dom.count(".") >= 3:
            findings.append(Finding("URL-03c", "domain", "low", "detected",
                                    "Unusually deep subdomain chain",
                                    "Many subdomains can be used to mimic a trusted "
                                    "domain (e.g. trusted.example.attacker.com).",
                                    defang(dom), points=3))
        if "xn--" in dom:
            findings.append(Finding("URL-03d", "domain", "medium", "detected",
                                    "Punycode / internationalised domain",
                                    "Punycode domains can visually impersonate "
                                    "trusted domains (homograph attack).",
                                    defang(dom), points=5))
    # URL-01 misleading link text: anchor text looks like a URL/domain but href differs.
    for m in re.finditer(r'<a[^>]+href\s*=\s*["\']([^"\']+)["\'][^>]*>(.*?)</a>',
                         html_body or "", re.S | re.I):
        href_dom = _domain_of(m.group(1))
        text = _strip_html(m.group(2)).strip()
        text_dom = _domain_of(text) if "://" in text else (text.lower() if "." in text else "")
        if href_dom and text_dom and href_dom != text_dom:
            findings.append(Finding("URL-01", "url_reputation", "high", "detected",
                                    "Link text does not match its destination",
                                    "The visible link text shows one domain but the "
                                    "link actually goes to a different domain — a "
                                    "classic phishing technique.",
                                    f"Text shows: {text[:80]} | Goes to: {defang(m.group(1))[:120]}",
                                    points=15, mitre="T1566.002"))
            break
    # Deduplicate IOCs
    seen = set()
    deduped = []
    for ioc in iocs:
        key = (ioc["type"], ioc["value"])
        if key not in seen:
            seen.add(key)
            deduped.append(ioc)
    iocs[:] = deduped


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (0 if ca == cb else 1)))
        prev = cur
    return prev[-1]


_MULTI_SUFFIXES = {
    "co.in", "co.uk", "com.au", "co.nz", "com.br", "co.za", "org.uk",
    "ac.uk", "gov.in", "co.jp", "com.mx", "com.ar", "com.tr", "co.kr",
}

# Confusable Latin-lookalike Cyrillic/Greek letters (homoglyph detection).
CONFUSABLES = set("аеорсхуіјѕһԁɡʏ")


def _registrable(domain: str) -> str:
    domain = domain.lower().strip().rstrip(".")
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    suffix = ".".join(parts[-2:])
    if suffix in _MULTI_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _official_brand(domain: str):
    reg = _registrable(domain)
    for brand, officials in OFFICIAL_DOMAINS.items():
        if reg in officials:
            return brand
    return None


def lookalike_check(domain: str) -> list:
    """Local lookalike / typosquat / homoglyph check for one domain.

    Returns list of (rule_id, severity, title, explanation, evidence, points).
    No data leaves the server, so this runs inside scan_email on every scan.
    """
    out = []
    dom = (domain or "").lower().strip().rstrip(".")
    if not dom or "." not in dom:
        return out
    if _official_brand(dom):
        return out
    reg = _registrable(dom)
    label = reg.split(".")[0]

    # DOM-06: punycode / non-ASCII (homograph) domain.
    decoded = dom
    if "xn--" in dom:
        try:
            decoded = dom.encode("ascii").decode("idna")
        except Exception:
            decoded = dom
    non_ascii = any(ord(c) > 127 for c in decoded)
    confusable = any(c in CONFUSABLES for c in decoded)
    if "xn--" in dom or non_ascii or confusable:
        out.append(("DOM-06", "high",
                    "Punycode / homoglyph domain (possible homograph attack)",
                    "This domain uses punycode or characters that look like "
                    "Latin letters. Such domains can visually impersonate a "
                    "trusted brand.",
                    defang(dom), 8))
        return out  # one strong signal is enough; skip brand-distance noise

    tokens = re.split(r"[-_]", label)
    for brand in sorted(KNOWN_BRANDS):
        # Brand name embedded in a non-official domain, e.g.
        # microsoft-secure.xyz or paypal-support.com. The brand must sit
        # at a token boundary (start/end or next to -/_) so pineapple.com
        # does not false-positive on "apple".
        if re.search(r"(^|[-_])" + re.escape(brand) + r"([-_]|$)", label):
            out.append(("DOM-05", "high",
                        f"Brand name '{brand}' used in a non-official domain",
                        f"The domain contains the brand name {brand.title()} "
                        f"but is not that brand's official domain. Attackers "
                        f"register lookalike domains around trusted names.",
                        defang(dom), 8))
            return out
        # Typosquat: one (or for long names two) edits away from the brand.
        for tok in tokens:
            if tok == brand:
                continue
            dist = _levenshtein(tok, brand)
            limit = 2 if len(brand) >= 8 else 1
            if 0 < dist <= limit and len(tok) >= 4:
                out.append(("DOM-04", "high",
                            f"Possible typosquat of {brand.title()}",
                            f"The domain '{tok}' is {dist} edit(s) away from "
                            f"the brand name {brand.title()} — a common "
                            f"typosquatting pattern (e.g. micros0ft, paypa1).",
                            defang(dom), 10))
                return out
    return out


def _analyse_lookalikes(domains: list, findings: list):
    """Run lookalike checks for a list of domains; append findings."""
    seen = set()
    for dom in domains:
        dom = (dom or "").lower().strip().rstrip(".")
        if not dom or dom in seen:
            continue
        seen.add(dom)
        for rule_id, sev, title, expl, ev, pts in lookalike_check(dom):
            findings.append(Finding(rule_id, "domain", sev, "detected",
                                    title, expl, ev, points=pts,
                                    mitre="T1566.002"))


def _analyse_attachments(parts, findings: list, attachments_out: list):
    for part in parts:
        cd = str(part.get("Content-Disposition") or "")
        filename = part.get_filename()
        if not filename and "attachment" not in cd.lower():
            continue
        try:
            payload = part.get_payload(decode=True) or b""
        except Exception:
            payload = b""
        sha = hashlib.sha256(payload).hexdigest()
        ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in (filename or "") else ""
        ctype = str(part.get_content_type() or "")
        magic_ext = None
        for sig, mext in MAGIC.items():
            if payload.startswith(sig):
                magic_ext = mext
                break
        attachments_out.append({
            "filename": filename, "content_type": ctype,
            "size_bytes": len(payload), "sha256": sha,
            "extension": ext, "magic_extension": magic_ext,
        })
        base = f"{filename} (sha256 {sha[:16]}…)"
        if ext in RISKY_EXTENSIONS:
            findings.append(Finding("ATT-01", "attachment", "high", "detected",
                                    f"Risky attachment type {ext}",
                                    "This file type can carry executable code or "
                                    "macros. Never open it directly; inspect it in a "
                                    "sandbox if you must.",
                                    base, points=12, mitre="T1566.001"))
        if magic_ext and ext and magic_ext != ext and not (
                {ext, magic_ext} <= {".zip", ".docx", ".xlsx", ".pptx"}):
            findings.append(Finding("ATT-02", "attachment", "high", "detected",
                                    "Attachment extension does not match its contents",
                                    f"File claims to be {ext} but its contents look "
                                    f"like {magic_ext} — a common disguise.",
                                    base, points=10, mitre="T1566.001"))
        if filename and filename.count(".") >= 2 and ext in RISKY_EXTENSIONS:
            findings.append(Finding("ATT-03", "attachment", "medium", "detected",
                                    "Double extension in attachment name",
                                    "Names like invoice.pdf.exe are designed to look "
                                    "harmless at a glance.", base, points=5))


def _match(patterns, text):
    hits = []
    for p in patterns:
        m = re.search(p, text, re.I)
        if m:
            hits.append(m.group(0))
    return hits


def _analyse_content(text: str, sender: str, subject: str, findings: list):
    # Collapse whitespace first: real mail wraps lines mid-phrase
    # ("sign in\nto join"), which would otherwise defeat space-joined
    # patterns. Evidence excerpts come from this normalised text.
    low = re.sub(r"\s+", " ", text or "")
    # SOC-01 urgency
    hits = _match(URGENCY_PATTERNS, low)
    if hits:
        findings.append(Finding("SOC-01", "social_engineering", "medium", "detected",
                                "Urgency / pressure language",
                                "The message pressures the reader to act quickly, "
                                "which reduces time to verify. Common in phishing.",
                                "; ".join(hits[:3]), points=8, mitre="T1566"))
    # SOC-02 credential request
    hits = _match(CREDENTIAL_PATTERNS, low)
    if hits:
        findings.append(Finding("SOC-02", "social_engineering", "high", "detected",
                                "Asks for credentials or login",
                                "The message asks the reader to sign in, verify a "
                                "password, or enter credentials via a link.",
                                "; ".join(hits[:3]), points=12, mitre="T1566.002"))
    # SOC-03 payment diversion / invoice
    hits = _match(PAYMENT_PATTERNS, low)
    if hits:
        findings.append(Finding("SOC-03", "social_engineering", "high", "detected",
                                "Payment / invoice / bank-detail theme",
                                "Requests payment, bank-detail changes, or an "
                                "invoice action — a common business-email-"
                                "compromise pattern.",
                                "; ".join(hits[:3]), points=12, mitre="T1566.002"))
    # SOC-05 OTP
    hits = _match(OTP_PATTERNS, low)
    if hits:
        findings.append(Finding("SOC-05", "social_engineering", "medium", "detected",
                                "Requests a one-time code / OTP",
                                "Asking for an OTP is a strong account-takeover "
                                "signal; legitimate services never ask you to share "
                                "one.", "; ".join(hits[:3]), points=10))
    # SOC-06 BEC / job scam
    hits = _match(BEC_PATTERNS, low) + _match(JOB_SCAM_PATTERNS, low)
    if hits:
        findings.append(Finding("SOC-06", "social_engineering", "medium", "detected",
                                "Business-email-compromise / job-scam pattern",
                                "Language matching CEO-fraud, gift-card, or "
                                "too-good-to-be-true job-offer scams.",
                                "; ".join(hits[:3]), points=7, mitre="T1566.002"))
    # v1.2 rules — one per real-world pattern type (see README for sources).
    # Each is a moderate, stand-alone signal: legitimate mail using the
    # same words (a real expiry notice, a real delivery update) stays Low.
    _v12 = [
        ("SOC-07", PASSWORD_EXPIRY_PATTERNS, "medium", 8,
         "Password-expiry lure",
         "Claims the password is about to expire and offers a link to keep "
         "it. Real expiry notices come from a system you recognise and "
         "never need a link click to retain a password."),
        ("SOC-08", MFA_APPROVAL_PATTERNS, "high", 10,
         "MFA / sign-in approval push (possible MFA fatigue)",
         "Asks the reader to approve a sign-in or re-enrol MFA, often "
         "framed as a blocked 'unusual sign-in'. A real block does not "
         "need approval to stay blocked; approve only prompts you "
         "triggered yourself, in the app."),
        ("SOC-09", DELIVERY_PATTERNS, "medium", 8,
         "Missed-delivery / parcel lure",
         "Claims a parcel could not be delivered and asks the reader to "
         "reschedule or pay a fee via a link. Couriers do not collect "
         "redelivery fees by email link; check tracking on the courier's "
         "own site."),
        ("SOC-10", HR_PAYROLL_PATTERNS, "medium", 8,
         "HR / payroll / direct-deposit lure",
         "Asks for a bank-detail or direct-deposit change, a handbook "
         "acknowledgement, or a benefits-enrolment action. Payroll changes "
         "should always be verified on a known number, never by email."),
        ("SOC-11", DOCSHARE_PATTERNS, "medium", 8,
         "Shared-document / e-signature lure",
         "Claims a document was shared and asks the reader to open or sign "
         "it. The tell is an unexpected file, or an 'Open' button that "
         "leads to a sign-in page instead of the file."),
        ("SOC-12", QR_CODE_PATTERNS, "high", 10,
         "QR-code lure (possible quishing)",
         "Asks the reader to scan a QR code to sign in, verify, or pay. "
         "A QR code is a link you cannot read: it bypasses link filters "
         "and moves the victim to a phone, outside mail protections. "
         "Never sign in from a page reached by scanning a code in email."),
        ("SOC-13", VOICEMAIL_PATTERNS, "medium", 6,
         "Voicemail lure",
         "Claims a new voicemail and asks the reader to open an attachment "
         "or scan a code to listen. A real voicemail needs no QR code and "
         "plays the way it always does."),
        ("SOC-14", TAX_PATTERNS, "medium", 8,
         "Tax / government refund lure",
         "Claims a tax refund or unpaid tax and asks for bank details or a "
         "payment. Tax authorities do not issue refunds or collect payment "
         "through email links."),
        ("SOC-15", CALENDAR_INVITE_PATTERNS, "medium", 6,
         "Calendar-invite lure",
         "An unexpected meeting invite asking the reader to accept or join "
         "via a link. Routine invites are normal; this matters when the "
         "sender or the join link is unfamiliar."),
    ]
    for rule_id, patterns, severity, pts, title, expl in _v12:
        hits = _match(patterns, low)
        if hits:
            findings.append(Finding(rule_id, "social_engineering", severity,
                                    "detected", title, expl,
                                    "; ".join(hits[:3]), points=pts,
                                    mitre="T1566.002"))
    # SOC-04 impersonation: brand named in text/subject but sender domain unrelated.
    sender_dom = ""
    m = EMAIL_RE.search(sender or "")
    if m:
        sender_dom = m.group(0).split("@")[-1].lower()
    mentioned = {b for b in KNOWN_BRANDS if re.search(rf"\b{b}\b", (subject + " " + low).lower())}
    if mentioned and sender_dom and not any(b in sender_dom for b in mentioned):
        brand = sorted(mentioned)[0]
        findings.append(Finding("SOC-04", "impersonation", "high", "detected",
                                f"Possible impersonation of {brand.title()}",
                                f"The message mentions {brand.title()} but was sent "
                                f"from {sender_dom}, which is not that brand's "
                                "domain. Verify through the brand's official "
                                "channel, never via links in the message.",
                                f"Brand mentioned: {brand} | Sender domain: {sender_dom}",
                                points=12, mitre="T1566.002"))


def _score(findings: list):
    """Apply per-category caps (spec section 8), return (total, per-category)."""
    per_cat: dict = {}
    for f in findings:
        if f.status in ("detected", "failed") and f.points:
            per_cat[f.category] = per_cat.get(f.category, 0) + f.points
    capped = {c: min(v, CATEGORY_CAPS.get(c, 0)) for c, v in per_cat.items()}
    return min(sum(capped.values()), 100), capped


def _verdict(points: int, coverage: int, findings: list) -> str:
    strong = any(f.severity in ("high", "critical") and f.status in ("detected", "failed")
                 for f in findings)
    cats = {f.category for f in findings
            if f.status in ("detected", "failed") and f.points}
    if coverage < 40 and points < 20 and not strong:
        return "Insufficient evidence"
    if points >= 65:
        return "Likely phishing"
    # High-risk override (spec section 8): a strong indicator spread across
    # three or more independent modules at 35+ points is High even if the
    # raw total is below 40, because category caps suppress correlated totals.
    if points >= 35 and strong and len(cats) >= 3:
        return "High risk"
    if points >= 40:
        return "High risk"
    if points >= 20:
        return "Suspicious"
    return "Low observed risk"


def scan_email(input_type: str, content: str = "", raw_bytes: bytes = b"",
               subject_hint: str = "", sender_hint: str = "") -> ScanResult:
    if input_type not in ("body", "raw", "eml"):
        raise ValueError("input_type must be body, raw, or eml")
    findings: list = []
    iocs: list = []
    attachments: list = []
    headers: dict = {}
    limitations: list = []
    text_body = ""
    html_body = ""
    subject = subject_hint or ""
    sender = sender_hint or ""
    msg = None

    if input_type == "body":
        text_body = content or ""
        limitations.append("Body-only input: no header or authentication evidence "
                           "is available; attachment checks do not apply.")
    else:
        raw = raw_bytes if raw_bytes else (content or "").encode("utf-8", "replace")
        try:
            msg = _parse_email_bytes(raw)
        except Exception as exc:
            return ScanResult(
                verdict="Insufficient evidence", risk_points=0, coverage_percent=10,
                findings=[Finding("PARSE-01", "authentication", "low", "failed",
                                  "Message could not be parsed",
                                  f"The submitted email could not be parsed as MIME: {exc}. "
                                  "Only a limited text scan was possible.", "")],
                limitations=["MIME parsing failed; header, URL and attachment "
                             "checks are unavailable."],
                summary="The message could not be parsed, so no reliable verdict "
                        "can be given. Treat it as untrusted.",
                recommendations=["Do not click links or open attachments in this "
                                 "message.", "Ask the sender to resend it, or view "
                                 "it in your mail client and use 'Show original'."],
            )
        subject = str(msg.get("Subject") or subject_hint or "")
        sender = str(msg.get("From") or sender_hint or "")
        try:
            parts = _walk_parts(msg)
        except ValueError as exc:
            parts = [msg]
            limitations.append(str(exc))
        for part in parts:
            ctype = part.get_content_type()
            if ctype == "text/plain" and not text_body:
                try:
                    text_body = part.get_content() or ""
                except Exception:
                    pass
            elif ctype == "text/html" and not html_body:
                try:
                    html_body = part.get_content() or ""
                except Exception:
                    pass
        if html_body and not text_body:
            text_body = _strip_html(html_body)
        _analyse_attachments(parts, findings, attachments)
        if not attachments:
            findings.append(Finding("ATT-00", "attachment", "low", "not_applicable",
                                    "No attachments", "This message has no attachments.",
                                    ""))

    if not text_body and not html_body:
        limitations.append("No readable body text was found in the message.")

    _analyse_headers(msg, input_type, findings, headers)
    urls = _extract_urls(text_body, html_body)
    _analyse_urls(urls, text_body, html_body, findings, iocs)
    if not urls:
        findings.append(Finding("URL-00", "url_reputation", "low", "not_detected",
                                "No URLs found", "No links were found in the message.",
                                ""))
    # Lookalike / typosquat / homoglyph checks on sender + link domains.
    # Purely local, so they run on every scan (no consent needed).
    sender_dom = sender.split("@")[-1].lower() if "@" in sender else ""
    _analyse_lookalikes(
        [sender_dom] + [i["value"] for i in iocs if i["type"] == "domain"],
        findings)
    _analyse_content((subject + "\n" + text_body), sender, subject, findings)

    # Coverage: applicable checks completed / applicable checks.
    applicable = 6  # headers/auth, urls, content, attachments, domain, reputation
    done = 6
    if input_type == "body":
        done -= 2  # no headers, no attachments
    if not urls:
        done -= 0  # URL check ran, found nothing
    coverage = int(round(100 * done / applicable))
    if input_type == "body":
        coverage = 50

    points, per_cat = _score(findings)
    verdict = _verdict(points, coverage, findings)

    if verdict == "Low observed risk":
        summary = ("No strong phishing indicators were found in the checks that "
                   "could run. This does not guarantee the message is safe.")
        recs = ["If anything still feels off, verify the sender through a known "
                "official channel before clicking or replying.",
                "Keep your mail client's spam/phishing filters on."]
    elif verdict == "Insufficient evidence":
        summary = ("Too little evidence was available to judge this message. "
                   "Do not treat it as safe.")
        recs = ["Submit the full raw source or EML for a stronger check.",
                "Do not click links or open attachments until verified."]
    elif verdict == "Suspicious":
        summary = ("Several suspicious signals were found. Treat the message with "
                   "caution and verify it independently.")
        recs = ["Do not click links or download attachments from this message.",
                "Verify the request through the sender's official website or a "
                "known phone number — not via contact details in the message.",
                "If it claims to be from a company you use, log in by typing the "
                "address yourself."]
    else:
        summary = ("Strong phishing indicators were found. Treat this message as "
                   "dangerous.")
        recs = ["Do not click any link, do not reply, and do not open attachments.",
                "Report it as phishing in your mail client.",
                "If you already clicked or entered credentials, change the password "
                "immediately from the official site and enable two-factor "
                "authentication."]

    limitations.append("PhishGuard does not visit submitted URLs or execute "
                       "attachments; reputation checks only run with your consent.")
    limitations.append("A low score never guarantees safety, and header evidence "
                       "in pasted source may be forged.")
    return ScanResult(
        verdict=verdict, risk_points=points, coverage_percent=coverage,
        findings=findings, iocs=iocs, attachments=attachments, headers=headers,
        subject=subject, sender=sender, limitations=limitations,
        summary=summary, recommendations=recs, category_points=per_cat,
    )


def finding_to_dict(f: Finding) -> dict:
    return {"rule_id": f.rule_id, "category": f.category, "severity": f.severity,
            "status": f.status, "title": f.title, "explanation": f.explanation,
            "evidence": f.evidence, "points": f.points, "mitre": f.mitre}
