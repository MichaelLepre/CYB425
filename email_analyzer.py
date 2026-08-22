"""Parse raw email and score phishing risk from headers, auth results, URLs, and attachments."""

from __future__ import annotations

import hashlib
import re
from email import policy
from email.parser import Parser
from email.utils import getaddresses, parseaddr
from html import unescape
from typing import Any
from urllib.parse import urlparse

URL_RE = re.compile(r"""https?://[^\s<>"'\)\]]+""", re.IGNORECASE)
HREF_RE = re.compile(r"""href\s*=\s*['"]([^'"]+)['"]""", re.IGNORECASE)
AUTH_TOKEN_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_+\-]+)", re.IGNORECASE
)
RECEIVED_SPF_RE = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)

SHORTENERS = {
    "bit.ly",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "tiny.cc",
    "rb.gy",
    "shorturl.at",
    "lnkd.in",
}

SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "loan",
    "gq",
    "tk",
    "ml",
    "cf",
    "ga",
    "zip",
    "mov",
    "rest",
    "country",
    "stream",
    "download",
    "work",
    "fit",
    "review",
    "quest",
    "cfd",
    "sbs",
    "cyou",
    "icu",
}

DANGEROUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".pif",
    ".bat",
    ".cmd",
    ".com",
    ".cpl",
    ".msi",
    ".js",
    ".jse",
    ".vbs",
    ".vbe",
    ".wsf",
    ".wsh",
    ".ps1",
    ".jar",
    ".hta",
    ".iso",
    ".img",
    ".lnk",
    ".dll",
    ".html",
    ".htm",
    ".svg",
}

MACRO_EXTENSIONS = {".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".ppam", ".doc", ".xls"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".iso", ".img", ".cab"}

URGENCY_WORDS = (
    "urgent",
    "immediately",
    "act now",
    "final notice",
    "suspend",
    "locked",
    "verify your",
    "confirm your",
    "unusual activity",
    "account will be closed",
    "within 24 hours",
    "failure to",
    "wire transfer",
    "gift card",
    "password expires",
    "reset your password",
    "click here",
    "login to continue",
    "invoice attached",
    "payment overdue",
)

CREDENTIAL_WORDS = (
    "password",
    "username",
    "sign in",
    "log in",
    "one-time code",
    "verification code",
    "ssn",
    "social security",
    "routing number",
    "credit card",
    "cvv",
    "pin",
)

BRANDS = {
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com", "azure.com"),
    "google": ("google.com", "gmail.com", "googlemail.com"),
    "apple": ("apple.com", "icloud.com", "me.com"),
    "paypal": ("paypal.com", "paypal.me"),
    "amazon": ("amazon.com", "amazon.co.uk", "amazonses.com"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "irs": ("irs.gov",),
    "netflix": ("netflix.com",),
    "github": ("github.com", "githubusercontent.com"),
    "linkedin": ("linkedin.com",),
    "facebook": ("facebook.com", "meta.com"),
    "bank of america": ("bankofamerica.com",),
    "chase": ("chase.com", "jpmorgan.com"),
}


def analyze_email(raw: str) -> dict[str, Any]:
    raw = raw.replace("\r\n", "\n").replace("\r", "\n")
    message = Parser(policy=policy.default).parsestr(raw, headersonly=False)
    headers = _header_map(message)

    from_name, from_addr = parseaddr(headers.get("from", ""))
    reply_name, reply_addr = parseaddr(headers.get("reply-to", ""))
    _, return_path = parseaddr(headers.get("return-path", ""))
    to_addrs = ", ".join(addr for _, addr in getaddresses(message.get_all("to", [])))

    auth = _parse_authentication(headers)
    body_text, body_html = _extract_bodies(message)
    urls = _extract_urls(body_text, body_html)
    attachments = _extract_attachments(message)
    indicators = _collect_indicators(
        headers=headers,
        from_name=from_name,
        from_addr=from_addr,
        reply_addr=reply_addr,
        return_path=return_path,
        auth=auth,
        body_text=body_text,
        body_html=body_html,
        urls=urls,
        attachments=attachments,
    )
    score, level = _score(indicators, auth)

    return {
        "subject": _clean(headers.get("subject", "(no subject)")),
        "from_name": from_name,
        "from_address": from_addr,
        "to_address": to_addrs,
        "reply_to": reply_addr,
        "return_path": return_path,
        "date": _clean(headers.get("date", "")),
        "message_id": _clean(headers.get("message-id", "")),
        "x_mailer": _clean(headers.get("x-mailer", "") or headers.get("user-agent", "")),
        "received_hops": len(message.get_all("received", []) or []),
        "authentication": auth,
        "urls": urls,
        "attachments": attachments,
        "indicators": indicators,
        "risk_score": score,
        "risk_level": level,
        "body_preview": (body_text or _strip_html(body_html))[:1500],
    }


def _header_map(message) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for name, value in message.items():
        key = name.lower()
        text = str(value)
        if key in mapping:
            mapping[key] = mapping[key] + "\n" + text
        else:
            mapping[key] = text
    return mapping


def _clean(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _parse_authentication(headers: dict[str, str]) -> dict[str, Any]:
    results = {"spf": "none", "dkim": "none", "dmarc": "none", "raw": []}
    blobs = []
    for key in ("authentication-results", "arc-authentication-results"):
        if headers.get(key):
            blobs.extend(headers[key].split("\n"))
    received_spf = headers.get("received-spf", "")

    for blob in blobs:
        results["raw"].append(_clean(blob)[:400])
        for mechanism, status in AUTH_TOKEN_RE.findall(blob):
            results[mechanism.lower()] = status.lower()

    if received_spf:
        match = RECEIVED_SPF_RE.match(received_spf)
        if match and results["spf"] == "none":
            results["spf"] = match.group(1).lower()
        results["raw"].append("Received-SPF: " + _clean(received_spf)[:350])

    has_dkim_sig = bool(headers.get("dkim-signature"))
    results["dkim_signature_present"] = has_dkim_sig
    if results["dkim"] == "none" and has_dkim_sig:
        results["dkim"] = "present"
    return results


def _extract_bodies(message) -> tuple[str, str]:
    text_parts: list[str] = []
    html_parts: list[str] = []
    if message.is_multipart():
        for part in message.walk():
            ctype = (part.get_content_type() or "").lower()
            disp = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            try:
                payload = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    payload = payload.decode(part.get_content_charset() or "utf-8", "replace")
            if not isinstance(payload, str):
                continue
            if ctype == "text/plain":
                text_parts.append(payload)
            elif ctype == "text/html":
                html_parts.append(payload)
    else:
        ctype = (message.get_content_type() or "text/plain").lower()
        try:
            payload = message.get_content()
        except Exception:
            payload = message.get_payload(decode=True)
            if isinstance(payload, bytes):
                payload = payload.decode(message.get_content_charset() or "utf-8", "replace")
        if isinstance(payload, str):
            if ctype == "text/html":
                html_parts.append(payload)
            else:
                text_parts.append(payload)
    return "\n".join(text_parts), "\n".join(html_parts)


def _strip_html(html: str) -> str:
    text = re.sub(r"(?is)<script.*?>.*?</script>", " ", html or "")
    text = re.sub(r"(?is)<style.*?>.*?</style>", " ", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    return unescape(re.sub(r"\s+", " ", text)).strip()


def _extract_urls(body_text: str, body_html: str) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    href_pairs: list[tuple[str, str]] = []

    for match in HREF_RE.finditer(body_html or ""):
        href = unescape(match.group(1).strip())
        # Approximate visible text: not always adjacent, still useful for mismatch.
        href_pairs.append((href, href))

    candidates = URL_RE.findall(body_text or "") + URL_RE.findall(body_html or "")
    candidates += [href for href, _ in href_pairs]

    for url in candidates:
        url = url.rstrip(".,;:!?")
        if not url or url.lower().startswith("mailto:"):
            continue
        key = url.lower()
        if key in found:
            continue
        found[key] = _inspect_url(url)

    # Display-text vs href mismatch from simple <a>href>text</a>
    for match in re.finditer(
        r"""<a\s[^>]*href=['"]([^'"]+)['"][^>]*>(.*?)</a>""",
        body_html or "",
        flags=re.IGNORECASE | re.DOTALL,
    ):
        href = unescape(match.group(1).strip())
        visible = _strip_html(match.group(2))
        info = found.get(href.lower()) or _inspect_url(href)
        info["display_text"] = visible[:200]
        if visible.lower().startswith("http") and _host(visible) and _host(href):
            if _registrable(_host(visible)) != _registrable(_host(href)):
                info["display_mismatch"] = True
        found[href.lower()] = info

    return sorted(found.values(), key=lambda u: (-u["risk_points"], u["url"]))


def _host(url: str) -> str:
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        host = (parsed.hostname or parsed.netloc or "").lower()
        if "@" in (parsed.netloc or ""):
            host = parsed.netloc.rsplit("@", 1)[-1].split(":")[0].lower()
        return host.strip("[]")
    except Exception:
        return ""


def _registrable(host: str) -> str:
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _inspect_url(url: str) -> dict[str, Any]:
    reasons: list[str] = []
    points = 0
    parsed = urlparse(url)
    host = _host(url)
    netloc = parsed.netloc or ""

    if url.lower().startswith("javascript:") or url.lower().startswith("data:"):
        reasons.append("Non-http URI scheme often used to hide the real destination")
        points += 20

    if "@" in netloc or (url.count("@") and "://" in url):
        reasons.append("Credentials or decoy domain before @ — browser uses the host after @")
        points += 22

    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
        reasons.append("URL uses a raw IP address instead of a domain name")
        points += 16

    if "xn--" in host:
        reasons.append("Punycode / internationalized domain (possible homograph)")
        points += 16

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_TLDS:
        reasons.append(f"Uncommon TLD .{tld} is frequently abused in phishing")
        points += 8

    if host in SHORTENERS or _registrable(host) in SHORTENERS:
        reasons.append("URL shortener conceals the final destination")
        points += 10

    for brand, domains in BRANDS.items():
        if brand.replace(" ", "") in host.replace(".", "") or brand in host:
            if _registrable(host) not in domains and not any(host.endswith(d) for d in domains):
                reasons.append(f"Domain looks like {brand} but is not an official domain")
                points += 18
                break

    path = (parsed.path or "") + "?" + (parsed.query or "")
    if re.search(r"(login|signin|verify|account|password|update|secure|invoice)", path, re.I):
        reasons.append("Path looks like a credential or account-verification lure")
        points += 6

    return {
        "url": url[:500],
        "host": host,
        "reasons": reasons,
        "risk_points": points,
        "display_text": "",
        "display_mismatch": False,
    }


def _extract_attachments(message) -> list[dict[str, Any]]:
    attachments: list[dict[str, Any]] = []
    for part in message.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = str(part.get("Content-Disposition") or "").lower()
        ctype = part.get_content_type() or "application/octet-stream"
        if not filename and "attachment" not in disposition:
            if ctype.startswith("text/") or ctype in {"multipart/alternative", "multipart/related"}:
                continue
            if ctype.startswith("multipart/"):
                continue
            if ctype in {"text/plain", "text/html"}:
                continue
            if "attachment" not in disposition and ctype.startswith("text/"):
                continue
            # Inline images still useful as metadata
            if not ctype.startswith("image/") and "attachment" not in disposition:
                continue

        payload = b""
        try:
            decoded = part.get_payload(decode=True)
            if isinstance(decoded, bytes):
                payload = decoded
        except Exception:
            payload = b""

        name = filename or "(unnamed part)"
        lower = name.lower()
        ext = ""
        if "." in lower:
            ext = "." + lower.rsplit(".", 1)[-1]

        flags: list[str] = []
        points = 0
        if ext in DANGEROUS_EXTENSIONS:
            flags.append(f"High-risk file type ({ext})")
            points += 28
        if ext in MACRO_EXTENSIONS:
            flags.append("Office document that can carry macros")
            points += 18
        if ext in ARCHIVE_EXTENSIONS:
            flags.append("Archive can hide a second-stage payload")
            points += 8
        if re.search(r"\.(pdf|doc|docx|xls|xlsx|jpg|png|txt)\.(exe|scr|js|vbs|bat|cmd|ps1|html)$", lower):
            flags.append("Double extension disguises an executable as a document")
            points += 26
        if lower.endswith(".exe") or lower.endswith(".scr"):
            flags.append("Windows executable attachment")
            points += 8

        sha256 = hashlib.sha256(payload).hexdigest() if payload else ""
        attachments.append(
            {
                "filename": name[:255],
                "content_type": ctype,
                "size_bytes": len(payload),
                "sha256": sha256,
                "flags": flags,
                "risk_points": points,
            }
        )
    return attachments


def _domain(addr: str) -> str:
    if "@" in (addr or ""):
        return addr.rsplit("@", 1)[-1].lower().strip(">")
    return ""


def _domains_aligned(left: str, right: str) -> bool:
    if not left or not right:
        return True
    if left == right:
        return True
    return left.endswith("." + right) or right.endswith("." + left)


def _collect_indicators(
    headers: dict[str, str],
    from_name: str,
    from_addr: str,
    reply_addr: str,
    return_path: str,
    auth: dict[str, Any],
    body_text: str,
    body_html: str,
    urls: list[dict[str, Any]],
    attachments: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    indicators: list[dict[str, Any]] = []
    combined = f"{from_name} {from_addr} {headers.get('subject', '')} {body_text} {_strip_html(body_html)}".lower()

    def add(severity: str, title: str, detail: str, points: int) -> None:
        indicators.append(
            {
                "severity": severity,
                "title": title,
                "detail": detail,
                "points": points,
            }
        )

    spf, dkim, dmarc = auth["spf"], auth["dkim"], auth["dmarc"]
    if spf in {"fail", "hardfail"}:
        add("high", "SPF failed", f"Authentication-Results reported SPF={spf}. The sending IP is not authorized for this domain.", 25)
    elif spf == "softfail":
        add("medium", "SPF softfail", "The sending IP is not in the domain's SPF record (softfail).", 15)
    elif spf in {"none", "neutral", "permerror", "temperror"}:
        add("low", "SPF not a pass", f"SPF result is '{spf}' rather than pass.", 10)

    if dkim in {"fail", "invalid", "temperror", "permerror"}:
        add("high", "DKIM failed", f"DKIM result is '{dkim}'. The message may have been altered or the signature is forged.", 20)
    elif dkim in {"none", "present"}:
        add("low", "DKIM not verified", "No passing DKIM result was found in Authentication-Results.", 10)

    if dmarc in {"fail", "bestguessfail"}:
        add("high", "DMARC failed", f"DMARC result is '{dmarc}'. Alignment between From and SPF/DKIM did not succeed.", 25)
    elif dmarc in {"none", "permerror", "temperror"}:
        add("medium", "DMARC not a pass", f"DMARC result is '{dmarc}'.", 10)

    from_dom = _domain(from_addr)
    reply_dom = _domain(reply_addr)
    return_dom = _domain(return_path)
    if reply_addr and from_dom and reply_dom and not _domains_aligned(from_dom, reply_dom):
        add("high", "From / Reply-To domain mismatch", f"From uses {from_dom} but replies would go to {reply_dom}.", 14)
    if return_path and from_dom and return_dom and not _domains_aligned(from_dom, return_dom):
        add("medium", "Return-Path does not match From", f"Envelope sender domain is {return_dom}, header From is {from_dom}.", 10)

    display = (from_name or "").lower()
    for brand, domains in BRANDS.items():
        if brand in display or brand in (from_addr or "").lower():
            if from_dom and not any(from_dom.endswith(d) for d in domains):
                add("high", "Brand impersonation in From", f"Display identity suggests {brand.title()} but the address is {from_addr}.", 18)
                break

    if not headers.get("message-id"):
        add("low", "Missing Message-ID", "Legitimate mail servers almost always add a Message-ID.", 4)

    if not headers.get("received"):
        add("medium", "No Received headers", "A message with no Received hops is often a locally crafted .eml, not transit mail.", 8)

    if any(word in combined for word in URGENCY_WORDS):
        add("medium", "Urgency or pressure language", "The subject or body uses scare tactics that push the recipient to act without checking.", 10)

    if any(word in combined for word in CREDENTIAL_WORDS):
        add("medium", "Requests credentials or financial data", "The message asks for passwords, codes, or payment details.", 12)

    if body_html and re.search(r"<form\b", body_html, re.I):
        add("high", "HTML form in the message", "Embedded forms can capture passwords inside the mail client.", 16)

    if body_html and re.search(r"font-size\s*:\s*0|opacity\s*:\s*0|display\s*:\s*none", body_html, re.I):
        add("medium", "Hidden HTML content", "Invisible text is a common filter-evasion trick.", 8)

    mismatch_urls = [u for u in urls if u.get("display_mismatch")]
    if mismatch_urls:
        add("high", "Link text does not match destination", f"{len(mismatch_urls)} hyperlink(s) display one site but go to another.", 20)

    risky_urls = [u for u in urls if u["risk_points"] >= 10]
    if risky_urls:
        add("medium", "Suspicious URLs", f"{len(risky_urls)} URL(s) have shortener, IP, punycode, or brand-spoof traits.", min(24, 8 + 4 * len(risky_urls)))

    if len(urls) >= 8:
        add("low", "High URL count", f"Message contains {len(urls)} URLs, which can hide the malicious one.", 5)

    dangerous = [a for a in attachments if a["risk_points"] >= 18]
    if dangerous:
        names = ", ".join(a["filename"] for a in dangerous[:4])
        add("high", "Dangerous attachment", f"Attachment(s) look executable, macro-enabled, or double-extended: {names}.", 28)

    return sorted(indicators, key=lambda i: -i["points"])


def _score(indicators: list[dict[str, Any]], auth: dict[str, Any]) -> tuple[int, str]:
    total = sum(i["points"] for i in indicators)
    if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and auth.get("dmarc") == "pass":
        total = max(0, total - 8)
    total = max(0, min(100, total))
    if total >= 75:
        level = "Critical"
    elif total >= 50:
        level = "High"
    elif total >= 25:
        level = "Medium"
    else:
        level = "Low"
    return total, level
