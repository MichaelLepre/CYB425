"""Generate a plain-English explanation of phishing indicators, with Claude when configured."""

from __future__ import annotations

from typing import Any

from config import Config


def explain_findings(analysis: dict[str, Any]) -> str:
    if Config.ANTHROPIC_API_KEY:
        try:
            return _claude_explain(analysis)
        except Exception as exc:
            fallback = _rule_based_explain(analysis)
            return (
                f"{fallback}\n\n_(Claude explanation was unavailable: {exc})_"
            )
    return _rule_based_explain(analysis)


def _claude_explain(analysis: dict[str, Any]) -> str:
    import anthropic

    client = anthropic.Anthropic(api_key=Config.ANTHROPIC_API_KEY)
    summary = {
        "subject": analysis.get("subject"),
        "from_address": analysis.get("from_address"),
        "from_name": analysis.get("from_name"),
        "reply_to": analysis.get("reply_to"),
        "risk_score": analysis.get("risk_score"),
        "risk_level": analysis.get("risk_level"),
        "authentication": analysis.get("authentication"),
        "indicators": analysis.get("indicators", [])[:12],
        "urls": [
            {"url": u.get("url"), "reasons": u.get("reasons"), "display_mismatch": u.get("display_mismatch")}
            for u in analysis.get("urls", [])[:10]
        ],
        "attachments": [
            {"filename": a.get("filename"), "flags": a.get("flags")}
            for a in analysis.get("attachments", [])[:8]
        ],
        "body_preview": (analysis.get("body_preview") or "")[:800],
    }
    prompt = (
        "You are a senior SOC analyst explaining a phishing-email scan to a non-expert colleague. "
        "Write 2-4 short paragraphs in plain English. Cover: (1) overall risk and why, "
        "(2) SPF/DKIM/DMARC in everyday terms, (3) the most important URLs or attachments, "
        "(4) what the recipient should do next (do not click, report to security, etc.). "
        "Do not invent facts that are not in the JSON. Do not provide exploit steps.\n\n"
        f"Scan JSON:\n{summary}"
    )
    message = client.messages.create(
        model=Config.CLAUDE_MODEL,
        max_tokens=700,
        messages=[{"role": "user", "content": prompt}],
    )
    chunks = []
    for block in message.content:
        text = getattr(block, "text", None)
        if text:
            chunks.append(text)
    if not chunks:
        raise RuntimeError("Claude returned an empty response.")
    return "\n\n".join(chunks).strip()


def _rule_based_explain(analysis: dict[str, Any]) -> str:
    level = analysis.get("risk_level", "Low")
    score = analysis.get("risk_score", 0)
    auth = analysis.get("authentication") or {}
    indicators = analysis.get("indicators") or []
    urls = analysis.get("urls") or []
    attachments = analysis.get("attachments") or []

    opener = (
        f"This message scored {score}/100 ({level}). "
    )
    if level in {"High", "Critical"}:
        opener += (
            "Treat it as a likely phishing or BEC attempt until security says otherwise. "
            "Do not click links, open attachments, or reply with any information."
        )
    elif level == "Medium":
        opener += (
            "There are enough warning signs that you should not interact with it. "
            "Forward it to your security team and wait for guidance."
        )
    else:
        opener += (
            "Authentication and content look relatively ordinary, but always confirm unexpected "
            "requests out-of-band if money, credentials, or access are involved."
        )

    auth_line = (
        f" Sender authentication came back SPF={auth.get('spf', 'none')}, "
        f"DKIM={auth.get('dkim', 'none')}, DMARC={auth.get('dmarc', 'none')}. "
        "SPF checks whether the sending server is allowed to use the domain, DKIM checks whether "
        "the message was signed and unaltered, and DMARC checks that those results align with the "
        "visible From address. Fail or missing results mean the From line is easier to spoof."
    )

    top = indicators[:3]
    if top:
        titles = "; ".join(i["title"].lower() for i in top)
        middle = f" The strongest signals were: {titles}."
    else:
        middle = " No high-weight content indicators were raised."

    extras = []
    risky_urls = [u for u in urls if u.get("risk_points", 0) or u.get("display_mismatch")]
    if risky_urls:
        extras.append(f"{len(risky_urls)} URL(s) look unusual (shortener, IP, brand look-alike, or link-text mismatch).")
    risky_att = [a for a in attachments if a.get("flags")]
    if risky_att:
        extras.append(
            "Attachment names include risky types: "
            + ", ".join(a["filename"] for a in risky_att[:3])
            + "."
        )
    extra = (" " + " ".join(extras)) if extras else ""

    closer = (
        " Next step: report the email through your normal phishing button or help desk, "
        "delete it from the inbox after it is captured, and never provide passwords on a page "
        "reached from an email link."
    )
    return opener + auth_line + middle + extra + closer
