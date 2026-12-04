"""Telegram message formatting. Plain text keeps truncation and escaping safe."""

from __future__ import annotations

import json
from datetime import datetime

from config import parse_iso

SECTION_ORDER = [
    ("exploited", "🔴 Actively exploited"),
    ("advisory", "🛡️ Advisories and patches"),
    ("breach", "🕵️ Breaches and threat actors"),
    ("research", "🔬 Research"),
    ("primary", "🏛 Primary-source items"),
    ("other", "🗞 Other"),
]


def summary_of(cluster: dict) -> dict:
    raw = cluster.get("summary_json")
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def cves_of(cluster: dict) -> list[str]:
    raw = cluster.get("cves") or "[]"
    try:
        values = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return []
    if not isinstance(values, list):
        return []
    return [str(value).upper() for value in values if str(value).startswith("CVE-")]


def story_text(cluster: dict, articles: list[dict], settings) -> str:
    summary = summary_of(cluster)
    headline = (summary.get("headline") or cluster.get("headline") or "Security story").strip()
    what = (summary.get("what_happened") or "not stated").strip()
    affected = (summary.get("who_is_affected") or "not stated").strip()
    action = (summary.get("recommended_action") or "not stated").strip()

    labels = []
    for article in articles:
        label = settings.label(article.get("source", ""))
        if label not in labels:
            labels.append(label)

    source_count = max(int(cluster.get("source_count") or 1), len(labels) or 1)
    exploited = bool(cluster.get("is_kev") or cluster.get("is_exploited"))
    tags = []
    if exploited:
        tags.append("🔴 Actively exploited")
    if source_count > 1:
        tags.append(f"🔁 Covered by {source_count} sources")
    if source_count >= 3:
        tags.append("🔥 Trending")
    if cluster.get("is_primary"):
        tags.append("🏛 Primary source")

    lines = []
    if tags:
        lines.append(" · ".join(tags))
        lines.append("")
    lines.append(headline)
    lines.append("")
    lines.append(f"What happened: {what}")
    lines.append(f"Who's affected: {affected}")
    lines.append(f"Action: {action}")

    cves = cves_of(cluster)
    cvss = summary.get("cvss") or {}
    if cves:
        rendered = []
        for cve in cves[:5]:
            score = cvss.get(cve) if isinstance(cvss, dict) else None
            rendered.append(f"{cve} (CVSS {score})" if score is not None else cve)
        lines.append("CVE: " + " · ".join(rendered))

    if labels:
        lines.append("")
        lines.append("📰 " + " · ".join(labels[:10]))
    if cluster.get("is_kev"):
        lines.append("🏛 CISA KEV: yes")
    return truncate("\n".join(lines), 4000)


def section_for(cluster: dict) -> str:
    category = (cluster.get("category") or "other").lower()
    if cluster.get("is_kev") or cluster.get("is_exploited") or category == "exploited":
        return "exploited"
    if category == "advisory":
        return "advisory"
    if category in {"breach", "threat_actor"}:
        return "breach"
    if category == "research":
        return "research"
    if cluster.get("is_primary"):
        return "primary"
    return "other"


def digest_header(count: int, timezone, last_digest_at: str | None) -> str:
    now = datetime.now(timezone)
    if last_digest_at:
        last = parse_iso(last_digest_at)
        since = last.astimezone(timezone).strftime("%a %d %b %H:%M") if last else "the last digest"
    else:
        since = "the last digest"
    return (
        f"🗞 Cybersecurity digest — {now.strftime('%a %d %b %Y, %H:%M')}\n"
        f"{count} new stories since {since}."
    )


def links_text(cluster: dict, articles: list[dict]) -> str:
    lines = [f"Links for: {cluster.get('headline') or 'story'}", ""]
    seen = set()
    for article in articles:
        url = article.get("url")
        if url and url not in seen:
            seen.add(url)
            lines.append(f"• {article.get('source')}: {url}")
    return truncate("\n".join(lines), 4000)


def saved_text(bookmarks: list[dict]) -> str:
    if not bookmarks:
        return "🔖 No saved stories yet."
    lines = ["🔖 Saved stories", ""]
    for item in bookmarks:
        mark = "●" if item.get("status") == "unread" else "○"
        saved = parse_iso(item.get("saved_at"))
        when = saved.strftime("%d %b") if saved else ""
        lines.append(f"{mark} {item.get('headline') or 'Untitled'}  ({when})")
    lines.append("")
    lines.append("● unread   ○ read")
    return truncate("\n".join(lines), 4000)


def ask_text(cluster: dict) -> str:
    return (
        f"💬 Ask about: {cluster.get('headline') or 'this story'}\n\n"
        "Send your question as a plain message. Reply to the story message any time "
        "to ask about that story instead."
    )


def truncate(text: str, limit: int = 4000) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"
