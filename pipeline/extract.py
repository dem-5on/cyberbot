"""URL/title normalisation, CVE extraction, and article text extraction."""

from __future__ import annotations

import asyncio
import logging
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from sources.base import USER_AGENT, clean_text

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_TRACKING_KEYS = {
    "fbclid",
    "gclid",
    "mc_cid",
    "mc_eid",
    "ref",
    "source",
    "campaign",
    "cmp",
    "ocid",
}


def normalize_url(url: str) -> str | None:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    host = parts.hostname.lower()
    if host.startswith("www."):
        host = host[4:]
    try:
        port = parts.port
    except ValueError:
        return None
    netloc = host if port in (None, 80, 443) else f"{host}:{port}"
    path = re.sub(r"/+$", "", parts.path) or "/"
    query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in _TRACKING_KEYS
        and not key.lower().startswith("utm_")
        and not key.lower().startswith("vs_")
    ]
    return urlunsplit((parts.scheme, netloc, path, urlencode(sorted(query)), ""))


def extract_cves(text: str | None) -> list[str]:
    if not text:
        return []
    return sorted({match.upper() for match in CVE_RE.findall(text)})


def first_sentences(text: str, count: int = 3, max_chars: int = 700) -> str:
    text = clean_text(text)
    if not text:
        return "not stated"
    sentences = re.split(r"(?<=[.!?])\s+", text)
    result = " ".join(sentences[:count]).strip()
    if len(result) > max_chars:
        result = result[: max_chars - 1].rstrip() + "…"
    return result or "not stated"


async def fetch_article_text(client: httpx.AsyncClient, url: str) -> str | None:
    try:
        response = await client.get(
            url,
            headers={"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml"},
            timeout=25,
        )
        response.raise_for_status()
        content_type = response.headers.get("content-type", "").lower()
        if "html" not in content_type and "text" not in content_type:
            return None
        html = response.text[:2_000_000]
        return await asyncio.to_thread(_extract_html, html, url)
    except Exception as exc:
        log.debug("Article extraction failed for %s: %s", url, exc)
        return None


def _extract_html(html: str, url: str) -> str | None:
    try:
        import trafilatura
    except ImportError:
        return None
    try:
        text = trafilatura.extract(
            html,
            url=url,
            include_comments=False,
            include_tables=False,
            favor_recall=True,
        )
    except Exception:
        return None
    text = clean_text(text)
    return text if len(text) >= 250 else None
