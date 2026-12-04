"""Generic RSS/Atom fetching with conditional requests."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

import feedparser
import httpx

from sources.base import FeedItem, clean_text, struct_to_iso

log = logging.getLogger(__name__)


@dataclass
class FetchResult:
    items: list[FeedItem] = field(default_factory=list)
    etag: str | None = None
    modified: str | None = None
    not_modified: bool = False


async def fetch_rss(
    client: httpx.AsyncClient,
    url: str,
    source: str,
    *,
    is_primary: bool = False,
    skip_extract: bool = False,
    etag: str | None = None,
    modified: str | None = None,
    limit: int = 200,
) -> FetchResult:
    headers = {}
    if etag:
        headers["If-None-Match"] = etag
    if modified:
        headers["If-Modified-Since"] = modified

    response = await client.get(url, headers=headers)
    if response.status_code == 304:
        return FetchResult(not_modified=True)

    response.raise_for_status()
    parsed = feedparser.parse(response.content)
    if not parsed.entries:
        detail = parsed.get("bozo_exception") or "no entries"
        raise ValueError(f"No feed entries ({detail})")

    items: list[FeedItem] = []
    for entry in parsed.entries[:limit]:
        title = clean_text(entry.get("title"), 500)
        link = (entry.get("link") or entry.get("id") or "").strip()
        if not title or not link.startswith(("http://", "https://")):
            continue
        description = entry.get("summary") or entry.get("description") or ""
        if not description and entry.get("content"):
            description = entry.content[0].get("value", "")
        items.append(
            FeedItem(
                source=source,
                url=link,
                title=title,
                description=clean_text(description, 12000),
                published_at=struct_to_iso(
                    entry.get("published_parsed") or entry.get("updated_parsed")
                ),
                is_primary=is_primary,
                skip_extract=skip_extract,
            )
        )

    return FetchResult(
        items=items,
        etag=response.headers.get("etag"),
        modified=response.headers.get("last-modified"),
    )
