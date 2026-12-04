"""Google News RSS search used for tracked keywords."""

from __future__ import annotations

from urllib.parse import quote_plus

from sources.base import FeedItem
from sources.rss import fetch_rss


def google_feed_url(keyword: str) -> str:
    query = quote_plus(keyword)
    return f"https://news.google.com/rss/search?q={query}&hl=en-US&gl=US&ceid=US:en"


async def fetch_google_news(client, keyword: str, etag: str | None = None, modified: str | None = None):
    source = f"google:{keyword}"
    return await fetch_rss(
        client,
        google_feed_url(keyword),
        source,
        skip_extract=True,
        etag=etag,
        modified=modified,
    )


def strip_publisher_suffix(items: list[FeedItem]) -> list[FeedItem]:
    """Google appends ' - Publisher'; make titles comparable to direct feeds."""
    for item in items:
        if " - " in item.title:
            item.title = item.title.rsplit(" - ", 1)[0].strip()
    return items
