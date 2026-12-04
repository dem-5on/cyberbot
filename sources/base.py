"""Shared feed item and text helpers for source adapters."""

from __future__ import annotations

import calendar
import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

USER_AGENT = "cyberbot/0.1 (+https://github.com/; single-owner news bot)"
_TAG_RE = re.compile(r"<[^>]+>")
_SPACE_RE = re.compile(r"\s+")


@dataclass
class FeedItem:
    source: str
    url: str
    title: str
    description: str = ""
    published_at: str | None = None
    is_primary: bool = False
    skip_extract: bool = False
    extra: dict = field(default_factory=dict)


def clean_text(value: str | None, limit: int | None = None) -> str:
    if not value:
        return ""
    text = html.unescape(str(value))
    text = re.sub(r"(?is)<(script|style).*?</\1>", " ", text)
    text = _TAG_RE.sub(" ", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if limit and len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def struct_to_iso(struct) -> str | None:
    if not struct:
        return None
    try:
        ts = calendar.timegm(struct)
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (TypeError, ValueError, OverflowError):
        return None
