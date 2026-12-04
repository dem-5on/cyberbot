"""CISA Known Exploited Vulnerabilities catalog helpers."""

from __future__ import annotations

import logging

import httpx

from sources.base import FeedItem

log = logging.getLogger(__name__)


async def fetch_kev_catalog(client: httpx.AsyncClient, url: str) -> list[dict]:
    response = await client.get(url)
    response.raise_for_status()
    payload = response.json()
    entries = payload.get("vulnerabilities")
    if not isinstance(entries, list):
        raise ValueError("KEV catalog has no vulnerabilities array")
    return entries


def kev_cve_map(entries: list[dict]) -> dict[str, dict]:
    return {
        str(entry.get("cveID")).upper(): entry
        for entry in entries
        if entry.get("cveID")
    }


def kev_items(entries: list[dict], *, since: str | None = None) -> list[FeedItem]:
    items: list[FeedItem] = []
    for entry in entries:
        cve = str(entry.get("cveID") or "").strip().upper()
        if not cve:
            continue
        date_added = str(entry.get("dateAdded") or "").strip()
        if since and date_added and date_added < since:
            continue
        title = f"{cve}: {entry.get('vulnerabilityName', 'Known exploited vulnerability')}"
        parts = [
            str(entry.get("shortDescription") or "").strip(),
            f"Required action: {entry.get('requiredAction')}" if entry.get("requiredAction") else "",
            f"Due date: {entry.get('dueDate')}" if entry.get("dueDate") else "",
            f"Known ransomware use: {entry.get('knownRansomwareCampaignUse')}"
            if entry.get("knownRansomwareCampaignUse")
            else "",
        ]
        items.append(
            FeedItem(
                source="cisa_kev",
                url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={cve}",
                title=title,
                description=". ".join(part for part in parts if part),
                published_at=f"{date_added}T00:00:00+00:00" if date_added else None,
                is_primary=True,
                skip_extract=True,
                extra={"cves": [cve], "kev": entry},
            )
        )
    return items
