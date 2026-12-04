"""NVD API 2.0 client: recent CVEs and per-CVE enrichment."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

import httpx

from sources.base import FeedItem

log = logging.getLogger(__name__)

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class NVDError(RuntimeError):
    pass


def _parse_cve(cve: dict) -> dict:
    cve_id = str(cve.get("id") or "").upper()
    description = ""
    for item in cve.get("descriptions", []):
        if item.get("lang") == "en":
            description = item.get("value", "")
            break
    metrics = cve.get("metrics", {})
    score = None
    severity = None
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key) or []
        if not values:
            continue
        metric = values[0]
        data = metric.get("cvssData", {})
        score = data.get("baseScore", metric.get("baseScore"))
        severity = data.get("baseSeverity") or metric.get("baseSeverity")
        if score is not None:
            break
    if isinstance(severity, str):
        severity = severity.lower()
    products: list[str] = []
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                parts = str(match.get("criteria", "")).split(":")
                if len(parts) > 4:
                    label = f"{parts[3]} {parts[4]}".strip()
                    if label and label not in products:
                        products.append(label)
    references = [ref.get("url") for ref in cve.get("references", []) if ref.get("url")]
    return {
        "id": cve_id,
        "description": description,
        "cvss": float(score) if score is not None else None,
        "severity": severity or _severity_from_score(score),
        "products": products[:8],
        "references": references[:5],
        "published": cve.get("published"),
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def _severity_from_score(score) -> str | None:
    if score is None:
        return None
    score = float(score)
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


class NVDClient:
    def __init__(self, client: httpx.AsyncClient, api_key: str | None = None):
        self.client = client
        self.api_key = api_key
        self._lock = asyncio.Lock()
        self._next_at = 0.0
        self._cache: dict[str, dict | None] = {}
        self._interval = 0.7 if api_key else 6.2

    async def _pace(self) -> None:
        async with self._lock:
            loop = asyncio.get_running_loop()
            wait = self._next_at - loop.time()
            if wait > 0:
                await asyncio.sleep(wait)
            self._next_at = loop.time() + self._interval

    async def _get(self, params: dict) -> dict:
        await self._pace()
        headers = {"apiKey": self.api_key} if self.api_key else {}
        try:
            response = await self.client.get(NVD_URL, params=params, headers=headers, timeout=60)
        except httpx.HTTPError as exc:
            raise NVDError(str(exc)) from exc
        if response.status_code in {403, 429}:
            raise NVDError(f"NVD rate limit or access denied ({response.status_code})")
        response.raise_for_status()
        return response.json()

    async def lookup(self, cve_id: str) -> dict | None:
        cve_id = cve_id.upper()
        if cve_id in self._cache:
            return self._cache[cve_id]
        payload = await self._get({"cveId": cve_id})
        vulnerabilities = payload.get("vulnerabilities") or []
        result = _parse_cve(vulnerabilities[0]["cve"]) if vulnerabilities else None
        self._cache[cve_id] = result
        return result

    async def recent(self, since: datetime, until: datetime) -> list[dict]:
        params = {
            "pubStartDate": _nvd_date(since),
            "pubEndDate": _nvd_date(until),
            "resultsPerPage": 2000,
        }
        payload = await self._get(params)
        results = []
        for vulnerability in payload.get("vulnerabilities") or []:
            parsed = _parse_cve(vulnerability.get("cve", {}))
            self._cache[parsed["id"]] = parsed
            results.append(parsed)
        return results


def _nvd_date(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def nvd_items(results: list[dict], min_cvss: float, keywords: list[str]) -> list[FeedItem]:
    tracked = [keyword.lower() for keyword in keywords]
    items: list[FeedItem] = []
    for result in results:
        cve = result["id"]
        description = result.get("description") or ""
        keyword_hit = any(keyword in f"{cve} {description}".lower() for keyword in tracked)
        cvss = result.get("cvss")
        if not keyword_hit:
            if min_cvss > 0 and (cvss is None or cvss < min_cvss):
                continue
        if not description:
            continue
        title = f"{cve}: {description[:110].rstrip()}"
        items.append(
            FeedItem(
                source="nvd",
                url=result["url"],
                title=title,
                description=description,
                published_at=result.get("published"),
                is_primary=True,
                skip_extract=True,
                extra={
                    "cves": [cve],
                    "cvss": cvss,
                    "severity": result.get("severity"),
                    "products": result.get("products", []),
                },
            )
        )
    return items
