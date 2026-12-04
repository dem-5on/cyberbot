"""Vendor advisory feeds with a text/CVSS severity filter."""

from __future__ import annotations

import re

from sources.base import FeedItem

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "unknown": -1}
_SCORE_RE = re.compile(r"(?:CVSS\s*v?[23](?:\.\d)?\s*(?:score)?|base\s+score)\s*[:\-]?\s*(\d+(?:\.\d+)?)", re.I)
_RATING_RE = re.compile(
    r"(?:security\s+impact\s+rating(?:\s*\(\s*sir\s*\))?|\bsir\b|\bseverity\b|\brated\b|\brating\b)"
    r"\s*(?:of|is|as|:|=|-)?\s*(critical|high|medium|moderate|low|informational)\b",
    re.I,
)
_NORMALIZE = {"moderate": "medium", "informational": "info"}
_WORD_RES = {
    "critical": re.compile(r"(?<![a-z])critical(?![a-z])", re.I),
    "high": re.compile(r"(?<![a-z])high(?![a-z])", re.I),
    "medium": re.compile(r"(?<![a-z])(?:medium|moderate)(?![a-z])", re.I),
    "low": re.compile(r"(?<![a-z])low(?![a-z])", re.I),
    "info": re.compile(r"(?<![a-z])informational(?![a-z])", re.I),
}


def detect_severity(text: str) -> str:
    text = text or ""
    found = "unknown"
    rating = _RATING_RE.search(text)
    if rating:
        found = _NORMALIZE.get(rating.group(1).lower(), rating.group(1).lower())
    score = _SCORE_RE.search(text)
    if score:
        value = float(score.group(1))
        by_score = "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"
        if RANK[by_score] > RANK[found]:
            found = by_score
    if found == "unknown":
        for name, regex in _WORD_RES.items():
            if regex.search(text) and RANK[name] > RANK[found]:
                found = name
    return found


def min_rank(min_severity: str) -> int:
    return {"critical": 4, "high": 3, "medium": 2, "low": 1, "all": 0}.get(
        min_severity.lower(), 3
    )


def vendor_items(source: str, name: str, items: list[FeedItem], minimum: str) -> list[FeedItem]:
    threshold = min_rank(minimum)
    kept: list[FeedItem] = []
    for item in items:
        severity = detect_severity(f"{item.title} {item.description}")
        if minimum.lower() != "all" and RANK[severity] < threshold:
            continue
        item.source = source
        item.is_primary = True
        item.extra["vendor"] = name
        item.extra["vendor_severity"] = severity
        kept.append(item)
    return kept
