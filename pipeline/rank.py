"""Rule-based story scoring used for digest order."""

from __future__ import annotations

import re

EXPLOITED_RE = re.compile(
    r"actively exploited|exploited in the wild|zero[- ]day|in the wild|under attack",
    re.I,
)
MARKETING_RE = re.compile(r"sponsored|webinar|listicle|best .* tools|buyer'?s guide", re.I)


def score_cluster(cluster: dict, articles: list[dict], keywords: list[str]) -> float:
    texts = [
        cluster.get("headline") or "",
        *(article.get("title") or "" for article in articles),
        *(article.get("description") or "" for article in articles),
    ]
    blob = " ".join(texts).lower()
    score = 0.0
    if cluster.get("is_kev"):
        score += 6
    elif cluster.get("is_exploited") or EXPLOITED_RE.search(blob):
        score += 4
    severity = (cluster.get("severity") or "").lower()
    score += {"critical": 4, "high": 2, "medium": 0.5}.get(severity, 0)
    source_count = int(cluster.get("source_count") or 1)
    if source_count >= 3:
        score += 2
    elif source_count == 2:
        score += 0.5
    if cluster.get("is_primary"):
        score += 1
    if any(keyword.lower() in blob for keyword in keywords):
        score += 2
    if MARKETING_RE.search(blob):
        score -= 3
    return round(score, 2)
