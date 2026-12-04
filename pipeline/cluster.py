"""Duplicate detection: canonical URL handled by the DB, then CVE and titles."""

from __future__ import annotations

import json
import re
from datetime import timedelta
from difflib import SequenceMatcher

from config import utcnow

STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "were",
    "has", "have", "had", "its", "into", "over", "after", "before", "new",
    "how", "why", "what", "when", "who", "will", "can", "could", "would",
    "may", "might", "says", "said", "report", "reports", "update", "updates",
    "patch", "patches", "flaw", "flaws", "bug", "bugs", "vulnerability",
    "vulnerabilities", "critical", "high", "security", "cyber", "attack",
    "attacks", "hack", "hackers", "exploit", "exploited", "exploits",
    "company", "users", "more", "than", "about", "amid", "against", "your",
}
_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]+")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def normalize_title(title: str) -> str:
    text = title.lower()
    text = re.sub(r"[^a-z0-9 ]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def title_tokens(title: str) -> set[str]:
    return {
        token
        for token in _TOKEN_RE.findall(title.lower())
        if len(token) >= 3 and token not in STOPWORDS
    }


def shared_terms(a: str, b: str) -> set[str]:
    return title_tokens(a) & title_tokens(b)


def title_similarity(a: str, b: str) -> float:
    left = normalize_title(a)
    right = normalize_title(b)
    if not left or not right:
        return 0.0
    plain = SequenceMatcher(None, left, right).ratio()
    sorted_left = " ".join(sorted(title_tokens(a)))
    sorted_right = " ".join(sorted(title_tokens(b)))
    sorted_ratio = SequenceMatcher(None, sorted_left, sorted_right).ratio()
    return max(plain, sorted_ratio)


def cves_from_cluster(cluster: dict) -> set[str]:
    raw = cluster.get("cves") or "[]"
    try:
        values = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return set()
    if not isinstance(values, list):
        return set()
    return {str(value).upper() for value in values if str(value).upper().startswith("CVE-")}


def find_match(repo, title: str, cves: list[str], clustering: dict) -> dict:
    """Return {'cluster_id': int|None, 'borderline_id': int|None, 'reason': str}."""
    window_hours = float(clustering.get("window_hours", 48))
    threshold = float(clustering.get("title_similarity", 0.72))
    since = (utcnow() - timedelta(hours=window_hours)).isoformat(timespec="seconds")
    # Sent stories still need matching, otherwise the next digest repeats the incident.
    clusters = repo.recent_clusters(since, include_sent=True)

    wanted_cves = {cve.upper() for cve in cves}
    if wanted_cves:
        for cluster in clusters:
            if wanted_cves & cves_from_cluster(cluster):
                return {"cluster_id": cluster["id"], "borderline_id": None, "reason": "cve"}

    best_id = None
    best_sim = 0.0
    best_shared = 0
    for cluster in clusters:
        for other_title in repo.cluster_titles(cluster["id"]):
            sim = title_similarity(title, other_title)
            if sim <= best_sim:
                continue
            best_id = cluster["id"]
            best_sim = sim
            best_shared = len(shared_terms(title, other_title))

    if best_id and (best_sim >= threshold and best_shared >= 2):
        return {"cluster_id": best_id, "borderline_id": None, "reason": f"title:{best_sim:.2f}"}
    if best_id and best_shared >= 2 and best_sim >= threshold - 0.1:
        return {"cluster_id": None, "borderline_id": best_id, "reason": f"borderline:{best_sim:.2f}"}
    return {"cluster_id": None, "borderline_id": None, "reason": "none"}


def has_cve(text: str | None) -> bool:
    return bool(text and _CVE_RE.search(text))
