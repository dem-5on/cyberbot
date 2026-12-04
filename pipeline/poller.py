"""The scheduled polling job: fetch, filter, cluster, summarize, deliver."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from datetime import timedelta

import httpx

from config import parse_iso, source_sections, utcnow, utcnow_iso
from pipeline.cluster import cves_from_cluster, find_match
from pipeline.delivery import deliver_new, edit_story, update_after_duplicate
from pipeline.extract import extract_cves, fetch_article_text, first_sentences, normalize_url
from pipeline.rank import EXPLOITED_RE, score_cluster
from sources.base import USER_AGENT, FeedItem, clean_text
from sources.cisa import fetch_kev_catalog, kev_cve_map, kev_items
from sources.google_news import fetch_google_news, strip_publisher_suffix
from sources.nvd import NVDClient, NVDError, nvd_items
from sources.rss import fetch_rss
from sources.vendors import detect_severity, vendor_items

log = logging.getLogger(__name__)

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


async def poll_once(app) -> None:
    lock = app.bot_data.setdefault("poll_lock", asyncio.Lock())
    if lock.locked():
        log.warning("Poll already running; skipping this cycle")
        return
    async with lock:
        settings = app.bot_data["settings"]
        repo = app.bot_data["repo"]
        config = app.bot_data["config"]
        sources_cfg, vendor_cfg = source_sections(config)

        counts = {"new": 0, "updated": 0, "baseline": 0, "errors": 0}
        async with httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
            timeout=httpx.Timeout(30, connect=10),
        ) as client:
            nvd = NVDClient(client, os.environ.get("NVD_API_KEY") or None)

            kev_entries: list[dict] = []
            kev_ok = False
            kev_cfg = sources_cfg.get("cisa_kev", {})
            if kev_cfg.get("url"):
                try:
                    kev_entries = await fetch_kev_catalog(client, kev_cfg["url"])
                    kev_ok = True
                except Exception as exc:
                    log.warning("KEV catalog fetch failed: %s", exc)
                    if settings.source_enabled("cisa_kev"):
                        repo.record_source_error("cisa_kev", str(exc))
            kev_map = kev_cve_map(kev_entries)

            for source_id, cfg in sources_cfg.items():
                if source_id in {"cisa_kev", "nvd"}:
                    continue
                if not settings.source_enabled(source_id) or not cfg.get("url"):
                    continue
                try:
                    counts_here = await _poll_rss_source(
                        app,
                        client,
                        source_id,
                        cfg["url"],
                        is_primary=bool(cfg.get("primary")),
                        nvd=nvd,
                        kev_map=kev_map,
                    )
                    _add_counts(counts, counts_here)
                except Exception as exc:
                    log.exception("Source %s failed", source_id)
                    repo.record_source_error(source_id, str(exc))
                    counts["errors"] += 1

            if settings.source_enabled("cisa_kev") and kev_ok:
                try:
                    counts_here = await _poll_kev(app, client, kev_entries, kev_map, nvd)
                    _add_counts(counts, counts_here)
                except Exception as exc:
                    log.exception("KEV source failed")
                    repo.record_source_error("cisa_kev", str(exc))
                    counts["errors"] += 1

            if settings.source_enabled("nvd"):
                try:
                    counts_here = await _poll_nvd(app, client, nvd, kev_map)
                    _add_counts(counts, counts_here)
                except Exception as exc:
                    log.warning("NVD source failed: %s", exc)
                    repo.record_source_error("nvd", str(exc))
                    counts["errors"] += 1

            if settings.source_enabled("vendors"):
                for vendor_key, feed_cfg in vendor_cfg.items():
                    if not feed_cfg.get("url"):
                        continue
                    state_key = f"vendor:{vendor_key}"
                    try:
                        counts_here = await _poll_rss_source(
                            app,
                            client,
                            state_key,
                            feed_cfg["url"],
                            is_primary=True,
                            nvd=nvd,
                            kev_map=kev_map,
                            display_name=feed_cfg.get("name", vendor_key),
                            vendor=True,
                        )
                        _add_counts(counts, counts_here)
                    except Exception as exc:
                        log.exception("Vendor feed %s failed", vendor_key)
                        repo.record_source_error(state_key, str(exc))
                        counts["errors"] += 1

            for keyword in settings.tracked_keywords:
                try:
                    counts_here = await _poll_google(app, client, keyword, nvd, kev_map)
                    _add_counts(counts, counts_here)
                except Exception as exc:
                    log.warning("Google News keyword %r failed: %s", keyword, exc)
                    repo.record_source_error(f"google:{keyword}", str(exc))
                    counts["errors"] += 1

            if kev_ok:
                await _reconcile_kev(app, kev_map)

            await _recover_incomplete(app, client, nvd, kev_map)

        log.info(
            "Poll finished: %s new, %s updated, %s baseline, %s source errors",
            counts["new"],
            counts["updated"],
            counts["baseline"],
            counts["errors"],
        )


def _add_counts(total: dict, extra: dict) -> None:
    for key in total:
        total[key] += int(extra.get(key, 0))


async def _poll_rss_source(
    app,
    client: httpx.AsyncClient,
    source_id: str,
    url: str,
    *,
    is_primary: bool,
    nvd: NVDClient,
    kev_map: dict,
    display_name: str | None = None,
    vendor: bool = False,
) -> dict:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    state = repo.get_source_state(source_id) or {}
    first_run = not state.get("last_checked")
    try:
        result = await fetch_rss(
            client,
            url,
            source_id,
            is_primary=is_primary,
            etag=state.get("last_etag"),
            modified=state.get("last_modified"),
        )
    except Exception as exc:
        log.warning("Feed %s failed: %s", source_id, exc)
        repo.record_source_error(source_id, str(exc))
        return {"errors": 1}

    if result.not_modified:
        repo.save_source_state(
            source_id,
            last_checked=utcnow_iso(),
            last_etag=state.get("last_etag"),
            last_modified=state.get("last_modified"),
            error_count=0,
            last_error=None,
        )
        return {}

    raw_items = result.items
    if first_run:
        _baseline_bulk(app, raw_items)
        counts = {"baseline": len(raw_items)}
    else:
        items = raw_items
        if display_name and vendor:
            items = vendor_items(source_id, display_name, items, settings.vendor_min_severity)
        if source_id.startswith("google:"):
            items = strip_publisher_suffix(items)
        items.sort(key=lambda item: item.published_at or "")
        counts = await _process_items(app, client, items, nvd, kev_map)

    repo.save_source_state(
        source_id,
        last_checked=utcnow_iso(),
        last_etag=result.etag or state.get("last_etag"),
        last_modified=result.modified or state.get("last_modified"),
        error_count=0,
        last_error=None,
    )
    return counts


async def _poll_google(app, client: httpx.AsyncClient, keyword: str, nvd: NVDClient, kev_map: dict) -> dict:
    repo = app.bot_data["repo"]
    source_id = f"google:{keyword}"
    state = repo.get_source_state(source_id) or {}
    first_run = not state.get("last_checked")
    result = await fetch_google_news(client, keyword, state.get("last_etag"), state.get("last_modified"))
    if result.not_modified:
        repo.save_source_state(
            source_id,
            last_checked=utcnow_iso(),
            last_etag=state.get("last_etag"),
            last_modified=state.get("last_modified"),
            error_count=0,
            last_error=None,
        )
        return {}
    if first_run:
        _baseline_bulk(app, result.items)
        counts = {"baseline": len(result.items)}
    else:
        items = strip_publisher_suffix(list(result.items))
        items.sort(key=lambda item: item.published_at or "")
        counts = await _process_items(app, client, items, nvd, kev_map)
    repo.save_source_state(
        source_id,
        last_checked=utcnow_iso(),
        last_etag=result.etag or state.get("last_etag"),
        last_modified=result.modified or state.get("last_modified"),
        error_count=0,
        last_error=None,
    )
    return counts


async def _poll_kev(app, client, entries: list[dict], kev_map: dict, nvd: NVDClient) -> dict:
    repo = app.bot_data["repo"]
    state = repo.get_source_state("cisa_kev") or {}
    first_run = not state.get("last_checked")
    all_items = kev_items(entries)
    max_date = max((str(entry.get("dateAdded") or "") for entry in entries), default="")
    if first_run:
        _baseline_bulk(app, all_items)
        repo.save_source_state(
            "cisa_kev",
            last_checked=utcnow_iso(),
            last_seen_id=max_date,
            error_count=0,
            last_error=None,
        )
        return {"baseline": len(all_items)}
    since = state.get("last_seen_id")
    items = kev_items(entries, since=since)
    items.sort(key=lambda item: item.published_at or "")
    counts = await _process_items(app, client, items, nvd, kev_map)
    repo.save_source_state(
        "cisa_kev",
        last_checked=utcnow_iso(),
        last_seen_id=max_date or since,
        error_count=0,
        last_error=None,
    )
    return counts


async def _poll_nvd(app, client, nvd: NVDClient, kev_map: dict) -> dict:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    state = repo.get_source_state("nvd") or {}
    first_run = not state.get("last_checked")
    until = utcnow()
    if first_run:
        since = until - timedelta(hours=2)
    else:
        previous = parse_iso(state.get("last_checked"))
        since = (previous or (until - timedelta(hours=2))) - timedelta(hours=1)
    since = max(since, until - timedelta(days=7))
    results = await nvd.recent(since, until)
    if first_run:
        rows = []
        for result in results:
            rows.append(
                (
                    "nvd",
                    result["url"],
                    f"{result['id']}: {(result.get('description') or 'NVD CVE')[:110]}",
                    result.get("description") or "",
                    result.get("published"),
                    None,
                )
            )
        repo.insert_articles_bulk(rows)
        counts = {"baseline": len(rows)}
    else:
        items = nvd_items(results, settings.nvd_min_cvss, settings.tracked_keywords)
        items.sort(key=lambda item: item.published_at or "")
        counts = await _process_items(app, client, items, nvd, kev_map)
    repo.save_source_state(
        "nvd",
        last_checked=until.isoformat(timespec="seconds"),
        error_count=0,
        last_error=None,
    )
    return counts


async def _process_items(app, client, items: list[FeedItem], nvd: NVDClient, kev_map: dict) -> dict:
    counts = {"new": 0, "updated": 0}
    for item in items:
        try:
            result = await _process_item(app, client, item, nvd, kev_map)
            if result == "new":
                counts["new"] += 1
            elif result == "updated":
                counts["updated"] += 1
        except Exception:
            log.exception("Failed to process %s", item.url)
    return counts


async def _process_item(app, client, item: FeedItem, nvd: NVDClient, kev_map: dict) -> str | None:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    url = normalize_url(item.url)
    title = clean_text(item.title, 500)
    description = clean_text(item.description, 12000)
    if not url or not title or repo.article_exists(url):
        return None

    cves = set(extract_cves(f"{title} {description}"))
    cves.update(str(cve).upper() for cve in item.extra.get("cves", []))
    cves = sorted(cves)

    match = find_match(repo, title, cves, settings.clustering())
    cluster_id = match["cluster_id"]
    if cluster_id is None and match["borderline_id"] and settings.clustering().get("use_llm_for_borderline"):
        borderline = repo.get_cluster(match["borderline_id"])
        if borderline and await app.bot_data["llm"].same_incident(title, borderline.get("headline") or ""):
            cluster_id = borderline["id"]

    is_new = cluster_id is None
    is_exploited = bool(set(cves) & set(kev_map)) or bool(EXPLOITED_RE.search(f"{title} {description}"))
    if is_new:
        cluster_id = repo.create_cluster(
            headline=title,
            cves=cves,
            is_primary=item.is_primary,
            is_exploited=is_exploited,
        )

    article_id = repo.insert_article(
        source=item.source,
        url=url,
        title=title,
        description=description,
        published_at=item.published_at,
        cluster_id=cluster_id,
    )
    if article_id is None:
        if is_new:
            repo.delete_empty_cluster(cluster_id)
        return None

    if is_new:
        await _finalize_cluster(app, client, cluster_id, nvd, kev_map, article_id=article_id)
        return "new"

    cluster = repo.get_cluster(cluster_id)
    if cluster and not cluster.get("summary_json"):
        await _finalize_cluster(app, client, cluster_id, nvd, kev_map, article_id=article_id)
        return "new"
    await _merge_article(app, client, cluster_id, article_id, item, cves, nvd, kev_map)
    return "updated"


async def _finalize_cluster(
    app,
    client,
    cluster_id: int,
    nvd: NVDClient,
    kev_map: dict,
    article_id: int | None = None,
) -> None:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    articles = repo.articles_for_cluster(cluster_id)
    if not articles:
        repo.delete_empty_cluster(cluster_id)
        return
    anchor = next((article for article in articles if article["id"] == article_id), articles[-1])
    all_text = await _material_for_articles(app, client, articles)
    if not all_text:
        all_text = anchor.get("description") or anchor.get("title") or ""

    cluster = repo.get_cluster(cluster_id) or {}
    cves = set(cves_from_cluster(cluster))
    cves.update(extract_cves(all_text))
    cves.update(extract_cves(" ".join(article.get("title") or "" for article in articles)))
    cves = sorted(cves)

    nvd_info = await _enrich_cves(nvd, cves)
    kev_entry = next((kev_map[cve] for cve in cves if cve in kev_map), None)

    summary = await app.bot_data["llm"].summarize(anchor.get("title") or "", all_text)
    if summary is None:
        summary = _fallback_summary(anchor, all_text, cves, nvd_info, kev_entry)
    else:
        summary["summary_source"] = "llm"
        summary["cves"] = sorted(set(summary.get("cves", [])) | set(cves))
        _merge_nvd(summary, nvd_info)
        _apply_kev(summary, kev_entry)

    cves = sorted(set(cves) | set(summary.get("cves", [])))
    summary["cves"] = cves
    is_kev = bool(set(cves) & set(kev_map))
    if is_kev:
        summary["is_kev"] = True
        if summary.get("category") not in {"exploited", "advisory"}:
            summary["category"] = "exploited"
        if SEVERITY_RANK.get(summary.get("severity"), 0) < SEVERITY_RANK["high"]:
            summary["severity"] = "high"
    severity = _raise_severity(summary.get("severity"), _max_nvd_severity(nvd_info))
    if anchor.get("source", "").startswith("vendor:") or anchor.get("source") in {"nvd", "cisa_kev"}:
        severity = _raise_severity(severity, detect_severity(f"{anchor.get('title', '')} {all_text}"))
    summary["severity"] = severity
    is_exploited = bool(
        is_kev
        or cluster.get("is_exploited")
        or summary.get("category") == "exploited"
        or EXPLOITED_RE.search(all_text)
    )
    source_count = repo.article_source_count(cluster_id)
    headline = summary.get("headline") or anchor.get("title") or "Security story"

    repo.update_cluster(
        cluster_id,
        headline=headline,
        summary_json=summary,
        severity=severity,
        category=summary.get("category") or "other",
        cves=cves,
        is_kev=is_kev,
        is_primary=bool(cluster.get("is_primary")),
        is_exploited=is_exploited,
        source_count=source_count,
    )
    _refresh_score(repo, cluster_id, settings.tracked_keywords)
    await deliver_new(app, cluster_id)


async def _merge_article(app, client, cluster_id: int, article_id: int, item: FeedItem, cves: list[str], nvd, kev_map) -> None:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    cluster = repo.get_cluster(cluster_id) or {}
    extracted = await _material_for_articles(
        app, client, [{"id": article_id, "url": item.url, "source": item.source}]
    )
    cves = sorted(set(cves) | set(extract_cves(extracted)))
    known_cves = cves_from_cluster(cluster)
    new_cves = sorted(set(cves) - known_cves)
    nvd_info = await _enrich_cves(nvd, new_cves)
    summary = _summary_dict(cluster)
    _merge_nvd(summary, nvd_info)

    all_cves = sorted(known_cves | set(cves))
    kev_entry = next((kev_map[cve] for cve in all_cves if cve in kev_map), None)
    if kev_entry:
        _apply_kev(summary, kev_entry)
    is_kev = bool(set(all_cves) & set(kev_map))
    if is_kev:
        summary["is_kev"] = True
    is_exploited = bool(
        cluster.get("is_exploited")
        or is_kev
        or EXPLOITED_RE.search(f"{item.title} {item.description}")
    )
    severity = _raise_severity(summary.get("severity"), cluster.get("severity"))
    if item.source.startswith("vendor:") or item.source in {"nvd", "cisa_kev"}:
        severity = _raise_severity(severity, detect_severity(f"{item.title} {item.description}"))
    if is_kev:
        severity = _raise_severity(severity, "high")
    severity = _raise_severity(severity, _max_nvd_severity(nvd_info))
    summary["severity"] = severity or summary.get("severity") or "info"
    summary["cves"] = all_cves

    repo.update_cluster(
        cluster_id,
        summary_json=summary,
        severity=severity or cluster.get("severity"),
        cves=all_cves,
        is_kev=is_kev,
        is_primary=bool(cluster.get("is_primary") or item.is_primary),
        is_exploited=is_exploited,
        source_count=repo.article_source_count(cluster_id),
    )
    _refresh_score(repo, cluster_id, settings.tracked_keywords)
    await update_after_duplicate(app, cluster_id)


async def _material_for_articles(app, client, articles: list[dict]) -> str:
    repo = app.bot_data["repo"]
    texts = []
    for article in articles:
        if article.get("full_text"):
            texts.append(article["full_text"])
            continue
        source = article.get("source", "")
        if source in {"nvd", "cisa_kev"} or source.startswith("google:"):
            texts.append(article.get("description") or "")
            continue
        text = await fetch_article_text(client, article.get("url") or "")
        if text:
            repo.set_article_text(article["id"], text[:120000])
            texts.append(text)
        else:
            texts.append(article.get("description") or "")
    return "\n\n".join(text for text in texts if text)


async def _enrich_cves(nvd: NVDClient, cves: list[str]) -> dict[str, dict]:
    info: dict[str, dict] = {}
    for cve in cves[:5]:  # shortcut: five enrichments per story; raise if digests need wider CVE detail
        try:
            result = await nvd.lookup(cve)
        except NVDError as exc:
            log.warning("NVD lookup %s failed: %s", cve, exc)
            break
        except Exception as exc:
            log.debug("NVD lookup %s failed: %s", cve, exc)
            continue
        if result:
            info[cve] = result
    return info


def _merge_nvd(summary: dict, info: dict[str, dict]) -> None:
    if not info:
        return
    cvss = summary.get("cvss")
    if not isinstance(cvss, dict):
        cvss = {}
    products = list(summary.get("products") or [])
    for cve, data in info.items():
        if data.get("cvss") is not None:
            cvss[cve] = data["cvss"]
        if data.get("severity"):
            summary["nvd_severity"] = _raise_severity(summary.get("nvd_severity"), data["severity"])
        for product in data.get("products", []):
            if product not in products:
                products.append(product)
    summary["cvss"] = cvss
    if products:
        summary["products"] = products[:8]
        if _not_stated(summary.get("who_is_affected")):
            summary["who_is_affected"] = ", ".join(products[:3])


def _apply_kev(summary: dict, entry: dict | None) -> None:
    if not entry:
        return
    summary["is_kev"] = True
    if _not_stated(summary.get("recommended_action")) and entry.get("requiredAction"):
        summary["recommended_action"] = str(entry["requiredAction"])
    if _not_stated(summary.get("who_is_affected")):
        product = " ".join(
            part for part in (entry.get("vendorProject"), entry.get("product")) if part
        )
        if product:
            summary["who_is_affected"] = product


def _not_stated(value) -> bool:
    return str(value or "").strip().lower() in {"", "not stated", "not specified", "unknown", "n/a", "none"}


def _fallback_summary(anchor: dict, material: str, cves: list[str], nvd_info: dict, kev_entry: dict | None) -> dict:
    severity = _max_nvd_severity(nvd_info)
    source = anchor.get("source", "")
    if kev_entry:
        severity = _raise_severity(severity, "high")
    if source.startswith("vendor:") or source in {"nvd", "cisa_kev"}:
        severity = _raise_severity(severity, detect_severity(f"{anchor.get('title', '')} {material}"))
    summary = {
        "headline": anchor.get("title") or "Security story",
        "what_happened": first_sentences(material or anchor.get("description") or "", 3),
        "who_is_affected": "not stated",
        "recommended_action": "not stated",
        "severity": severity or "info",
        "category": "other",
        "cves": cves,
        "summary_source": "snippet",
        "snippet": True,
    }
    if kev_entry:
        summary["category"] = "exploited"
        _apply_kev(summary, kev_entry)
    elif source.startswith("vendor:"):
        summary["category"] = "advisory"
        summary["recommended_action"] = "Apply the vendor update"
    elif source == "nvd" or source == "cisa_alerts":
        summary["category"] = "advisory"
    _merge_nvd(summary, nvd_info)
    return summary


def _summary_dict(cluster: dict) -> dict:
    raw = cluster.get("summary_json")
    if isinstance(raw, dict):
        return dict(raw)
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return dict(value) if isinstance(value, dict) else {}


def _max_nvd_severity(info: dict[str, dict]) -> str | None:
    current = None
    for data in info.values():
        severity = data.get("severity")
        current = _raise_severity(current, severity)
    return current


def _raise_severity(current: str | None, candidate: str | None) -> str | None:
    if not candidate:
        return current
    if not current:
        return str(candidate).lower()
    if SEVERITY_RANK.get(str(candidate).lower(), -1) > SEVERITY_RANK.get(str(current).lower(), -1):
        return str(candidate).lower()
    return str(current).lower()


def _baseline_bulk(app, items: list[FeedItem]) -> None:
    repo = app.bot_data["repo"]
    rows = []
    for item in items:
        url = normalize_url(item.url)
        title = clean_text(item.title, 500)
        if not url or not title:
            continue
        rows.append(
            (
                item.source,
                url,
                title,
                clean_text(item.description, 12000),
                item.published_at,
                None,
            )
        )
    repo.insert_articles_bulk(rows)


def _refresh_score(repo, cluster_id: int, keywords: list[str]) -> None:
    cluster = repo.get_cluster(cluster_id)
    if not cluster:
        return
    articles = repo.articles_for_cluster(cluster_id)
    repo.update_cluster(cluster_id, score=score_cluster(cluster, articles, keywords))


async def _reconcile_kev(app, kev_map: dict) -> None:
    if not kev_map:
        return
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    since = (utcnow() - timedelta(hours=48)).isoformat(timespec="seconds")
    for cluster in repo.recent_clusters(since, include_sent=True):
        if cluster.get("is_kev"):
            continue
        if not (cves_from_cluster(cluster) & set(kev_map)):
            continue
        repo.update_cluster(cluster["id"], is_kev=1, is_exploited=1)
        _refresh_score(repo, cluster["id"], settings.tracked_keywords)
        if settings.mode == "alert" and cluster.get("telegram_message_id"):
            await edit_story(app, cluster["id"])


async def _recover_incomplete(app, client, nvd, kev_map) -> None:
    repo = app.bot_data["repo"]
    for cluster in repo.incomplete_clusters():
        try:
            await _finalize_cluster(app, client, cluster["id"], nvd, kev_map)
        except Exception:
            log.exception("Could not recover cluster %s", cluster["id"])
