"""Alert delivery, edits, Mute queue, and digests."""

from __future__ import annotations

import asyncio
import logging

from telegram.error import BadRequest, Forbidden, RetryAfter, TelegramError

from bot.keyboards import story_keyboard
from bot.messages import (
    SECTION_ORDER,
    digest_header,
    section_for,
    story_text,
    truncate,
)
from config import utcnow_iso

log = logging.getLogger(__name__)


async def send_text(app, text: str, reply_markup=None):
    settings = app.bot_data["settings"]
    owner = settings.owner_chat_id
    if owner is None:
        log.warning("Cannot send Telegram message: owner chat ID is not registered")
        return None
    try:
        return await app.bot.send_message(
            chat_id=owner,
            text=truncate(text, 4000),
            reply_markup=reply_markup,
            disable_web_page_preview=True,
        )
    except RetryAfter as exc:
        await asyncio.sleep(float(exc.retry_after) + 0.5)
        try:
            return await app.bot.send_message(
                chat_id=owner,
                text=truncate(text, 4000),
                reply_markup=reply_markup,
                disable_web_page_preview=True,
            )
        except TelegramError as retry_exc:
            log.error("Telegram send failed after retry: %s", retry_exc)
    except (Forbidden, BadRequest, TelegramError) as exc:
        log.error("Telegram send failed: %s", exc)
    return None


def _story_payload(app, cluster: dict) -> tuple[str, object]:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    articles = repo.articles_for_cluster(cluster["id"])
    return story_text(cluster, articles, settings), story_keyboard(cluster["id"])


async def send_story(app, cluster_id: int, mark_sent: bool = True) -> bool:
    repo = app.bot_data["repo"]
    cluster = repo.get_cluster(cluster_id)
    if not cluster:
        return False
    text, keyboard = _story_payload(app, cluster)
    message = await send_text(app, text, reply_markup=keyboard)
    if not message:
        return False
    repo.set_cluster_message(cluster_id, message.message_id)
    if mark_sent:
        repo.mark_cluster_sent(cluster_id)
    return True


async def edit_story(app, cluster_id: int) -> bool:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    owner = settings.owner_chat_id
    cluster = repo.get_cluster(cluster_id)
    if not cluster or owner is None:
        return False
    if not cluster.get("telegram_message_id"):
        return await send_story(app, cluster_id)
    text, keyboard = _story_payload(app, cluster)
    try:
        await app.bot.edit_message_text(
            chat_id=owner,
            message_id=cluster["telegram_message_id"],
            text=truncate(text, 4000),
            reply_markup=keyboard,
            disable_web_page_preview=True,
        )
        return True
    except BadRequest as exc:
        if "not modified" not in str(exc).lower():
            log.warning("Could not edit story %s: %s", cluster_id, exc)
    except TelegramError as exc:
        log.warning("Could not edit story %s: %s", cluster_id, exc)
    return False


def _is_severe(cluster: dict) -> bool:
    return bool(cluster.get("is_kev")) or (cluster.get("severity") or "").lower() == "critical"


async def deliver_new(app, cluster_id: int) -> None:
    repo = app.bot_data["repo"]
    settings = app.bot_data["settings"]
    cluster = repo.get_cluster(cluster_id)
    if not cluster:
        return
    if settings.mode == "mute":
        if settings.override_critical and _is_severe(cluster):
            await send_story(app, cluster_id)
        return
    if cluster.get("telegram_message_id"):
        await edit_story(app, cluster_id)
    else:
        await send_story(app, cluster_id)


async def update_after_duplicate(app, cluster_id: int) -> None:
    if app.bot_data["settings"].mode == "alert":
        await edit_story(app, cluster_id)


async def send_digest(app, force: bool = False) -> None:
    lock = app.bot_data.setdefault("delivery_lock", asyncio.Lock())
    async with lock:
        repo = app.bot_data["repo"]
        settings = app.bot_data["settings"]
        pending = repo.pending_clusters()
        if not pending:
            if force:
                await send_text(app, "🗞 No new stories in the queue.")
            return
        header = digest_header(
            len(pending),
            settings.timezone,
            settings.get("last_digest_at"),
        )
        if not await send_text(app, header):
            return

        grouped: dict[str, list[dict]] = {key: [] for key, _ in SECTION_ORDER}
        for cluster in pending:
            grouped[section_for(cluster)].append(cluster)

        sent = 0
        total = 0
        for section_key, label in SECTION_ORDER:
            items = grouped.get(section_key) or []
            if not items:
                continue
            total += len(items)
            if not await send_text(app, label):
                continue
            for cluster in items:
                if await send_story(app, cluster["id"]):
                    sent += 1
                await asyncio.sleep(0.5)
        settings.set("last_digest_at", utcnow_iso())
        await send_text(app, f"📋 Digest complete: {sent} of {total} stories sent.")


async def send_backlog(app) -> None:
    repo = app.bot_data["repo"]
    pending = repo.pending_clusters()
    if not pending:
        await send_text(app, "No pending stories.")
        return
    await send_text(app, f"📬 Sending {len(pending)} stories from the Mute queue.")
    sent = 0
    for cluster in pending:
        if await send_story(app, cluster["id"]):
            sent += 1
        await asyncio.sleep(0.5)
    await send_text(app, f"📋 Backlog complete: {sent} of {len(pending)} stories sent.")


async def discard_backlog(app) -> int:
    repo = app.bot_data["repo"]
    pending = repo.pending_clusters()
    for cluster in pending:
        repo.mark_cluster_sent(cluster["id"])
    return len(pending)
