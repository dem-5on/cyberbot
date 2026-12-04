"""Telegram commands, button callbacks, bookmarks, and story Q&A."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from functools import wraps
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import httpx
from telegram import Update
from telegram.constants import ChatAction
from telegram.error import BadRequest
from telegram.ext import ContextTypes

from bot.keyboards import backlog_keyboard, saved_keyboard, sources_keyboard, story_keyboard
from bot.messages import (
    ask_text,
    links_text,
    saved_text,
    story_text,
    summary_of,
    truncate,
)
from config import parse_iso, source_sections
from pipeline.delivery import discard_backlog, send_backlog, send_digest
from sources.base import USER_AGENT
from sources.nvd import NVDClient, NVDError

log = logging.getLogger(__name__)

HELP = """Commands

/alert — instant summaries
/mute — daily digest only
/schedule 07:00[, 18:00] — digest time(s)
/timezone Africa/Accra — set time zone
/status — mode, queue, sources, errors
/digest — send the current queue now
/saved — bookmarks
/cve CVE-2026-12345 — look up an NVD record
/track add|remove|list <keyword> — tracked topics
/sources — toggle sources
/filter nvd 7.0|off — NVD push threshold
/filter vendors high|all — vendor severity filter
/override on|off — let critical items break through Mute
/help — this reference

Plain text is a question about the last story you opened or asked about.
Reply to a story message to ask about that story."""


def _settings(context):
    return context.application.bot_data["settings"]


def _repo(context):
    return context.application.bot_data["repo"]


async def _keep_typing(context: ContextTypes.DEFAULT_TYPE, chat_id: int, stop: asyncio.Event) -> None:
    """Re-send the typing chat action until stop is set, so the user sees the bot is active."""
    bot = context.application.bot
    while not stop.is_set():
        try:
            await bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
        except Exception:
            log.debug("typing chat action failed", exc_info=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=4.0)
        except asyncio.TimeoutError:
            pass


async def _run_with_typing(context: ContextTypes.DEFAULT_TYPE, chat_id: int, coro) -> object:
    """Run coro while showing typing, then stop the typing task cleanly."""
    stop = asyncio.Event()
    task = asyncio.create_task(_keep_typing(context, chat_id, stop))
    try:
        return await coro
    finally:
        stop.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


def _is_owner(update: Update, context) -> bool:
    settings = _settings(context)
    owner = settings.owner_chat_id
    if owner is None or update.effective_chat is None:
        return False
    return update.effective_chat.id == owner


def owner_only(func):
    @wraps(func)
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not _is_owner(update, context):
            return
        return await func(update, context)

    return wrapper


async def _reply_long(message, text: str) -> None:
    text = text or "not stated"
    if len(text) <= 4000:
        await message.reply_text(text)
        return
    for index in range(0, len(text), 4000):
        await message.reply_text(text[index : index + 4000])


def parse_schedule(args: list[str]) -> list[str] | None:
    raw = " ".join(args).replace(",", " ")
    parts = [part for part in raw.split() if part]
    if not parts:
        return None
    times = set()
    for part in parts:
        match = re.fullmatch(r"(\d{1,2}):(\d{2})", part)
        if not match:
            return None
        hour, minute = int(match.group(1)), int(match.group(2))
        if hour > 23 or minute > 59:
            return None
        times.add(f"{hour:02d}:{minute:02d}")
    return sorted(times)


async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    chat_id = update.effective_chat.id
    owner = settings.owner_chat_id
    if owner is None:
        settings.set("owner_chat_id", chat_id)
        await update.message.reply_text(
            "Registered this chat as the bot owner. Only this chat can use the bot.\n\n" + HELP
        )
    elif owner == chat_id:
        await update.message.reply_text("Bot is already registered to this chat.\n\n" + HELP)


@owner_only
async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await update.message.reply_text(HELP)


@owner_only
async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    repo = _repo(context)
    config = context.application.bot_data["config"]
    sources = _source_options(settings, config)
    enabled = [name for _, name, on in sources if on]
    errors = repo.source_errors()
    pending = repo.pending_count()
    last = parse_iso(settings.get("last_digest_at"))
    last_text = last.astimezone(settings.timezone).strftime("%d %b %H:%M") if last else "never"

    lines = [
        f"Mode: {settings.mode.upper()}",
        f"Schedule: {', '.join(settings.schedule)} ({settings.timezone_name})",
        f"Queue: {pending} pending",
        f"Last digest: {last_text}",
        f"Tracked keywords: {', '.join(settings.tracked_keywords) or 'none'}",
        f"Enabled sources: {', '.join(enabled) if enabled else 'none'}",
    ]
    if errors:
        lines.append("")
        lines.append("Source errors:")
        for error in errors[:6]:
            name = settings.label(error["source"])
            detail = (error.get("last_error") or "").replace("\n", " ")[:90]
            lines.append(f"• {name}: {error['error_count']}x — {detail}")
    await update.message.reply_text(truncate("\n".join(lines), 4000))


@owner_only
async def cmd_alert(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    repo = _repo(context)
    settings.set("mode", "alert")
    pending = repo.pending_count()
    if pending:
        await update.message.reply_text(
            f"Alert mode is on. There are {pending} stories queued from Mute mode. "
            "Send them now or discard them?",
            reply_markup=backlog_keyboard(),
        )
    else:
        await update.message.reply_text("🔔 Alert mode on. New stories arrive immediately.")


@owner_only
async def cmd_mute(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    settings.set("mode", "mute")
    await update.message.reply_text(
        f"🔕 Mute mode on. Stories are queued for the digest at {', '.join(settings.schedule)} "
        f"({settings.timezone_name}). Use /digest to send the queue now."
    )


@owner_only
async def cmd_schedule(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    if not context.args:
        await update.message.reply_text(
            f"Digest times: {', '.join(settings.schedule)} ({settings.timezone_name})"
        )
        return
    schedule = parse_schedule(context.args)
    if not schedule:
        await update.message.reply_text("Use HH:MM, for example: /schedule 07:00, 18:00")
        return
    settings.set("schedule", schedule)
    context.application.bot_data["reschedule_digests"](context.application)
    await update.message.reply_text(
        f"Digest schedule set to {', '.join(schedule)} ({settings.timezone_name})."
    )


@owner_only
async def cmd_timezone(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    if not context.args:
        await update.message.reply_text(f"Time zone: {settings.timezone_name}")
        return
    name = " ".join(context.args).strip()
    try:
        ZoneInfo(name)
    except ZoneInfoNotFoundError:
        await update.message.reply_text(f"Unknown time zone: {name}")
        return
    settings.set("timezone", name)
    context.application.bot_data["reschedule_digests"](context.application)
    await update.message.reply_text(f"Time zone set to {name}.")


@owner_only
async def cmd_digest(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    await send_digest(context.application, force=True)


@owner_only
async def cmd_saved(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    repo = _repo(context)
    bookmarks = repo.bookmarks()
    await update.message.reply_text(
        saved_text(bookmarks),
        reply_markup=saved_keyboard(bookmarks),
    )


@owner_only
async def cmd_cve(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    if not context.args:
        await update.message.reply_text("Usage: /cve CVE-2026-12345")
        return
    cve_id = context.args[0].strip().upper()
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
        await update.message.reply_text("That does not look like a CVE ID.")
        return
    await update.message.reply_text(f"Looking up {cve_id}…")
    try:
        async with httpx.AsyncClient(
            headers={"User-Agent": USER_AGENT},
            follow_redirects=True,
            timeout=httpx.Timeout(60, connect=10),
        ) as client:
            nvd = NVDClient(client, os.environ.get("NVD_API_KEY") or None)
            data = await nvd.lookup(cve_id)
    except NVDError as exc:
        await update.message.reply_text(f"NVD lookup failed: {exc}")
        return
    except Exception as exc:
        log.warning("CVE lookup %s failed: %s", cve_id, exc)
        await update.message.reply_text(f"NVD lookup failed: {exc}")
        return
    if not data:
        await update.message.reply_text(f"No NVD record found for {cve_id}.")
        return

    explanation = await _run_with_typing(
        context,
        update.message.chat.id,
        context.application.bot_data["llm"].explain_cve(data),
    )
    lines = [
        cve_id,
        f"CVSS: {data.get('cvss') if data.get('cvss') is not None else 'not stated'} "
        f"({data.get('severity') or 'unknown'})",
        "",
        data.get("description") or "No description.",
    ]
    if data.get("products"):
        lines += ["", "Affected products: " + ", ".join(data["products"][:6])]
    if explanation:
        lines += ["", "In plain language:", explanation]
    lines += ["", f"NVD: {data.get('url')}"]
    await _reply_long(update.message, truncate("\n".join(lines), 8000))


@owner_only
async def cmd_track(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    args = context.args
    action = args[0].lower() if args else "list"
    keywords = settings.tracked_keywords
    if action == "list" or not args:
        await update.message.reply_text(
            "Tracked keywords: " + (", ".join(keywords) if keywords else "none")
        )
        return
    if action not in {"add", "remove"} or len(args) < 2:
        await update.message.reply_text("Usage: /track add|remove|list <keyword>")
        return
    keyword = " ".join(args[1:]).strip()[:100]
    if action == "add":
        if any(existing.lower() == keyword.lower() for existing in keywords):
            await update.message.reply_text(f"Already tracking {keyword}.")
            return
        keywords.append(keyword)
        settings.set("tracked_keywords", keywords)
        await update.message.reply_text(
            f"Tracking {keyword}. It boosts matching stories and adds a Google News search next poll."
        )
    else:
        remaining = [existing for existing in keywords if existing.lower() != keyword.lower()]
        if len(remaining) == len(keywords):
            await update.message.reply_text(f"Not tracking {keyword}.")
            return
        settings.set("tracked_keywords", remaining)
        await update.message.reply_text(f"Stopped tracking {keyword}.")


def _source_options(settings, config) -> list[tuple[str, str, bool]]:
    sources_cfg, _ = source_sections(config)
    entries = []
    for source_id, cfg in sources_cfg.items():
        entries.append((source_id, (cfg or {}).get("name", source_id), settings.source_enabled(source_id)))
    vendors = config.get("sources", {}).get("vendors")
    if isinstance(vendors, dict):
        entries.append(("vendors", vendors.get("name", "Vendor advisories"), settings.source_enabled("vendors")))
    return entries


@owner_only
async def cmd_sources(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    config = context.application.bot_data["config"]
    options = _source_options(settings, config)
    await update.message.reply_text(
        "Tap a source to enable or disable it. Changes apply next poll.",
        reply_markup=sources_keyboard(options),
    )


@owner_only
async def cmd_filter(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    if len(context.args) != 2:
        await update.message.reply_text(
            "Usage: /filter nvd <0-10|off> or /filter vendors <critical|high|medium|low|all>"
        )
        return
    source, value = context.args[0].lower(), context.args[1].lower()
    if source == "nvd":
        if value == "off":
            threshold = 0.0
        else:
            try:
                threshold = float(value)
            except ValueError:
                await update.message.reply_text("NVD threshold must be a number 0–10, or off.")
                return
            if not 0 <= threshold <= 10:
                await update.message.reply_text("NVD threshold must be between 0 and 10.")
                return
        settings.set("nvd_min_cvss", threshold)
        suffix = "all CVEs (threshold off)" if threshold == 0 else f"CVSS {threshold:g}+"
        await update.message.reply_text(f"NVD push filter: {suffix}.")
        return
    if source == "vendors":
        if value not in {"critical", "high", "medium", "low", "all"}:
            await update.message.reply_text("Vendor severity must be critical, high, medium, low, or all.")
            return
        settings.set("vendor_min_severity", value)
        label = "all severities" if value == "all" else f"{value} and above"
        await update.message.reply_text(f"Vendor advisory filter: {label}.")
        return
    await update.message.reply_text("Unknown filter. Use nvd or vendors.")


@owner_only
async def cmd_override(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    if not context.args:
        await update.message.reply_text(f"Critical override: {'on' if settings.override_critical else 'off'}")
        return
    value = context.args[0].lower()
    if value not in {"on", "off"}:
        await update.message.reply_text("Usage: /override on|off")
        return
    settings.set("quiet_override_critical", value == "on")
    await update.message.reply_text(f"Critical override {value}.")


@owner_only
async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    settings = _settings(context)
    repo = _repo(context)
    message = update.message
    if not message or not message.text:
        return
    cluster = None
    if message.reply_to_message:
        cluster = repo.cluster_by_message_id(message.reply_to_message.message_id)
    if cluster is None:
        cluster_id = settings.get("last_cluster_id")
        cluster = repo.get_cluster(int(cluster_id)) if cluster_id else None
    if cluster is None:
        await message.reply_text("Tap 💬 Ask on a story first, or reply to a story message.")
        return

    settings.set("last_cluster_id", cluster["id"])
    articles = repo.articles_for_cluster(cluster["id"])
    history = repo.recent_qa(cluster["id"], 6)

    chat_id = message.chat.id
    try:
        answer = await _run_with_typing(
            context,
            chat_id,
            context.application.bot_data["llm"].answer(
                summary_of(cluster), articles, history, message.text
            ),
        )
    except Exception as exc:
        log.warning("Q&A failed for cluster %s: %s", cluster["id"], exc)
        await message.reply_text("The AI model is unavailable right now. Try again later.")
        return

    if not answer:
        await message.reply_text("The AI model is unavailable right now. Try again later.")
        return
    repo.add_qa(cluster["id"], "user", message.text)
    repo.add_qa(cluster["id"], "assistant", answer)
    await _reply_long(message, answer)


@owner_only
async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    if query is None:
        return
    data = query.data or ""
    prefix, _, value = data.partition(":")
    settings = _settings(context)
    repo = _repo(context)

    if prefix == "save":
        cluster_id = int(value)
        repo.save_bookmark(cluster_id)
        settings.set("last_cluster_id", cluster_id)
        await query.answer("Saved 🔖")
        return

    if prefix == "ask":
        cluster_id = int(value)
        cluster = repo.get_cluster(cluster_id)
        if not cluster:
            await query.answer("Story not found.")
            return
        settings.set("last_cluster_id", cluster_id)
        await query.answer()
        await query.message.reply_text(ask_text(cluster))
        return

    if prefix == "links":
        cluster = repo.get_cluster(int(value))
        if not cluster:
            await query.answer("Story not found.")
            return
        articles = repo.articles_for_cluster(cluster["id"])
        settings.set("last_cluster_id", cluster["id"])
        await query.answer()
        await _reply_long(query.message, links_text(cluster, articles))
        return

    if prefix == "backlog":
        if value == "send":
            await query.answer()
            await query.edit_message_text("Sending the backlog…")
            await send_backlog(context.application)
        else:
            count = await discard_backlog(context.application)
            await query.answer()
            await query.edit_message_text(f"Discarded {count} queued stories.")
        return

    if prefix == "src":
        options = _source_options(settings, context.application.bot_data["config"])
        names = {source_id: name for source_id, name, _ in options}
        if value not in names:
            await query.answer("Unknown source.")
            return
        enabled = dict(settings.enabled_sources)
        enabled[value] = not settings.source_enabled(value)
        settings.set("enabled_sources", enabled)
        new_options = _source_options(settings, context.application.bot_data["config"])
        await query.answer(f"{names[value]}: {'on' if enabled[value] else 'off'}")
        try:
            await query.edit_message_reply_markup(reply_markup=sources_keyboard(new_options))
        except BadRequest:
            pass
        return

    if prefix == "open":
        cluster = repo.get_cluster(int(value))
        if not cluster:
            await query.answer("Story not found.")
            return
        articles = repo.articles_for_cluster(cluster["id"])
        settings.set("last_cluster_id", cluster["id"])
        await query.answer()
        await query.message.reply_text(
            story_text(cluster, articles, settings),
            reply_markup=story_keyboard(cluster["id"]),
            disable_web_page_preview=True,
        )
        return

    if prefix in {"read", "del"}:
        cluster_id = int(value)
        if prefix == "read":
            bookmarks = repo.bookmarks()
            current = next((item for item in bookmarks if item["cluster_id"] == cluster_id), None)
            if current:
                repo.set_bookmark_status(
                    cluster_id, "read" if current["status"] == "unread" else "unread"
                )
        else:
            repo.remove_bookmark(cluster_id)
        await query.answer()
        bookmarks = repo.bookmarks()
        try:
            await query.edit_message_text(
                saved_text(bookmarks),
                reply_markup=saved_keyboard(bookmarks),
            )
        except BadRequest:
            pass
        return

    await query.answer()


async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    error = context.error
    if error:
        log.error(
            "Telegram handler error: %s",
            error,
            exc_info=(type(error), error, error.__traceback__),
        )
    else:
        log.error("Telegram handler error with no exception")


def register_handlers(app) -> None:
    commands = {
        "start": cmd_start,
        "help": cmd_help,
        "status": cmd_status,
        "alert": cmd_alert,
        "mute": cmd_mute,
        "schedule": cmd_schedule,
        "timezone": cmd_timezone,
        "digest": cmd_digest,
        "saved": cmd_saved,
        "cve": cmd_cve,
        "track": cmd_track,
        "sources": cmd_sources,
        "filter": cmd_filter,
        "override": cmd_override,
    }
    from telegram.ext import CallbackQueryHandler, CommandHandler, MessageHandler, filters

    for name, handler in commands.items():
        app.add_handler(CommandHandler(name, handler))
    app.add_handler(CallbackQueryHandler(on_callback))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))
    app.add_error_handler(on_error)
