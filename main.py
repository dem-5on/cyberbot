"""Entry point: one process running Telegram polling and the scheduler."""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from dotenv import load_dotenv
from telegram import BotCommand, Update
from telegram.ext import Application

from bot.handlers import register_handlers
from config import BASE_DIR, Settings, load_config
from db.repo import Repo
from llm.client import LLMClient
from pipeline.delivery import send_digest
from pipeline.poller import poll_once

log = logging.getLogger("cyberbot")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def setup_logging(config: dict) -> None:
    level = getattr(logging, str(config.get("log_level", "INFO")).upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    root.addHandler(console)

    log_path = Path(config["log_file"])
    log_path.parent.mkdir(parents=True, exist_ok=True)
    rotating = logging.handlers.RotatingFileHandler(
        log_path, maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    rotating.setFormatter(JsonFormatter())
    root.addHandler(rotating)

    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def reschedule_digests(app: Application) -> None:
    scheduler: AsyncIOScheduler = app.bot_data["scheduler"]
    settings: Settings = app.bot_data["settings"]
    for job in scheduler.get_jobs():
        if job.id.startswith("digest-"):
            job.remove()
    timezone = settings.timezone
    for index, value in enumerate(settings.schedule):
        try:
            hour, minute = (int(part) for part in value.split(":", 1))
        except (TypeError, ValueError):
            log.error("Invalid digest time %r; skipping", value)
            continue
        try:
            scheduler.add_job(
                send_digest,
                CronTrigger(hour=hour, minute=minute, timezone=timezone),
                args=[app],
                id=f"digest-{index}",
                replace_existing=True,
                max_instances=1,
                coalesce=True,
                misfire_grace_time=3600,
            )
        except (TypeError, ValueError) as exc:
            log.error("Invalid digest time %r: %s", value, exc)


async def post_init(app: Application) -> None:
    config = app.bot_data["config"]
    settings: Settings = app.bot_data["settings"]
    llm = LLMClient(config, os.environ.get("OPENROUTER_API_KEY") or None)
    app.bot_data["llm"] = llm
    app.bot_data["reschedule_digests"] = reschedule_digests

    scheduler = AsyncIOScheduler(timezone=settings.timezone)
    app.bot_data["scheduler"] = scheduler
    now = datetime.now(settings.timezone)
    scheduler.add_job(
        poll_once,
        "interval",
        minutes=settings.poll_interval_minutes(),
        args=[app],
        id="poll",
        next_run_time=now + timedelta(seconds=10),
        max_instances=1,
        coalesce=True,
        misfire_grace_time=120,
    )
    reschedule_digests(app)
    scheduler.start()

    try:
        await app.bot.set_my_commands(
            [
                BotCommand("start", "register this chat as owner"),
                BotCommand("status", "mode, queue, sources and errors"),
                BotCommand("alert", "instant summaries"),
                BotCommand("mute", "digest only"),
                BotCommand("schedule", "set digest time"),
                BotCommand("digest", "send the queue now"),
                BotCommand("saved", "bookmarks"),
                BotCommand("cve", "look up a CVE"),
                BotCommand("track", "tracked keywords"),
                BotCommand("sources", "toggle sources"),
                BotCommand("filter", "NVD and vendor filters"),
                BotCommand("timezone", "set time zone"),
                BotCommand("override", "critical items break Mute"),
                BotCommand("help", "command reference"),
            ]
        )
    except Exception as exc:
        log.warning("Could not set Telegram command list: %s", exc)

    owner = settings.owner_chat_id
    log.info(
        "cyberbot started: mode=%s schedule=%s tz=%s owner=%s",
        settings.mode,
        settings.schedule,
        settings.timezone_name,
        owner if owner else "not registered",
    )


async def post_stop(app: Application) -> None:
    scheduler = app.bot_data.get("scheduler")
    if scheduler:
        scheduler.shutdown(wait=False)
    llm = app.bot_data.get("llm")
    if llm:
        await llm.close()
    log.info("cyberbot stopped")


def main() -> None:
    load_dotenv(BASE_DIR / ".env")
    config = load_config()
    setup_logging(config)

    token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
    if not token:
        log.error("TELEGRAM_BOT_TOKEN is missing. Copy .env.example to .env and fill it in.")
        sys.exit(1)
    if not os.environ.get("OPENROUTER_API_KEY"):
        log.warning("OPENROUTER_API_KEY is missing; summaries will use feed snippets")

    Path(config["database"]).parent.mkdir(parents=True, exist_ok=True)
    repo = Repo(config["database"])
    repo.init()
    settings = Settings(config, repo)
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
    if chat_id:
        try:
            settings.set("owner_chat_id", int(chat_id))
        except ValueError:
            log.error("TELEGRAM_CHAT_ID must be a number")
            sys.exit(1)

    app = (
        Application.builder()
        .token(token)
        .post_init(post_init)
        .post_stop(post_stop)
        .build()
    )
    app.bot_data.update(
        {
            "config": config,
            "repo": repo,
            "settings": settings,
        }
    )
    register_handlers(app)
    log.info("Starting Telegram long polling")
    app.run_polling(allowed_updates=Update.ALL_TYPES, drop_pending_updates=True)


if __name__ == "__main__":
    main()
