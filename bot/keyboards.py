"""Inline keyboards for stories, sources, and saved stories."""

from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def story_keyboard(cluster_id: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[
            InlineKeyboardButton("🔖 Save", callback_data=f"save:{cluster_id}"),
            InlineKeyboardButton("💬 Ask", callback_data=f"ask:{cluster_id}"),
            InlineKeyboardButton("🔗 Links", callback_data=f"links:{cluster_id}"),
        ]]
    )


def backlog_keyboard() -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [[
            InlineKeyboardButton("Send backlog", callback_data="backlog:send"),
            InlineKeyboardButton("Discard", callback_data="backlog:discard"),
        ]]
    )


def sources_keyboard(sources: list[tuple[str, str, bool]]) -> InlineKeyboardMarkup:
    rows = []
    row = []
    for source_id, name, enabled in sources:
        row.append(
            InlineKeyboardButton(
                f"{'✅' if enabled else '❌'} {name}",
                callback_data=f"src:{source_id}",
            )
        )
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    return InlineKeyboardMarkup(rows)


def saved_keyboard(bookmarks: list[dict]) -> InlineKeyboardMarkup:
    rows = []
    for item in bookmarks[:20]:
        cluster_id = item["cluster_id"]
        rows.append(
            [
                InlineKeyboardButton("Open", callback_data=f"open:{cluster_id}"),
                InlineKeyboardButton(
                    "Mark read" if item.get("status") == "unread" else "Mark unread",
                    callback_data=f"read:{cluster_id}",
                ),
                InlineKeyboardButton("Remove", callback_data=f"del:{cluster_id}"),
            ]
        )
    return InlineKeyboardMarkup(rows) if rows else None
