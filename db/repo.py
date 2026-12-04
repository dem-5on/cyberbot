"""SQLite data access. Short-lived connections, WAL mode, no ORM."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from config import utcnow_iso

CLUSTER_FIELDS = {
    "headline",
    "summary_json",
    "severity",
    "category",
    "cves",
    "is_kev",
    "is_primary",
    "is_exploited",
    "source_count",
    "score",
    "status",
    "telegram_message_id",
}

STATE_FIELDS = {
    "last_etag",
    "last_modified",
    "last_checked",
    "last_seen_id",
    "last_error",
    "error_count",
}


def _decode(value):
    if value is None:
        return None
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return value


class Repo:
    def __init__(self, path: str | Path):
        self.path = str(path)

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init(self) -> None:
        schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
        with self._conn() as conn:
            conn.executescript(schema)

    # settings ---------------------------------------------------------

    def all_settings(self) -> dict:
        with self._conn() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
        return {row["key"]: _decode(row["value"]) for row in rows}

    def get_setting(self, key: str, default=None):
        with self._conn() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return _decode(row["value"]) if row else default

    def set_setting(self, key: str, value) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO settings(key, value) VALUES(?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )

    # articles ---------------------------------------------------------

    def article_exists(self, url: str) -> bool:
        with self._conn() as conn:
            row = conn.execute("SELECT 1 FROM articles WHERE url = ?", (url,)).fetchone()
        return row is not None

    def insert_article(
        self,
        source: str,
        url: str,
        title: str,
        description: str | None,
        published_at: str | None,
        cluster_id: int | None = None,
        full_text: str | None = None,
    ) -> int | None:
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO articles"
                "(source, url, title, full_text, description, published_at, fetched_at, cluster_id) "
                "VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (source, url, title, full_text, description, published_at, utcnow_iso(), cluster_id),
            )
            return cur.lastrowid if cur.rowcount else None

    def insert_articles_bulk(self, rows: list[tuple]) -> None:
        """rows: (source, url, title, description, published_at, cluster_id)."""
        now = utcnow_iso()
        with self._conn() as conn:
            conn.executemany(
                "INSERT OR IGNORE INTO articles"
                "(source, url, title, description, published_at, fetched_at, cluster_id) "
                "VALUES(?, ?, ?, ?, ?, ?, ?)",
                [(source, url, title, desc, published, now, cid) for source, url, title, desc, published, cid in rows],
            )

    def set_article_text(self, article_id: int, text: str) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE articles SET full_text = ? WHERE id = ?", (text, article_id))

    def articles_for_cluster(self, cluster_id: int) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM articles WHERE cluster_id = ? ORDER BY published_at, id",
                (cluster_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def article_source_count(self, cluster_id: int) -> int:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT COUNT(DISTINCT source) AS n FROM articles WHERE cluster_id = ?",
                (cluster_id,),
            ).fetchone()
        return int(row["n"]) if row else 0

    # clusters ---------------------------------------------------------

    def create_cluster(
        self,
        headline: str,
        cves: list[str],
        is_primary: bool = False,
        is_exploited: bool = False,
    ) -> int:
        now = utcnow_iso()
        with self._conn() as conn:
            cur = conn.execute(
                "INSERT INTO clusters"
                "(headline, summary_json, severity, category, cves, is_kev, is_primary, "
                " is_exploited, source_count, score, status, created_at, updated_at) "
                "VALUES(?, NULL, NULL, NULL, ?, 0, ?, ?, 1, 0, 'pending', ?, ?)",
                (headline, json.dumps(cves), int(is_primary), int(is_exploited), now, now),
            )
            return int(cur.lastrowid)

    def get_cluster(self, cluster_id: int) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM clusters WHERE id = ?", (cluster_id,)).fetchone()
        return dict(row) if row else None

    def update_cluster(self, cluster_id: int, **fields) -> None:
        unknown = set(fields) - CLUSTER_FIELDS
        if unknown:
            raise ValueError(f"Unknown cluster fields: {sorted(unknown)}")
        if not fields:
            return
        values = []
        for key, value in fields.items():
            if key in {"cves"} and not isinstance(value, str):
                value = json.dumps(value)
            elif key in {"summary_json"} and value is not None and not isinstance(value, str):
                value = json.dumps(value)
            values.append((key, value))
        assignments = ", ".join(f"{key} = ?" for key, _ in values)
        with self._conn() as conn:
            conn.execute(
                f"UPDATE clusters SET {assignments}, updated_at = ? WHERE id = ?",
                [value for _, value in values] + [utcnow_iso(), cluster_id],
            )

    def delete_empty_cluster(self, cluster_id: int) -> None:
        with self._conn() as conn:
            conn.execute(
                "DELETE FROM clusters WHERE id = ? AND NOT EXISTS "
                "(SELECT 1 FROM articles WHERE cluster_id = ?)",
                (cluster_id, cluster_id),
            )

    def recent_clusters(self, since: str, include_sent: bool) -> list[dict]:
        sql = "SELECT * FROM clusters WHERE created_at >= ?"
        params: list = [since]
        if not include_sent:
            sql += " AND status = 'pending'"
        sql += " ORDER BY updated_at DESC"
        with self._conn() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def cluster_titles(self, cluster_id: int) -> list[str]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT title FROM articles WHERE cluster_id = ? ORDER BY id",
                (cluster_id,),
            ).fetchall()
        return [row["title"] for row in rows]

    def pending_clusters(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM clusters WHERE status = 'pending' "
                "ORDER BY score DESC, created_at ASC"
            ).fetchall()
        return [dict(row) for row in rows]

    def pending_count(self) -> int:
        with self._conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM clusters WHERE status = 'pending'").fetchone()
        return int(row["n"])

    def set_cluster_message(self, cluster_id: int, message_id: int) -> None:
        self.update_cluster(cluster_id, telegram_message_id=message_id)

    def mark_cluster_sent(self, cluster_id: int) -> None:
        self.update_cluster(cluster_id, status="sent")

    def cluster_by_message_id(self, message_id: int) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM clusters WHERE telegram_message_id = ? "
                "ORDER BY updated_at DESC LIMIT 1",
                (message_id,),
            ).fetchone()
        return dict(row) if row else None

    def incomplete_clusters(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM clusters WHERE summary_json IS NULL "
                "AND status = 'pending' ORDER BY created_at ASC LIMIT 5"
            ).fetchall()
        return [dict(row) for row in rows]

    # bookmarks --------------------------------------------------------

    def save_bookmark(self, cluster_id: int) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO bookmarks(cluster_id, status, saved_at) VALUES(?, 'unread', ?) "
                "ON CONFLICT(cluster_id) DO UPDATE SET status = 'unread'",
                (cluster_id, utcnow_iso()),
            )

    def bookmarks(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT b.cluster_id, b.status, b.saved_at, c.headline "
                "FROM bookmarks b LEFT JOIN clusters c ON c.id = b.cluster_id "
                "ORDER BY b.saved_at DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def set_bookmark_status(self, cluster_id: int, status: str) -> None:
        with self._conn() as conn:
            conn.execute("UPDATE bookmarks SET status = ? WHERE cluster_id = ?", (status, cluster_id))

    def remove_bookmark(self, cluster_id: int) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM bookmarks WHERE cluster_id = ?", (cluster_id,))

    # Q&A --------------------------------------------------------------

    def add_qa(self, cluster_id: int, role: str, content: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO qa_history(cluster_id, role, content, created_at) VALUES(?, ?, ?, ?)",
                (cluster_id, role, content, utcnow_iso()),
            )

    def recent_qa(self, cluster_id: int, limit: int = 6) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT role, content FROM qa_history WHERE cluster_id = ? "
                "ORDER BY id DESC LIMIT ?",
                (cluster_id, limit),
            ).fetchall()
        return [dict(row) for row in reversed(rows)]

    # source state -----------------------------------------------------

    def get_source_state(self, source: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM source_state WHERE source = ?", (source,)).fetchone()
        return dict(row) if row else None

    def save_source_state(self, source: str, **fields) -> None:
        fields = {key: value for key, value in fields.items() if key in STATE_FIELDS}
        fields.setdefault("last_checked", utcnow_iso())
        columns = ["source", *fields.keys()]
        placeholders = ", ".join("?" for _ in columns)
        updates = ", ".join(f"{key} = excluded.{key}" for key in fields)
        with self._conn() as conn:
            conn.execute(
                f"INSERT INTO source_state({', '.join(columns)}) VALUES({placeholders}) "
                f"ON CONFLICT(source) DO UPDATE SET {updates}",
                [source, *fields.values()],
            )

    def record_source_error(self, source: str, message: str) -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO source_state(source, error_count, last_error) VALUES(?, 1, ?) "
                "ON CONFLICT(source) DO UPDATE SET "
                "error_count = source_state.error_count + 1, last_error = excluded.last_error",
                (source, message[:500]),
            )

    def source_errors(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT source, error_count, last_error FROM source_state "
                "WHERE error_count > 0 ORDER BY error_count DESC"
            ).fetchall()
        return [dict(row) for row in rows]
