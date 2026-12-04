"""Config file defaults, runtime overrides, and small time helpers."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

log = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_TZ = "Africa/Accra"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_iso() -> str:
    return utcnow().isoformat(timespec="seconds")


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%d", "%a, %d %b %Y %H:%M:%S %z"):
            try:
                dt = datetime.strptime(value, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def load_config(path: str | Path | None = None) -> dict:
    config_path = Path(path) if path else BASE_DIR / "config.yaml"
    with config_path.open("r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh) or {}

    if not isinstance(config, dict):
        raise ValueError("config.yaml must contain a mapping")
    if "sources" not in config or not isinstance(config["sources"], dict):
        raise ValueError("config.yaml is missing the sources mapping")

    config["_base_dir"] = str(BASE_DIR)
    config["database"] = str(_resolve_path(config.get("database", "cyberbot.db")))
    config["log_file"] = str(_resolve_path(config.get("log_file", "logs/cyberbot.log")))
    return config


def _resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else BASE_DIR / path


def source_sections(config: dict) -> tuple[dict, dict]:
    """Return (regular source configs, vendor feed configs)."""
    sources = dict(config.get("sources", {}))
    vendors = sources.pop("vendors", None) or {}
    feeds = dict(vendors.get("feeds", {})) if isinstance(vendors, dict) else {}
    return sources, feeds


def source_labels(config: dict) -> dict[str, str]:
    labels: dict[str, str] = {}
    sources, feeds = source_sections(config)
    for key, value in sources.items():
        labels[key] = (value or {}).get("name", key)
    for key, value in feeds.items():
        labels[f"vendor:{key}"] = (value or {}).get("name", key)
    return labels


class Settings:
    """YAML defaults with SQLite overrides. Single-owner, single-process."""

    def __init__(self, config: dict, repo):
        self.config = config
        self.repo = repo
        self.overrides: dict = repo.all_settings()
        self.labels = source_labels(config)

    def get(self, key: str, default=None):
        return self.overrides.get(key, default)

    def set(self, key: str, value) -> None:
        self.repo.set_setting(key, value)
        self.overrides[key] = value

    @property
    def mode(self) -> str:
        return self.get("mode", self.config.get("mode", "alert"))

    @property
    def schedule(self) -> list[str]:
        value = self.get("schedule", self.config.get("schedule", ["07:00"]))
        return [str(x) for x in value] if isinstance(value, list) else ["07:00"]

    @property
    def timezone_name(self) -> str:
        return self.get("timezone", self.config.get("timezone", DEFAULT_TZ))

    @property
    def timezone(self) -> ZoneInfo:
        try:
            return ZoneInfo(self.timezone_name)
        except ZoneInfoNotFoundError:
            log.warning("Unknown timezone %r; using %s", self.timezone_name, DEFAULT_TZ)
            return ZoneInfo(DEFAULT_TZ)

    @property
    def tracked_keywords(self) -> list[str]:
        value = self.get("tracked_keywords", self.config.get("tracked_keywords", []))
        return [str(x).strip() for x in value if str(x).strip()] if isinstance(value, list) else []

    @property
    def enabled_sources(self) -> dict[str, bool]:
        stored = self.get("enabled_sources", {})
        return stored if isinstance(stored, dict) else {}

    def source_enabled(self, source_id: str) -> bool:
        if source_id in self.enabled_sources:
            return bool(self.enabled_sources[source_id])
        cfg = self.config.get("sources", {}).get(source_id, {})
        return bool(cfg.get("enabled", True))

    @property
    def nvd_min_cvss(self) -> float:
        default = self.config.get("sources", {}).get("nvd", {}).get("min_cvss", 9.0)
        value = self.get("nvd_min_cvss", default)
        try:
            return float(value)
        except (TypeError, ValueError):
            return float(default)

    @property
    def vendor_min_severity(self) -> str:
        default = self.config.get("sources", {}).get("vendors", {}).get("min_severity", "high")
        return str(self.get("vendor_min_severity", default)).lower()

    @property
    def override_critical(self) -> bool:
        return bool(self.get("quiet_override_critical", self.config.get("quiet_override_critical", False)))

    @property
    def owner_chat_id(self) -> int | None:
        value = self.get("owner_chat_id")
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def label(self, source_id: str) -> str:
        if source_id.startswith("google:"):
            return f"Google News ({source_id.split(':', 1)[1]})"
        return self.labels.get(source_id, source_id)

    def poll_interval_minutes(self) -> int:
        try:
            return max(1, int(self.config.get("poll_interval_minutes", 10)))
        except (TypeError, ValueError):
            return 10

    def clustering(self) -> dict:
        return self.config.get("clustering", {}) or {}

    def dump_public(self) -> dict:
        return dict(self.overrides)
