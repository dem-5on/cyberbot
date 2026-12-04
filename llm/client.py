"""OpenRouter client with ordered model fallback and request pacing."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re

import httpx

from llm.prompts import (
    QA_SYSTEM,
    SUMMARY_SYSTEM,
    borderline_prompt,
    cve_prompt,
    qa_prompt,
    summary_prompt,
)

log = logging.getLogger(__name__)

VALID_SEVERITY = {"critical", "high", "medium", "low", "info"}
VALID_CATEGORY = {"exploited", "advisory", "breach", "threat_actor", "research", "other"}
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)


def parse_json_object(content: str | None) -> dict | None:
    if not content:
        return None
    text = _FENCE_RE.sub("", content.strip()).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        value = json.loads(text[start : end + 1])
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def normalize_summary(value: dict | None) -> dict | None:
    if not isinstance(value, dict):
        return None
    required = ("headline", "what_happened", "who_is_affected", "recommended_action", "severity", "category")
    if any(not isinstance(value.get(key), str) or not value[key].strip() for key in required):
        return None
    severity = value["severity"].strip().lower()
    category = value["category"].strip().lower().replace(" ", "_").replace("-", "_")
    if severity not in VALID_SEVERITY or category not in VALID_CATEGORY:
        return None
    cves = value.get("cves") or []
    if not isinstance(cves, list):
        cves = []
    cves = sorted({str(cve).upper() for cve in cves if _CVE_RE.match(str(cve).strip())})
    return {
        "headline": value["headline"].strip()[:200],
        "what_happened": value["what_happened"].strip()[:1200],
        "who_is_affected": value["who_is_affected"].strip()[:500],
        "recommended_action": value["recommended_action"].strip()[:500],
        "severity": severity,
        "category": category,
        "cves": cves,
    }


def configured_models(llm: dict) -> list[str]:
    """Comma-separated OPENROUTER_MODELS wins over llm.models in config.yaml."""
    env_models = [part.strip() for part in os.environ.get("OPENROUTER_MODELS", "").split(",")]
    env_models = [model for model in env_models if model]
    if env_models:
        return env_models
    return [str(model).strip() for model in llm.get("models", []) if str(model).strip()]


class LLMClient:
    def __init__(self, config: dict, api_key: str | None):
        self.api_key = api_key
        llm = config.get("llm", {}) or {}
        self.base_url = str(llm.get("base_url", "https://openrouter.ai/api/v1")).rstrip("/")
        self.models = configured_models(llm)
        self.max_article_chars = int(llm.get("max_article_chars", 12000))
        self.rpm = max(1, int(llm.get("requests_per_minute", 10)))
        self.http = httpx.AsyncClient(
            base_url=self.base_url,
            timeout=90,
            headers={
                "Authorization": f"Bearer {api_key or ''}",
                "Content-Type": "application/json",
                "HTTP-Referer": "https://localhost/cyberbot",
                "X-Title": "cyberbot",
            },
        )
        self._lock = asyncio.Lock()
        self._next_at = 0.0

    async def close(self) -> None:
        await self.http.aclose()

    async def _post(self, payload: dict) -> httpx.Response:
        async with self._lock:
            loop = asyncio.get_running_loop()
            wait = self._next_at - loop.time()
            if wait > 0:
                await asyncio.sleep(wait)
            self._next_at = loop.time() + 60.0 / self.rpm
            return await self.http.post("/chat/completions", json=payload)

    async def _complete(self, messages: list[dict], max_tokens: int = 900, temperature: float = 0.2) -> str | None:
        if not self.api_key or not self.models:
            log.warning("LLM disabled: missing OPENROUTER_API_KEY or model list")
            return None

        for model in self.models:
            for attempt in range(2):
                payload = {
                    "model": model,
                    "messages": messages,
                    "temperature": temperature,
                    "max_tokens": max_tokens,
                }
                try:
                    response = await self._post(payload)
                except httpx.HTTPError as exc:
                    log.warning("LLM model %s request failed: %s", model, exc)
                    break
                if response.status_code == 429:
                    delay = 2 * (2**attempt)
                    log.warning("LLM model %s rate-limited; retrying in %ss", model, delay)
                    await asyncio.sleep(delay)
                    continue
                if response.status_code >= 500:
                    log.warning("LLM model %s returned %s", model, response.status_code)
                    break
                if response.status_code != 200:
                    log.warning("LLM model %s returned %s: %s", model, response.status_code, response.text[:200])
                    break
                try:
                    message = response.json()["choices"][0]["message"]
                    content = message.get("content")
                except (KeyError, IndexError, TypeError, ValueError) as exc:
                    log.warning("LLM model %s returned malformed payload: %s", model, exc)
                    break
                if isinstance(content, list):
                    content = "".join(part.get("text", "") for part in content if isinstance(part, dict))
                if isinstance(content, str) and content.strip():
                    return content.strip()
                log.warning("LLM model %s returned empty content", model)
                break
        log.warning("All LLM models failed")
        return None

    async def summarize(self, title: str, text: str) -> dict | None:
        messages = [
            {"role": "system", "content": SUMMARY_SYSTEM},
            {"role": "user", "content": summary_prompt(title, text, self.max_article_chars)},
        ]
        for _ in range(2):
            content = await self._complete(messages, max_tokens=1200, temperature=0.2)
            if not content:
                return None
            summary = normalize_summary(parse_json_object(content))
            if summary:
                return summary
            log.warning("LLM returned invalid summary JSON; retrying once")
        return None

    async def answer(self, summary: dict, articles: list[dict], history: list[dict], question: str) -> str | None:
        messages = [
            {"role": "system", "content": QA_SYSTEM},
            {
                "role": "user",
                "content": qa_prompt(summary, articles, history, question, self.max_article_chars),
            },
        ]
        return await self._complete(messages, max_tokens=800, temperature=0.2)

    async def same_incident(self, title_a: str, title_b: str) -> bool:
        content = await self._complete(
            [{"role": "user", "content": borderline_prompt(title_a, title_b)}],
            max_tokens=5,
            temperature=0,
        )
        return bool(content and content.strip().lower().startswith("yes"))

    async def explain_cve(self, cve: dict) -> str | None:
        return await self._complete(
            [{"role": "user", "content": cve_prompt(cve)}],
            max_tokens=700,
            temperature=0.2,
        )
