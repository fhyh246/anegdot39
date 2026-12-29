"""Local model catalogue and the persisted model choice for the AI chat and verdicts."""
from __future__ import annotations

import logging
from typing import Optional

import httpx

from .database import db

log = logging.getLogger("uvicorn.error")

OLLAMA = "http://127.0.0.1:11434"
VOICE_MODEL = "qwen2.5:7b"  # phone voice assistant
SETTING_MODEL = "ai_model"
LEGACY_SETTING_MODEL = "ai_verdict_model"

# Only models from this list that are actually installed are offered.
CATALOG: dict[str, dict] = {
    "qwen2.5:7b": {"title": "Qwen2.5 7B", "hint": "7B — быстрее", "think": None},
    "qwen3:8b": {"title": "Qwen3 8B", "hint": "8B — отвечает точно, но медленнее 7B (~1 мин)", "think": False},
    "qwen2.5:14b": {"title": "Qwen2.5 14B", "hint": "14B — точнее, медленнее, ~9 ГБ", "think": None},
    "qwen3:14b": {"title": "Qwen3 14B", "hint": "14B — точно, но очень медленно (~1,5–2 мин), ~9 ГБ", "think": False},
}
DEFAULT_MODEL = "qwen2.5:7b"


def _client(timeout=3):
    return httpx.AsyncClient(timeout=timeout, trust_env=False)


async def installed() -> Optional[list[dict]]:
    try:
        async with _client() as c:
            r = await c.get(OLLAMA + "/api/tags")
            r.raise_for_status()
            return r.json().get("models", [])
    except (httpx.HTTPError, ValueError):
        return None


async def loaded() -> list[str]:
    try:
        async with _client() as c:
            r = await c.get(OLLAMA + "/api/ps")
            r.raise_for_status()
            return [m.get("name") or m.get("model") for m in r.json().get("models", [])]
    except (httpx.HTTPError, ValueError):
        return []


async def choices() -> list[dict]:
    tags = await installed()
    names = {(m.get("name") or m.get("model")): m for m in (tags or [])}
    out = []
    for name, meta in CATALOG.items():
        if tags is not None and name not in names:
            continue
        size = names.get(name, {}).get("size")
        out.append({
            "id": name,
            "title": meta["title"],
            "hint": meta["hint"],
            "size_gb": round(size / 1e9, 1) if size else None,
        })
    return out


async def selected() -> str:
    raw = await db.get_settings_map([SETTING_MODEL, LEGACY_SETTING_MODEL])
    model = raw.get(SETTING_MODEL) or raw.get(LEGACY_SETTING_MODEL) or DEFAULT_MODEL
    if model not in CATALOG:
        model = DEFAULT_MODEL
    tags = await installed()
    if tags is not None:
        names = {(m.get("name") or m.get("model")) for m in tags}
        if model not in names:
            model = VOICE_MODEL if VOICE_MODEL in names else model
    return model


async def choose(model: str) -> None:
    await db.set_setting(SETTING_MODEL, model)


def think_flag(model: str):
    return CATALOG.get(model, {}).get("think")


async def restore_voice_model(used: str) -> None:
    """After a non-voice model answered, unload it and load qwen2.5:7b back.

    Only one model fits comfortably in memory (OLLAMA_MAX_LOADED_MODELS=1), and the
    phone voice assistant expects qwen2.5:7b to be ready.
    """
    if used == VOICE_MODEL:
        return
    try:
        async with _client(httpx.Timeout(120, connect=3)) as c:
            await c.post(OLLAMA + "/api/generate", json={"model": used, "keep_alive": 0})
            tags = await installed() or []
            if VOICE_MODEL in {(m.get("name") or m.get("model")) for m in tags}:
                await c.post(OLLAMA + "/api/generate", json={"model": VOICE_MODEL, "keep_alive": "30m"})
    except (httpx.HTTPError, TimeoutError):
        log.warning("ИИ: не удалось вернуть модель %s в память", VOICE_MODEL)
