"""Telegram notifications for findings and finished scans."""
from __future__ import annotations

import html
import logging
from urllib.parse import urlsplit

import httpx

from .config import LOGS
from .database import db

# HTTP request logs contain Telegram URLs with the bot token.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

SEV_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}
SEV_ICON = {"Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "🟦", "Informational": "⬜"}
SEV_LABEL = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Informational": "Info"}
MAX_LIVE_PER_SCAN = 15
_sent: dict[int, int] = {}


def esc(value, limit: int = 300) -> str:
    text = "" if value is None else str(value)
    if len(text) > limit:
        text = text[: max(0, limit - 1)] + "…"
    return html.escape(text, quote=True)


def severity_text(sev) -> str:
    key = sev if sev in SEV_ICON else "Informational"
    return f"{SEV_ICON[key]} {esc(SEV_LABEL[key])}"


def score_text(scan: dict | None) -> str:
    if not scan or scan.get("score") is None or not scan.get("grade"):
        return "—"
    return f"<b>{esc(scan['score'])}/100 · {esc(scan['grade'], 10)}</b>"


def progress_bar(value) -> str:
    try:
        pct = max(0, min(100, int(value or 0)))
    except (TypeError, ValueError):
        pct = 0
    filled = pct // 10
    return "▰" * filled + "▱" * (10 - filled) + f" {pct}%"


def severity_counts(counts: dict | None) -> str:
    counts = counts or {}
    lines = []
    for sev in SEV_ICON:
        try:
            n = int(counts.get(sev, 0) or 0)
        except (TypeError, ValueError):
            n = 0
        lines.append(f"{severity_text(sev)}: <b>{n}</b>")
    return "   ".join(lines[:3]) + "\n" + "   ".join(lines[3:])


def public_url() -> str:
    try:
        perm = LOGS.parent / "data" / "permanent_url.txt"
        src = perm if perm.exists() and perm.read_text(encoding="utf-8").strip() else LOGS / "public_url.txt"
        url = src.read_text(encoding="utf-8").strip().rstrip("/")
        p = urlsplit(url)
        if p.scheme in ("http", "https") and p.netloc and not p.username and not p.password:
            return url
    except (OSError, ValueError):
        pass
    return ""


def report_button(scan_id: int) -> list[dict]:
    base = public_url()
    if not base:
        return []
    return [{"text": "Открыть отчёт", "url": f"{base}/#report={int(scan_id)}"}]


def _report_markup(scan_id: int) -> dict:
    button = report_button(scan_id)
    return {"inline_keyboard": [button] if button else []}


async def tg_config() -> dict:
    raw = await db.get_settings_map(["tg_enabled", "tg_token", "tg_chat_id", "tg_min_sev", "tg_on_done", "tg_muted"])
    return {
        "enabled": raw.get("tg_enabled", "0") == "1",
        "token": raw.get("tg_token", "") or "",
        "chat_id": raw.get("tg_chat_id", "") or "",
        "min_sev": raw.get("tg_min_sev", "High") or "High",
        "on_done": raw.get("tg_on_done", "1") == "1",
        "muted": raw.get("tg_muted", "0") == "1",
    }


async def tg_send(token: str, chat_id: str, text: str, reply_markup: dict | None = None) -> tuple[bool, str]:
    if not token or not chat_id:
        return False, "Нет токена или chat_id"
    try:
        payload = {"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                   "disable_web_page_preview": True}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(f"https://api.telegram.org/bot{token}/sendMessage", json=payload)
        data = r.json()
        if data.get("ok"):
            return True, ""
        return False, str(data.get("description") or r.status_code).replace(token, "[скрыто]")
    except Exception as e:  # network etc.
        return False, str(e).replace(token, "[скрыто]") or type(e).__name__


async def tg_detect_chat(token: str) -> tuple[str, str]:
    from .telegram_bot import bot
    return await bot.detect_chat(token)


async def notify_finding(scan_id: int, target: str, f: dict) -> None:
    cfg = await tg_config()
    if not cfg["enabled"] or cfg.get("muted"):
        return
    sev = f.get("severity") or "Informational"
    if SEV_ORDER.get(sev, 0) < SEV_ORDER.get(cfg["min_sev"], 3):
        return
    n = _sent.get(scan_id, 0)
    if n >= MAX_LIVE_PER_SCAN:
        return
    _sent[scan_id] = n + 1
    scan = await db.get_scan(scan_id)
    text = (
        f"<b>{severity_text(sev)} · Новая находка</b>\n\n"
        f"<b>{esc(f.get('title'), 400)}</b>\n\n"
        f"🔎 Скан #{esc(scan_id)}\n"
        f"🎯 {esc(f.get('url') or target, 500)}\n"
        f"🛠 {esc(f.get('tool'), 80)}\n"
        f"🛡 Оценка: {score_text(scan)}"
    )
    markup = _report_markup(scan_id)
    base = public_url()
    if base:
        finding_id = f.get("id")
        if not finding_id:
            for saved in await db.get_findings(scan_id):
                if (saved.get("title") == f.get("title")
                        and saved.get("url", "") == f.get("url", "")
                        and saved.get("tool", "") == f.get("tool", "")):
                    finding_id = saved["id"]
                    break
        url = f"{base}/#fix={int(finding_id)}" if finding_id else f"{base}/#report={int(scan_id)}"
        markup["inline_keyboard"].append([{"text": "Как исправить", "url": url}])
    await tg_send(cfg["token"], cfg["chat_id"], text, markup)


async def notify_done(scan_id: int, target: str, mode: str, duration: int, by_sev: dict, status: str = "done") -> None:
    _sent.pop(scan_id, None)
    cfg = await tg_config()
    if not cfg["enabled"] or cfg.get("muted") or not cfg["on_done"]:
        return
    scan = await db.get_scan(scan_id) or {}
    diff_line = ''
    if status == 'done':
        try:
            from .scan_diff import diff_with_previous, telegram_diff_line
            diff = await diff_with_previous(scan_id)
            if diff:
                diff_line = (
                    chr(10) + chr(10) + '📊 <b>Сравнение с #' + esc(diff['before']['id']) + '</b>'
                    + chr(10) + esc(telegram_diff_line(diff))
                )
        except Exception:
            logging.getLogger('uvicorn.error').exception('Не удалось сравнить сканирования для Telegram')
    head = "✅ <b>Сканирование завершено</b>" if status == "done" else "⛔ <b>Сканирование отменено</b>" if status == "canceled" else "⚠️ <b>Ошибка сканирования</b>"
    modes = {"basic": "Базовый", "advanced": "Расширенный", "deep": "Глубокий"}
    try:
        seconds = max(0, int(duration))
        duration_text = f"{seconds // 60} мин {seconds % 60} с"
    except (TypeError, ValueError):
        duration_text = "—"
    progress = 100 if status == "done" else scan.get("progress", 0)
    text = (
        f"{head} · #{esc(scan_id)}\n\n"
        f"🎯 {esc(target, 500)}\n"
        f"⚙️ {esc(modes.get(mode, mode), 40)} · ⏱ {duration_text}\n"
        f"{progress_bar(progress)}\n\n"
        f"🛡 Оценка: {score_text(scan)}\n\n"
        f"<b>Находки</b>\n{severity_counts(by_sev)}"
    )
    text += diff_line
    await tg_send(cfg["token"], cfg["chat_id"], text, _report_markup(scan_id))
