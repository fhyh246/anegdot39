"""Telegram notifications for findings and finished scans."""
from __future__ import annotations

import html
import httpx

from .database import db

SEV_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Informational": 0}
SEV_ICON = {"Critical": "🟥", "High": "🟧", "Medium": "🟨", "Low": "⬜", "Informational": "🟦"}
MAX_LIVE_PER_SCAN = 15
_sent: dict[int, int] = {}


async def tg_config() -> dict:
    raw = await db.get_settings_map(["tg_enabled", "tg_token", "tg_chat_id", "tg_min_sev", "tg_on_done"])
    return {
        "enabled": raw.get("tg_enabled", "0") == "1",
        "token": raw.get("tg_token", "") or "",
        "chat_id": raw.get("tg_chat_id", "") or "",
        "min_sev": raw.get("tg_min_sev", "High") or "High",
        "on_done": raw.get("tg_on_done", "1") == "1",
    }


async def tg_send(token: str, chat_id: str, text: str) -> tuple[bool, str]:
    if not token or not chat_id:
        return False, "Нет токена или chat_id"
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = await c.post(
                f"https://api.telegram.org/bot{token}/sendMessage",
                json={"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                      "disable_web_page_preview": True},
            )
        data = r.json()
        if data.get("ok"):
            return True, ""
        return False, str(data.get("description") or r.status_code)
    except Exception as e:  # network etc.
        return False, str(e)


async def tg_detect_chat(token: str) -> tuple[str, str]:
    """Return (chat_id, name) from the latest message sent to the bot."""
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.get(f"https://api.telegram.org/bot{token}/getUpdates")
    data = r.json()
    if not data.get("ok"):
        raise ValueError(data.get("description") or "Неверный токен")
    for upd in reversed(data.get("result") or []):
        msg = upd.get("message") or upd.get("channel_post") or {}
        chat = msg.get("chat") or {}
        if chat.get("id") is not None:
            name = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
            return str(chat["id"]), name
    raise ValueError("Нет сообщений боту — напишите ему /start и повторите")


async def notify_finding(scan_id: int, target: str, f: dict) -> None:
    cfg = await tg_config()
    if not cfg["enabled"]:
        return
    sev = f.get("severity") or "Informational"
    if SEV_ORDER.get(sev, 0) < SEV_ORDER.get(cfg["min_sev"], 3):
        return
    n = _sent.get(scan_id, 0)
    if n >= MAX_LIVE_PER_SCAN:
        return
    _sent[scan_id] = n + 1
    e = html.escape
    text = (
        f"{SEV_ICON.get(sev, '•')} <b>{e(sev)}</b> · скан #{scan_id}\n"
        f"<b>{e(str(f.get('title') or ''))[:200]}</b>\n"
        f"🎯 {e(target)}\n"
        + (f"🔗 {e(str(f.get('url')))[:300]}\n" if f.get("url") else "")
        + f"🛠 {e(str(f.get('tool') or ''))}"
    )
    if n + 1 == MAX_LIVE_PER_SCAN:
        text += "\n\n<i>Дальше по этому скану — только итог.</i>"
    await tg_send(cfg["token"], cfg["chat_id"], text)


async def notify_done(scan_id: int, target: str, mode: str, duration: int, by_sev: dict, status: str = "done") -> None:
    _sent.pop(scan_id, None)
    cfg = await tg_config()
    if not cfg["enabled"] or not cfg["on_done"]:
        return
    e = html.escape
    head = "✅ Скан завершён" if status == "done" else ("⛔ Скан отменён" if status == "canceled" else "⚠️ Скан с ошибкой")
    sev_line = "  ".join(f"{SEV_ICON[k]} {by_sev.get(k, 0)}" for k in ("Critical", "High", "Medium", "Low", "Informational"))
    score_line = ""
    if status == "done":
        from .database import db
        scan = await db.get_scan(scan_id)
        if scan and scan.get("score") is not None and scan.get("grade"):
            score_line = f"🛡 Оценка безопасности: <b>{int(scan['score'])}/100 · {e(str(scan['grade']))}</b>" + chr(10)
    text = (
        f"<b>{head}</b> · #{scan_id}\n🎯 {e(target)}\n"
        f"Режим: {e(mode)} · {duration // 60} мин {duration % 60} с\n{score_line}{sev_line}"
    )
    await tg_send(cfg["token"], cfg["chat_id"], text)
