from __future__ import annotations

import asyncio
import fcntl
import importlib.util
import subprocess
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
import hashlib
import json
import logging
import os
import re
from datetime import datetime
from zoneinfo import ZoneInfo

import httpx

from .database import db
from .notify import (
    SEV_ICON, SEV_ORDER, esc, progress_bar, public_url, report_button,
    score_text, severity_counts, severity_text, tg_config,
)

log = logging.getLogger("uvicorn.error")

COMMANDS = [
    {"command": "start", "description": "Главное меню"},
    {"command": "links", "description": "Актуальные ссылки на сканер и пульт"},
    {"command": "status", "description": "Состояние сервера и сканирований"},
    {"command": "last", "description": "Итоги последнего сканирования"},
    {"command": "scans", "description": "Последние пять сканирований"},
    {"command": "sites", "description": "Сайты и их оценки"},
    {"command": "monitor", "description": "Последние изменения на сайтах"},
    {"command": "help", "description": "Список команд"},
]
STATUS = {
    "queued": "В очереди", "running": "Идёт", "done": "Завершено",
    "error": "Ошибка", "canceled": "Отменено",
}
MODES = {"basic": "Базовый", "advanced": "Расширенный", "deep": "Глубокий"}


class TelegramError(Exception):
    def __init__(self, code: int = 0, description: str = "", retry_after: int = 0):
        self.code = code
        self.description = description
        self.retry_after = retry_after
        super().__init__(f"Telegram: {code or 'нет соединения'} {description}".strip())


async def api(token: str, method: str, payload: dict | None = None):
    try:
        async with httpx.AsyncClient(timeout=40 if method == "getUpdates" else 10) as client:
            r = await client.post(f"https://api.telegram.org/bot{token}/{method}", json=payload or {})
        try:
            data = r.json()
        except ValueError:
            raise TelegramError(r.status_code, "Некорректный ответ") from None
        if not isinstance(data, dict):
            raise TelegramError(r.status_code, "Некорректный ответ")
        if not data.get("ok") or r.status_code >= 400:
            code = data.get("error_code") or r.status_code
            desc = str(data.get("description") or "").replace(token, "[скрыто]")
            retry = (data.get("parameters") or {}).get("retry_after", 0)
            raise TelegramError(int(code), desc[:300], int(retry or 0))
        return data.get("result")
    except httpx.HTTPError:
        # Do not expose request URLs: they contain the bot token.
        raise TelegramError(0, "Ошибка сети") from None


async def query(sql: str, args=()) -> list[dict]:
    async with db._conn() as conn:
        await db._prepare(conn)
        cur = await conn.execute(sql, args)
        rows = [dict(r) for r in await cur.fetchall()]
        await cur.close()
        return rows


def fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:20]


def command_of(text) -> str:
    if not isinstance(text, str) or not text.strip():
        return ""
    word = text.strip().split()[0]
    if not word.startswith("/"):
        return ""
    return word[1:].split("@", 1)[0].lower()


def date_text(value) -> str:
    if not value:
        return "—"
    try:
        dt = datetime.fromisoformat(str(value))
        return esc(dt.astimezone(ZoneInfo("Europe/Kaliningrad")).strftime("%d.%m.%Y %H:%M") + " (UTC+2)")
    except (TypeError, ValueError):
        return esc(value, 40)


def back(target: str = "menu") -> list[dict]:
    return [{"text": "← Назад", "callback_data": f"bb:{target}"}]


def keyboard(*rows) -> dict:
    return {"inline_keyboard": [r for r in rows if r]}


def label(value, limit=50) -> str:
    # Telegram button labels are plain text, not HTML.
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


async def main_menu():
    cfg = await tg_config()
    muted = cfg["muted"]
    rows = [
        [{"text": "📊 Статус", "callback_data": "bb:status"},
         {"text": "🕐 Последний скан", "callback_data": "bb:last"}],
        [{"text": "📋 Сканы", "callback_data": "bb:scans"},
         {"text": "🌐 Сайты", "callback_data": "bb:sites"}],
        [{"text": "🔔 Слежка", "callback_data": "bb:monitor"}],
        [{"text": "🔔 Уведомления: выкл" if muted else "🔔 Уведомления: вкл",
          "callback_data": "bb:mute"}],
    ]
    url = public_url()
    if url:
        rows.append([{"text": "Открыть панель", "url": url}])
    text = (
        "<b>🛡 BLACKBOX SCANNER</b>\n\n"
        "Здравствуйте! Здесь можно следить за сервером и просматривать результаты сканирований.\n\n"
        f"🔔 Автоматические уведомления: <b>{'выключены' if muted else 'включены'}</b>\n\n"
        "Выберите раздел:"
    )
    return text, {"inline_keyboard": rows}


def memory_text() -> str:
    try:
        values = {}
        with open("/proc/meminfo", encoding="ascii") as f:
            for line in f:
                key, _, rest = line.partition(":")
                if key in ("MemTotal", "MemAvailable"):
                    values[key] = int(rest.split()[0]) // 1024
        total = values["MemTotal"]
        used = max(0, total - values["MemAvailable"])
        pct = int(used * 100 / total) if total else 0
        return f"💾 Память: {used} / {total} МБ\n{progress_bar(pct)}"
    except (OSError, KeyError, ValueError, IndexError):
        return "💾 Память: нет данных"


async def status_view():
    from .tasks import scan_manager
    rows = await query(
        "SELECT * FROM scans WHERE deleted_at IS NULL AND status IN ('running','queued') ORDER BY id"
    )
    running = [s for s in rows if s["status"] == "running"]
    queued = [s for s in rows if s["status"] == "queued"]
    try:
        load = ", ".join(f"{x:.2f}" for x in os.getloadavg())
    except OSError:
        load = "—"
    lines = [
        "<b>📊 Состояние сервера</b>",
        "",
        "🟢 Сервер работает",
        f"⚙️ Нагрузка CPU: {esc(load)}",
        memory_text(),
        "",
        f"<b>🔎 Выполняется: {len(running)}</b>",
    ]
    for s in running[:5]:
        lines += [
            "",
            f"<b>#{esc(s['id'])}</b> · {esc(s['target_url'], 180)}",
            progress_bar(s.get("progress")),
        ]
        if s.get("current_step"):
            lines.append(esc(s["current_step"], 120))
    if not running:
        lines.append("Нет активных сканирований")
    qsize = max(len(queued), scan_manager._queue.qsize())
    lines += ["", f"<b>⏳ В очереди: {len(queued) if queued else qsize}</b>"]
    for s in queued[:5]:
        lines.append(f"#{esc(s['id'])} · {esc(s['target_url'], 120)}")
    rows_kb = [[{"text": "🔄 Обновить", "callback_data": "bb:status"}], back()]
    return "\n".join(lines), {"inline_keyboard": rows_kb}


async def scan_view(scan_id: int, details: bool = False, parent: str = "menu"):
    scan = await db.get_scan(scan_id)
    if not scan or scan.get("deleted_at"):
        return "<b>📋 Сканирование</b>\n\nСканирование не найдено.", keyboard(back(parent))
    findings = await db.get_findings(scan_id)
    counts = {sev: 0 for sev in SEV_ICON}
    for f in findings:
        sev = f.get("severity")
        counts[sev if sev in counts else "Informational"] += 1
    try:
        summary = json.loads(scan.get("summary_json") or "{}")
        if not isinstance(summary, dict):
            summary = {}
    except (TypeError, ValueError):
        summary = {}
    status = scan.get("status")
    lines = [
        f"<b>📋 Сканирование #{esc(scan['id'])}</b>",
        "",
        f"🎯 {esc(scan['target_url'], 400)}",
        f"⚙️ {esc(MODES.get(scan.get('mode'), scan.get('mode')), 40)} · {esc(STATUS.get(status, status), 40)}",
        f"🕐 {date_text(scan.get('finished_at') or scan.get('started_at'))}",
    ]
    duration = summary.get("duration_seconds")
    if isinstance(duration, (int, float)):
        duration = max(0, int(duration))
        lines.append(f"⏱ {duration // 60} мин {duration % 60} с")
    lines += [
        progress_bar(100 if status == "done" else scan.get("progress")),
        "",
        f"🛡 Оценка: {score_text(scan)}",
        "",
        f"<b>Находки: {len(findings)}</b>",
        severity_counts(counts),
    ]
    if details:
        lines += ["", "<b>Главные находки</b>"]
        ordered = sorted(
            findings,
            key=lambda f: (
                f.get("status") in ("fixed", "false-positive", "resolved"),
                -SEV_ORDER.get(f.get("severity"), 0),
                f.get("id") or 0,
            ),
        )
        if not ordered:
            lines.append("Находок нет")
        for f in ordered[:5]:
            lines.append(f"{SEV_ICON.get(f.get('severity'), '⬜')} {esc(f.get('title'), 160)}")
    return "\n".join(lines), keyboard(report_button(scan["id"]), back(parent))


async def last_view():
    rows = await query("SELECT id FROM scans WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 1")
    if not rows:
        return "<b>🕐 Последний скан</b>\n\nСканирований пока нет.", keyboard(back())
    return await scan_view(rows[0]["id"])


async def scans_view():
    rows = await query("SELECT id,target_url,status,score,grade FROM scans WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 5")
    if not rows:
        return "<b>📋 Последние сканы</b>\n\nСканирований пока нет.", keyboard(back())
    lines = ["<b>📋 Последние сканы</b>", ""]
    buttons = []
    from .scoring import host_of
    for s in rows:
        score = score_text(s)
        lines.append(
            f"<b>#{esc(s['id'])}</b> · {esc(host_of(s['target_url']), 100)}\n"
            f"{esc(STATUS.get(s['status'], s['status']), 30)} · {score}"
        )
        lines.append("")
        buttons.append([{"text": label(f"#{s['id']} · {host_of(s['target_url'])} · {STATUS.get(s['status'], s['status'])}"),
                         "callback_data": f"bb:scan:{int(s['id'])}"}])
    lines.append("Выберите сканирование:")
    buttons.append(back())
    return "\n".join(lines), {"inline_keyboard": buttons}


async def sites_view():
    from .scoring import host_of
    scans = await query(
        """SELECT id,target_url,status,score,grade FROM scans
           WHERE deleted_at IS NULL
           ORDER BY COALESCE(finished_at,started_at) DESC,id DESC"""
    )
    sites: dict[str, list[dict]] = {}
    for s in scans:
        sites.setdefault(host_of(s["target_url"]), []).append(s)
    if not sites:
        return "<b>🌐 Сайты</b>\n\nСайтов пока нет.", keyboard(back())
    lines = ["<b>🌐 Сайты</b>", ""]
    shown = 0
    size = 0
    for host, items in sites.items():
        scored = [s for s in items if s["status"] == "done" and s["score"] is not None]
        latest = scored[0] if scored else None
        if latest:
            delta = "первая оценка"
            if len(scored) > 1:
                d = int(latest["score"]) - int(scored[1]["score"])
                delta = f"📈 +{d}" if d > 0 else f"📉 {d}" if d < 0 else "➖ 0"
            block = f"<b>{esc(host, 120)}</b>\n{score_text(latest)}   {esc(delta)}"
        else:
            block = f"<b>{esc(host, 120)}</b>\nОценки пока нет"
        if shown >= 15 or size + len(block) > 3400:
            break
        lines += [block, ""]
        size += len(block) + 2
        shown += 1
    if shown < len(sites):
        lines.append(f"Показаны {shown} из {len(sites)} сайтов.")
    return "\n".join(lines).rstrip(), keyboard(back())


async def monitor_view():
    from . import monitor
    data = await monitor.overview()
    enabled = sum(1 for h in data["hosts"] if h["enabled"])
    down = sum(1 for h in data["hosts"] if h["enabled"] and h["status"] == "down")
    lines = [
        "<b>🔔 Слежка</b>", "",
        "Отслеживается сайтов: <b>" + str(enabled) + "</b> · интервал: <b>" + str(data["interval_hours"]) + " ч</b>",
    ]
    if down:
        lines.append("🔴 Недоступно сайтов: <b>" + str(down) + "</b>")
    lines += ["", "<b>Последние изменения</b>", ""]
    changes = data["changes"][:10]
    if not changes:
        lines.append("Изменений пока нет.")
    size = sum(len(line) for line in lines)
    for c in changes:
        block = (
            "<b>" + esc(c["host"], 100) + "</b> — " + esc(c["message"], 220) + chr(10)
            + "🕐 " + date_text(c["created_at"])
            + (" · низкая достоверность" if c["confidence"] == "low" else "")
        )
        if size + len(block) > 3500:
            break
        lines += [block, ""]
        size += len(block) + 2
    return chr(10).join(lines).rstrip(), keyboard(monitor.panel_button(), back())


def help_view():
    lines = ["<b>ℹ️ Команды бота</b>", ""]
    for c in COMMANDS:
        lines.append(f"/{esc(c['command'])} — {esc(c['description'])}")
    lines += ["", "Бот показывает результаты и позволяет отключить уведомления. Запуск сканирования — только в панели."]
    return "\n".join(lines), keyboard(back())


_links_path = Path(__file__).resolve().parents[2] / "scripts" / "tg_links.py"
_spec = importlib.util.spec_from_file_location("bbs_tg_links", _links_path)
tg_links = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tg_links)


def standalone_enabled() -> bool:
    return (Path(db.path).parent / "telegram-standalone").exists()


def webhook_mode() -> bool:
    return (Path(db.path).parent / "telegram-webhook").exists()


def external_mode() -> bool:
    return standalone_enabled() and os.environ.get("BBS_TG_STANDALONE") != "1"


@asynccontextmanager
async def polling_lock():
    """Один потребитель getUpdates между панелью и отдельным процессом бота."""
    if not standalone_enabled():
        yield
        return
    f = open(Path(db.path).parent / "telegram-poll.lock", "a")
    try:
        while True:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                await asyncio.sleep(0.2)
        yield
    finally:
        f.close()


def launch_links(update: dict):
    log_path = tg_links.ROOT / "logs" / "tg-links.log"
    log_path.parent.mkdir(exist_ok=True)
    proc = subprocess.Popen(
        [sys.executable, str(_links_path), "--update", "-"],
        cwd=str(tg_links.ROOT), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
    )

    def collect():
        try:
            out, _ = proc.communicate(json.dumps(update, ensure_ascii=False).encode())
            if out:
                with open(log_path, "ab") as f:
                    f.write(out)
        except Exception as e:
            log.warning("Telegram: ошибка отправки ссылок (%s)", type(e).__name__)

    threading.Thread(target=collect, daemon=True).start()


class TelegramBot:
    def __init__(self):
        self.heartbeat = time.time()
        self.task: asyncio.Task | None = None
        self.lock = asyncio.Lock()
        self.token = ""
        self.active = False

    def _allowed(self, chat_id, cfg: dict) -> bool:
        expected = str(cfg.get("chat_id") or "").strip()
        return bool(cfg.get("enabled") and expected and chat_id is not None and str(chat_id) == expected)

    async def _stop_worker(self):
        task = self.task
        self.task = None
        self.active = False
        self.token = ""
        if task and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                # Preserve cancellation of the caller itself.
                current = asyncio.current_task()
                if current and current.cancelling():
                    raise

    async def _start_configured(self):
        if external_mode() or webhook_mode():
            return
        cfg = await tg_config()
        if cfg["enabled"] and cfg["token"]:
            self.token = cfg["token"]
            self.heartbeat = time.time()
            self.task = asyncio.create_task(self._run(cfg["token"]), name="telegram-menu")

    async def restart(self):
        async with self.lock:
            await self._stop_worker()
            await self._start_configured()

    async def stop(self):
        async with self.lock:
            await self._stop_worker()

    def status(self) -> bool:
        if external_mode():
            try:
                state = json.loads((Path(db.path).parent / "telegram-poller-state.json").read_text())
                os.kill(int(state["pid"]), 0)
                return bool(state.get("active") and time.time() - float(state["time"]) < 120)
            except (OSError, ValueError, KeyError, TypeError):
                return False
        return bool(self.active and self.task and not self.task.done())

    async def _remember_data(self, token: str) -> dict:
        raw = await db.get_setting(f"tg_detected_{fingerprint(token)}", "{}")
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else {}
        except (TypeError, ValueError):
            return {}

    async def remember(self, token: str, update: dict):
        msg = update.get("message") or update.get("channel_post") or {}
        chat = msg.get("chat") or {}
        if chat.get("id") is None:
            return
        name = chat.get("title") or chat.get("username") or chat.get("first_name") or ""
        entry = {"id": str(chat["id"]), "name": str(name)}
        data = await self._remember_data(token)
        data["latest"] = entry
        if command_of(msg.get("text")) == "start":
            data["start"] = entry
        await db.set_setting(f"tg_detected_{fingerprint(token)}", json.dumps(data, ensure_ascii=False))

    async def offset(self, token: str) -> int:
        try:
            return int(await db.get_setting(f"tg_offset_{fingerprint(token)}", "0") or 0)
        except ValueError:
            return 0

    async def detect_chat(self, token: str) -> tuple[str, str]:
        async with self.lock:
            data = await self._remember_data(token)
            running = bool(self.task and not self.task.done() and self.token == token)
            if running and data.get("start") and self.active:
                chosen = data["start"]
                return chosen["id"], chosen.get("name", "")
            if external_mode():
                chosen = data.get("start") or data.get("latest")
                if chosen:
                    return chosen["id"], chosen.get("name", "")

            # Pause polling so only one consumer calls getUpdates.
            await self._stop_worker()
            try:
                async with polling_lock():
                  updates = await api(token, "getUpdates", {
                    "offset": await self.offset(token),
                    "timeout": 0,
                    "allowed_updates": ["message", "callback_query", "channel_post"],
                  })
                for update in updates or []:
                    await self.remember(token, update)
                # Do not confirm these updates here: the polling bot can process them.
                data = await self._remember_data(token)
            except TelegramError as e:
                data = await self._remember_data(token)
                if not data:
                    raise ValueError("Не удалось получить сообщения Telegram. Попробуйте ещё раз.") from e
            finally:
                await self._start_configured()
            chosen = data.get("start") or data.get("latest")
            if chosen:
                return chosen["id"], chosen.get("name", "")
            raise ValueError("Нет сообщений боту — напишите ему /start и повторите")

    async def _deliver(self, token: str, chat_id, view, message_id=None):
        text, markup = view
        payload = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
            "reply_markup": markup,
        }
        if message_id is not None:
            payload["message_id"] = message_id
            try:
                await api(token, "editMessageText", payload)
                return
            except TelegramError as e:
                if "message is not modified" in e.description.lower():
                    return
                if e.code == 400 and ("message to edit not found" in e.description.lower()
                                      or "message can't be edited" in e.description.lower()):
                    payload.pop("message_id", None)
                else:
                    raise
        await api(token, "sendMessage", payload)

    async def handle_update(self, token: str, update: dict):
        await self.remember(token, update)
        cfg = await tg_config()
        if cfg.get("token") != token:
            return

        cb = update.get("callback_query")
        if isinstance(cb, dict):
            msg = cb.get("message") or {}
            chat_id = (msg.get("chat") or {}).get("id")
            if not self._allowed(chat_id, cfg):
                return
            try:
                await api(token, "answerCallbackQuery", {"callback_query_id": cb.get("id", "")})
            except TelegramError:
                pass
            data = cb.get("data") or ""
            if not isinstance(data, str) or not data.startswith("bb:"):
                return
            action = data[3:]
            view = None
            if action == "mute":
                await db.set_setting("tg_muted", "0" if cfg["muted"] else "1")
                await db.audit("telegram", "telegram_mute", "включены" if cfg["muted"] else "выключены")
                view = await main_menu()
            elif action == "menu":
                view = await main_menu()
            elif action == "status":
                view = await status_view()
            elif action == "last":
                view = await last_view()
            elif action == "scans":
                view = await scans_view()
            elif action == "sites":
                view = await sites_view()
            elif action == "monitor":
                view = await monitor_view()
            elif action == "help":
                view = help_view()
            else:
                match = re.fullmatch(r"scan:([0-9]{1,12})", action)
                if match:
                    view = await scan_view(int(match.group(1)), details=True, parent="scans")
            # Recheck authorization in case settings changed while rendering.
            fresh = await tg_config()
            if view is not None and fresh.get("token") == token and self._allowed(chat_id, fresh):
                await self._deliver(token, chat_id, view, msg.get("message_id"))
            return

        msg = update.get("message")
        if not isinstance(msg, dict):
            return
        chat_id = (msg.get("chat") or {}).get("id")
        if not self._allowed(chat_id, cfg):
            return
        command = command_of(msg.get("text"))
        link_action = tg_links.action_for(update)
        raw_text = msg.get("text")
        is_link_text = isinstance(raw_text, str) and raw_text.strip().replace("\ufe0f", "") == tg_links.BUTTON
        if (command == "links" or is_link_text) and not link_action:
            return
        if link_action == "links":
            if str(cfg.get("chat_id") or "").strip() == str(tg_links.OWNER):
                launch_links(update)
            return
        if not command:
            return
        if command == "start":
            view = await main_menu()
        elif command == "status":
            view = await status_view()
        elif command == "last":
            view = await last_view()
        elif command == "scans":
            view = await scans_view()
        elif command == "monitor":
            view = await monitor_view()
        elif command == "sites":
            view = await sites_view()
        else:
            view = help_view()
        fresh = await tg_config()
        if fresh.get("token") == token and self._allowed(chat_id, fresh):
            # /start от владельца также показывает постоянную клавиатуру со ссылками.
            try:
                await self._deliver(token, chat_id, view)
            finally:
                if link_action == "start":
                    launch_links(update)

    async def _backoff(self, failures: int, error: Exception):
        delay = min(60, 2 ** min(failures, 6))
        if isinstance(error, TelegramError):
            delay = max(delay, min(error.retry_after, 300))
            log.warning("Telegram: меню бота, код %s; повтор через %s с", error.code or "сети", delay)
        else:
            log.warning("Telegram: ошибка меню бота (%s); повтор через %s с", type(error).__name__, delay)
        await asyncio.sleep(delay)

    async def _run(self, token: str):
        registered = False
        failures = 0
        try:
            while True:
                self.heartbeat = time.time()
                if webhook_mode():
                    return
                cfg = await tg_config()
                if not cfg["enabled"] or cfg["token"] != token:
                    return
                try:
                    if not registered:
                        info = await api(token, "getWebhookInfo")
                        if isinstance(info, dict) and info.get("url"):
                            # Не удаляем вебхук: он может быть установлен намеренно.
                            self.active = False
                            log.warning("Telegram: установлен вебхук, опрос приостановлен")
                            await asyncio.sleep(15)
                            continue
                        commands = {"commands": COMMANDS}
                        await api(token, "setMyCommands", commands)
                        await api(token, "setMyCommands", {**commands, "language_code": "ru"})
                        registered = True
                        self.active = True
                    offset = await self.offset(token)
                    async with polling_lock():
                        updates = await api(token, "getUpdates", {
                            "offset": offset,
                            "timeout": 25,
                            "allowed_updates": ["message", "callback_query", "channel_post"],
                        })
                    self.active = True
                    failures = 0
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self.active = False
                    if isinstance(e, TelegramError) and e.code == 409:
                        registered = False
                    failures += 1
                    await self._backoff(failures, e)
                    continue

                if not isinstance(updates, list):
                    self.active = False
                    failures += 1
                    await self._backoff(failures, TelegramError(0, "Некорректный ответ"))
                    continue
                for update in updates:
                    try:
                        uid = int(update["update_id"])
                    except (KeyError, TypeError, ValueError):
                        continue
                    if uid < await self.offset(token):
                        continue
                    try:
                        await self.handle_update(token, update)
                    except asyncio.CancelledError:
                        raise
                    except Exception as e:
                        code = e.code if isinstance(e, TelegramError) else type(e).__name__
                        log.warning("Telegram: не удалось обработать команду (%s)", code)
                    await db.set_setting(f"tg_offset_{fingerprint(token)}", str(uid + 1))
                if not updates:
                    await asyncio.sleep(0.2)
        finally:
            if self.task is asyncio.current_task():
                self.active = False


bot = TelegramBot()
