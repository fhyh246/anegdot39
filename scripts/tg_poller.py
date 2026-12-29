#!/usr/bin/env python3
"""Отдельный процесс существующего Telegram-бота: все команды сканера и ссылки."""
from __future__ import annotations

import asyncio
import fcntl
import json
import logging
import os
import signal
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
os.environ["BBS_TG_STANDALONE"] = "1"

from app.config import settings
from app.database import db
from app.notify import tg_config
from app import telegram_bot as tb

log = logging.getLogger("tg_poller")


def write_state(path: Path, active: bool):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({"pid": os.getpid(), "time": time.time(), "active": active}))
    os.replace(tmp, path)


async def supervise():
    state_path = Path(db.path).parent / "telegram-poller-state.json"
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    bot = tb.bot
    previous = time.time()
    failures = 0
    next_start = 0.0
    try:
        while not stop.is_set():
            try:
                now = time.time()
                gap = now - previous
                previous = now
                cfg = await tg_config()
                wanted = bool(cfg["enabled"] and cfg["token"] and not tb.webhook_mode())
                running = bool(bot.task and not bot.task.done())

                if bot.task is not None and not running:
                    if not bot.task.cancelled():
                        err = bot.task.exception()
                        if err:
                            log.warning("Опрос Telegram завершился с ошибкой: %s", type(err).__name__)
                    await bot.stop()
                    failures += 1
                    next_start = now + min(60, 2 ** min(failures, 6))

                if running and (not wanted or bot.token != cfg["token"]):
                    await bot.stop()
                    running = False
                    next_start = 0
                elif running and (gap > 90 or gap < -10 or now - bot.heartbeat > 420):
                    log.warning("Переподключение Telegram после паузы или зависания")
                    await bot.stop()
                    running = False
                    next_start = 0

                if wanted and not (bot.task and not bot.task.done()) and now >= next_start:
                    await bot.restart()
                if bot.status():
                    failures = 0
                write_state(state_path, bot.status())

                for name in ("tg-poller.log", "tg-links.log"):
                    path = ROOT / "logs" / name
                    if path.exists() and path.stat().st_size > 1_000_000:
                        tail = path.read_bytes()[-200_000:]
                        with open(path, "r+b") as f:
                            f.seek(0)
                            f.write(tail)
                            f.truncate()
                    elif path.exists() and time.time() - path.stat().st_mtime > 3 * 86400:
                        path.write_bytes(b"")
            except Exception as e:
                log.warning("Ошибка процесса Telegram (%s); повторная попытка", type(e).__name__)
                failures += 1
                next_start = time.time() + min(60, 2 ** min(failures, 6))
            try:
                await asyncio.wait_for(stop.wait(), timeout=3)
            except asyncio.TimeoutError:
                pass
    finally:
        await bot.stop()
        try:
            state_path.unlink()
        except OSError:
            pass


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.error").setLevel(logging.INFO)
    (ROOT / "logs").mkdir(exist_ok=True)
    with open(ROOT / "logs" / "tg-poller.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        (ROOT / "logs" / "tg-poller.pid").write_text(str(os.getpid()))
        log.info("Telegram-бот запущен (PID %s)", os.getpid())
        asyncio.run(supervise())
    return 0


if __name__ == "__main__":
    sys.exit(main())
