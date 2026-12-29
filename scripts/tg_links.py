#!/usr/bin/env python3
"""Проверяет туннели и отправляет владельцу актуальные ссылки. Не опрашивает Telegram.

Вызов: .venv/bin/python scripts/tg_links.py
Будущий вебхук: передать Telegram update через stdin в --update -.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OWNER = 6555104140
BUTTON = "🔗 Актуальные ссылки"
KEYBOARD = {
    "keyboard": [[{"text": BUTTON}]],
    "resize_keyboard": True,
    "is_persistent": True,
    "one_time_keyboard": False,
}
WAIT_SECONDS = 90


def log(message: str):
    print(time.strftime("%F %T"), message, file=sys.stderr, flush=True)


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


class Service:
    def __init__(self, key: str, title: str, root: Path):
        self.key = key
        self.title = title
        self.root = Path(root)
        self.initial_url = ""
        self.initial_pid = ""

    def url(self) -> str:
        url = (read_text(self.root / "data" / "permanent_url.txt").strip() or read_text(self.root / "logs" / "public_url.txt")).rstrip("/")
        try:
            p = urllib.parse.urlsplit(url)
            if p.scheme in ("http", "https") and p.netloc and not p.username and not p.password:
                return url
        except ValueError:
            pass
        return ""

    def pid(self) -> str:
        return read_text(self.root / "logs" / "tunnel.pid")

    def link(self) -> str:
        url = self.url()
        if url and self.key == "remote":
            key = read_text(self.root / "data" / "key.txt")
            if not key:
                return ""
            return url + "/?k=" + key
        return url

    def healthy(self, timeout: float = 7) -> bool:
        url = self.url()
        if not url:
            return False
        try:
            req = urllib.request.Request(url + "/api/health", headers={"User-Agent": "BLACKBOX-links/1.0"})
            opener = urllib.request.build_opener(NoRedirect())
            with opener.open(req, timeout=timeout) as r:
                if r.status != 200:
                    return False
                data = json.loads(r.read(4096))
            if not isinstance(data, dict) or data.get("ok") is not True:
                return False
            if self.key == "remote":
                return data.get("service") == "phone-remote"
            return data.get("app") == "BLACKBOX SCANNER"
        except Exception:
            return False


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def services() -> list[Service]:
    result = [Service("scanner", "🛡 Сканер BLACKBOX SCANNER", ROOT)]
    remote = Path(os.environ.get("BBS_PHONE_REMOTE_DIR", "/workspace/phone-remote"))
    if (remote / "scripts" / "tunnel.sh").is_file():
        result.append(Service("remote", "🎛 Пульт", remote))
    return result


def load_token() -> str:
    db = ROOT / "data" / "blackbox.db"
    conn = sqlite3.connect(db, timeout=10)
    try:
        s = dict(conn.execute(
            "select key, value from settings where key in ('tg_enabled','tg_token','tg_chat_id')"
        ))
    finally:
        conn.close()
    if str(s.get("tg_enabled", "0")).lower() not in ("1", "true", "yes", "on"):
        return ""
    if str(s.get("tg_chat_id") or "").strip() != str(OWNER):
        return ""
    return s.get("tg_token") or ""


def send(text: str, dry_run: bool = False):
    if dry_run:
        print(json.dumps({"chat_id": OWNER, "text": text, "reply_markup": KEYBOARD}, ensure_ascii=False))
        return
    for attempt in range(3):
        token = load_token()
        if not token:
            raise RuntimeError("Telegram не включён для чата владельца")
        payload = {
            "chat_id": OWNER,
            "text": text,
            "disable_web_page_preview": True,
            "reply_markup": KEYBOARD,
        }
        req = urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data=json.dumps(payload, ensure_ascii=False).encode(),
            headers={"Content-Type": "application/json"},
        )
        delay = 2 ** (attempt + 1)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                data = json.loads(r.read())
            if data.get("ok"):
                return
        except urllib.error.HTTPError as e:
            log(f"Telegram sendMessage: HTTP {e.code}")
            if e.code == 429:
                try:
                    delay = min(30, int(json.loads(e.read()).get("parameters", {}).get("retry_after", delay)))
                except Exception:
                    pass
            elif 400 <= e.code < 500:
                raise RuntimeError(f"Telegram sendMessage: HTTP {e.code}") from None
        except Exception as e:
            # Не записываем URL запроса: в нём содержится токен.
            log(f"Telegram sendMessage: {type(e).__name__}")
        if attempt < 2:
            time.sleep(delay)
    raise RuntimeError("Не удалось отправить сообщение в Telegram")


def render(items: list[tuple[Service, bool]], heading: str = "🔗 Актуальные ссылки") -> str:
    parts = [heading]
    for service, ok in items:
        link = service.link()
        state = "🟢 работает" if ok else "🔴 не отвечает"
        parts.append(f"{service.title} — {state}\n{link or 'Ссылка пока недоступна'}")
    return "\n\n".join(parts)


def check_all(items: list[Service]) -> list[tuple[Service, bool]]:
    def check(service):
        service.initial_url = service.url()
        service.initial_pid = service.pid()
        ok = service.healthy()
        if not ok:
            # Одна быстрая повторная проверка, чтобы случайный сбой не менял ссылку.
            time.sleep(1)
            ok = service.healthy()
        return service, ok

    with ThreadPoolExecutor(max_workers=max(1, len(items))) as pool:
        return list(pool.map(check, items))


def start_restart(service: Service):
    """Запускает существующий скрипт перезапуска отдельно от бота."""
    (ROOT / "logs").mkdir(exist_ok=True)
    env = os.environ.copy()
    if service.key == "scanner":
        env["BBS_TUNNEL_AUTO"] = "1"
        env["BBS_TUNNEL_PREVIOUS_PID"] = service.initial_pid
    proc = subprocess.Popen(
        ["bash", str(service.root / "scripts" / "tunnel.sh")],
        cwd=str(service.root),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )
    threading.Thread(target=proc.wait, daemon=True).start()
    return proc


def recover(failed: list[Service], wait: float = WAIT_SECONDS) -> list[tuple[Service, bool]]:
    deadline = time.monotonic() + wait
    wall_deadline = time.time() + wait
    restarted = {}

    for service in failed:
        if service.healthy(timeout=4):
            continue
        current_pid = service.pid()
        # Сторож уже мог начать перезапуск после первой проверки.
        changed = bool(current_pid and current_pid != service.initial_pid)
        if not changed:
            try:
                log(f"Перезапуск туннеля: {service.key}")
                restarted[service.key] = start_restart(service)
            except OSError as e:
                log(f"Не удалось перезапустить туннель {service.key}: {type(e).__name__}")

    status = {s.key: False for s in failed}
    time.sleep(1)
    while True:
        pending = [s for s in failed if not status[s.key]]
        if not pending:
            break

        def check(service):
            proc = restarted.get(service.key)
            # Старая ссылка не считается восстановленной, пока скрипт не начал замену.
            if proc is not None and proc.poll() is None:
                current = service.pid()
                if not current or current == service.initial_pid:
                    return False
            remaining = min(deadline - time.monotonic(), wall_deadline - time.time())
            return service.healthy(timeout=max(1, min(5, remaining)))

        with ThreadPoolExecutor(max_workers=len(pending)) as pool:
            for service, ok in zip(pending, pool.map(check, pending)):
                status[service.key] = ok
        if all(status.values()):
            break
        remaining = min(deadline - time.monotonic(), wall_deadline - time.time())
        if remaining <= 0:
            break
        time.sleep(min(3, remaining))
    return [(s, status[s.key]) for s in failed]


def run_links(dry_run: bool = False, allow_restart: bool = True) -> int:
    (ROOT / "logs").mkdir(exist_ok=True)
    with open(ROOT / "logs" / "tg-links.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log("Проверка ссылок уже выполняется")
            return 0
        items = services()
        checked = check_all(items)
        failed = [s for s, ok in checked if not ok]
        text = render(checked)
        if failed and allow_restart:
            text += "\n\nПерезапускаю неработающие туннели. Новые ссылки пришлю сюда."
        if not dry_run:
            try:
                send(text)
            except RuntimeError:
                # Всё равно пытаемся восстановить туннели.
                if not failed:
                    raise
                log("Первое сообщение не отправлено")
        else:
            send(text, dry_run=True)
        if failed and allow_restart:
            recovered = recover(failed)
            # Перечитываем состояние всех ссылок перед итоговым ответом.
            final = check_all(items) if len(recovered) != len(items) else recovered
            heading = "🔄 Обновлённые ссылки"
            if not all(ok for _, ok in final):
                heading += "\nНе все туннели восстановились за время ожидания. Попробуйте ещё раз чуть позже."
            send(render(final, heading), dry_run=dry_run)
        return 0


def action_for(update: dict) -> str:
    if not isinstance(update, dict):
        return ""
    msg = update.get("message")
    if not isinstance(msg, dict):
        return ""
    chat = msg.get("chat") or {}
    if not isinstance(chat, dict) or str(chat.get("id")) != str(OWNER):
        return ""
    text = msg.get("text")
    if not isinstance(text, str) or not text.strip():
        return ""
    text = text.strip()
    if text.replace("\ufe0f", "") == BUTTON.replace("\ufe0f", ""):
        return "links"
    word = text.split()[0]
    if word.startswith("/"):
        command = word[1:].split("@", 1)[0].lower()
        if command in ("start", "links"):
            return command
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="показать ответ без отправки и без перезапуска туннелей")
    parser.add_argument("--update", metavar="FILE", help="проверить Telegram update из файла или stdin (-)")
    parser.add_argument("--background", action="store_true", help="выполнить в отдельном фоновом процессе")
    parser.add_argument("--announce", action="store_true", help="отправить сообщение о готовности кнопки")
    args = parser.parse_args()

    if args.update:
        raw = sys.stdin.read() if args.update == "-" else Path(args.update).read_text(encoding="utf-8")
        if not action_for(json.loads(raw)):
            return 0

    if args.background:
        cmd = [sys.executable, str(Path(__file__).resolve())]
        if args.dry_run:
            cmd.append("--dry-run")
        if args.announce:
            cmd.append("--announce")
        (ROOT / "logs").mkdir(exist_ok=True)
        with open(ROOT / "logs" / "tg-links.log", "a") as out:
            subprocess.Popen(cmd, cwd=str(ROOT), stdin=subprocess.DEVNULL, stdout=out, stderr=out,
                             start_new_session=True, close_fds=True)
        return 0

    if args.announce:
        send("✅ Кнопка готова. Нажмите «🔗 Актуальные ссылки» или отправьте /links, чтобы получить текущие ссылки на сканер и пульт.",
             dry_run=args.dry_run)
        return 0
    return run_links(dry_run=args.dry_run, allow_restart=not args.dry_run)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        # Сообщения RuntimeError здесь создаются без секретов.
        log(f"tg_links: {e if isinstance(e, RuntimeError) else type(e).__name__}")
        sys.exit(1)
