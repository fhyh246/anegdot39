#!/usr/bin/env python3
"""Отправляет сообщение владельцу в Telegram, если уведомления включены в панели."""
import json, sqlite3, sys, urllib.parse, urllib.request
from pathlib import Path
db = Path(__file__).resolve().parent.parent / "data" / "blackbox.db"
try:
    c = sqlite3.connect(db)
    s = dict(c.execute("select key, value from settings where key in ('tg_enabled','tg_token','tg_chat_id')"))
    if str(s.get("tg_enabled", "0")).lower() not in ("1", "true", "yes", "on") or not s.get("tg_token") or not s.get("tg_chat_id"):
        sys.exit(0)
    data = urllib.parse.urlencode({"chat_id": s["tg_chat_id"], "text": sys.argv[1], "disable_web_page_preview": "true"}).encode()
    urllib.request.urlopen(f"https://api.telegram.org/bot{s['tg_token']}/sendMessage", data=data, timeout=15).read()
except Exception as e:
    print(f"tg_notify: {e}", file=sys.stderr)
