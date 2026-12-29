from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import aiosqlite

from .config import settings
from .security import hash_password


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS allowlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT UNIQUE NOT NULL,
    note TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT NOT NULL,
    mode TEXT NOT NULL,
    status TEXT NOT NULL,
    progress INTEGER DEFAULT 0,
    current_step TEXT DEFAULT '',
    current_tool TEXT DEFAULT '',
    current_tool_ru TEXT DEFAULT '',
    eta_seconds INTEGER,
    started_at TEXT,
    finished_at TEXT,
    error TEXT,
    summary_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    description TEXT DEFAULT '',
    url TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    impact TEXT DEFAULT '',
    remediation TEXT DEFAULT '',
    tool TEXT DEFAULT '',
    status TEXT DEFAULT 'potential',
    created_at TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS scan_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    ts TEXT NOT NULL,
    level TEXT DEFAULT 'info',
    message TEXT NOT NULL,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS scan_steps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    tool TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    FOREIGN KEY(scan_id) REFERENCES scans(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS scan_stats (
    mode TEXT PRIMARY KEY,
    avg_duration_seconds REAL NOT NULL,
    samples INTEGER NOT NULL
);
"""


class Database:
    def __init__(self, path: Path | None = None):
        self.path = str(path or settings.db_path)

    def _conn(self):
        return aiosqlite.connect(self.path)

    async def _prepare(self, db: aiosqlite.Connection) -> aiosqlite.Connection:
        db.row_factory = aiosqlite.Row
        await db.execute("PRAGMA foreign_keys=ON")
        await db.execute("PRAGMA journal_mode=WAL")
        return db

    async def init(self) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.executescript(SCHEMA)
            await db.commit()
            # seed admin if missing
            cur = await db.execute("SELECT COUNT(*) AS c FROM users")
            row = await cur.fetchone()
            if row["c"] == 0:
                import secrets
                password = secrets.token_urlsafe(12)
                await db.execute(
                    "INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)",
                    ("admin", hash_password(password), _now()),
                )
                settings.password_file.write_text(
                    f"username: admin\npassword: {password}\n"
                    f"created: {_now()}\n"
                    "Смените пароль после первого входа.\n"
                )
                settings.password_file.chmod(0o600)
                await db.execute(
                    "INSERT INTO audit_log(ts, actor, action, detail) VALUES(?,?,?,?)",
                    (_now(), "system", "bootstrap", "admin user created"),
                )
            # default allowlist entries for legal public test targets
            for host, note in [
                ("scanme.nmap.org", "Официальная тестовая цель Nmap"),
                ("testphp.vulnweb.com", "Тестовый сайт Acunetix для обучения"),
                ("example.com", "IANA example — безопасная публичная цель"),
                ("httpbin.org", "Публичный HTTP тестовый сервис"),
                ("neverssl.com", "Публичный HTTP тестовый сайт"),
            ]:
                await db.execute(
                    "INSERT OR IGNORE INTO allowlist(host, note, created_at) VALUES(?,?,?)",
                    (host, note, _now()),
                )
            await db.commit()

    async def get_user(self, username: str) -> Optional[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT * FROM users WHERE username=?", (username,))
            row = await cur.fetchone()
            return dict(row) if row else None

    async def update_password(self, username: str, password_hash: str) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(
                "UPDATE users SET password_hash=? WHERE username=?",
                (password_hash, username),
            )
            await db.commit()

    async def list_allowlist(self) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT * FROM allowlist ORDER BY host")
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def add_allowlist(self, host: str, note: str = "") -> dict:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(
                "INSERT INTO allowlist(host, note, created_at) VALUES(?,?,?)",
                (host.lower().strip(), note, _now()),
            )
            await db.commit()
            cur = await db.execute("SELECT * FROM allowlist WHERE host=?", (host.lower().strip(),))
            return dict(await cur.fetchone())

    async def remove_allowlist(self, host_id: int) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute("DELETE FROM allowlist WHERE id=?", (host_id,))
            await db.commit()

    async def audit(self, actor: str, action: str, detail: str = "") -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(
                "INSERT INTO audit_log(ts, actor, action, detail) VALUES(?,?,?,?)",
                (_now(), actor, action, detail),
            )
            await db.commit()

    async def create_scan(self, target_url: str, mode: str) -> int:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "INSERT INTO scans(target_url, mode, status, progress, started_at) VALUES(?,?,?,?,?)",
                (target_url, mode, "queued", 0, _now()),
            )
            await db.commit()
            return cur.lastrowid

    async def update_scan(self, scan_id: int, **fields: Any) -> None:
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        vals = list(fields.values()) + [scan_id]
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(f"UPDATE scans SET {cols} WHERE id=?", vals)
            await db.commit()

    async def get_scan(self, scan_id: int) -> Optional[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT * FROM scans WHERE id=?", (scan_id,))
            row = await cur.fetchone()
            return dict(row) if row else None

    async def delete_scan(self, scan_id: int) -> bool:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT id FROM scans WHERE id=?", (scan_id,))
            if not await cur.fetchone():
                return False
            await db.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            await db.execute("DELETE FROM scan_logs WHERE scan_id=?", (scan_id,))
            await db.execute("DELETE FROM scan_steps WHERE scan_id=?", (scan_id,))
            await db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            await db.commit()
            return True

    async def list_scans(self, limit: int = 50) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
            )
            return [dict(r) for r in await cur.fetchall()]

    async def add_log(self, scan_id: int, message: str, level: str = "info") -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(
                "INSERT INTO scan_logs(scan_id, ts, level, message) VALUES(?,?,?,?)",
                (scan_id, _now(), level, message),
            )
            await db.commit()

    async def get_logs(self, scan_id: int, after_id: int = 0) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "SELECT * FROM scan_logs WHERE scan_id=? AND id>? ORDER BY id",
                (scan_id, after_id),
            )
            return [dict(r) for r in await cur.fetchall()]

    async def set_steps(self, scan_id: int, steps: list[tuple[str, str]]) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute("DELETE FROM scan_steps WHERE scan_id=?", (scan_id,))
            for name, tool in steps:
                await db.execute(
                    "INSERT INTO scan_steps(scan_id, name, tool, status) VALUES(?,?,?,?)",
                    (scan_id, name, tool, "pending"),
                )
            await db.commit()

    async def update_step(self, scan_id: int, tool: str, status: str) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            if status == "running":
                await db.execute(
                    "UPDATE scan_steps SET status=?, started_at=? WHERE scan_id=? AND tool=?",
                    (status, _now(), scan_id, tool),
                )
            else:
                await db.execute(
                    "UPDATE scan_steps SET status=?, finished_at=? WHERE scan_id=? AND tool=?",
                    (status, _now(), scan_id, tool),
                )
            await db.commit()

    async def get_steps(self, scan_id: int) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "SELECT * FROM scan_steps WHERE scan_id=? ORDER BY id", (scan_id,)
            )
            return [dict(r) for r in await cur.fetchall()]

    async def add_finding(self, scan_id: int, finding: dict) -> bool:
        async with self._conn() as db:
            await self._prepare(db)
            # simple dedupe by title+url+tool
            cur = await db.execute(
                "SELECT id FROM findings WHERE scan_id=? AND title=? AND url=? AND tool=?",
                (scan_id, finding.get("title"), finding.get("url", ""), finding.get("tool", "")),
            )
            if await cur.fetchone():
                return False
            await db.execute(
                """INSERT INTO findings(
                    scan_id, title, severity, description, url, evidence,
                    impact, remediation, tool, status, created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    scan_id,
                    finding.get("title", "Finding"),
                    finding.get("severity", "Informational"),
                    finding.get("description", ""),
                    finding.get("url", ""),
                    finding.get("evidence", ""),
                    finding.get("impact", ""),
                    finding.get("remediation", ""),
                    finding.get("tool", ""),
                    finding.get("status", "potential"),
                    _now(),
                ),
            )
            await db.commit()
            return True

    async def get_findings(self, scan_id: int) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "SELECT * FROM findings WHERE scan_id=? ORDER BY "
                "CASE severity WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 "
                "WHEN 'Medium' THEN 2 WHEN 'Low' THEN 3 ELSE 4 END, id",
                (scan_id,),
            )
            return [dict(r) for r in await cur.fetchall()]


    async def get_setting(self, key: str, default: str = "") -> str:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT value FROM settings WHERE key=?", (key,))
            row = await cur.fetchone()
            return row["value"] if row else default

    async def set_setting(self, key: str, value: str) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            await db.execute(
                "INSERT INTO settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )
            await db.commit()

    async def get_settings_map(self, keys: list[str]) -> dict:
        out = {}
        async with self._conn() as db:
            await self._prepare(db)
            for k in keys:
                cur = await db.execute("SELECT value FROM settings WHERE key=?", (k,))
                row = await cur.fetchone()
                if row:
                    out[k] = row["value"]
        return out

    async def dashboard_stats(self) -> dict:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT COUNT(*) AS c FROM scans WHERE status='done'")
            sites = (await cur.fetchone())["c"]
            cur = await db.execute("SELECT COUNT(*) AS c FROM findings")
            findings = (await cur.fetchone())["c"]
            cur = await db.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE severity IN ('Critical','High')"
            )
            critical = (await cur.fetchone())["c"]
            cur = await db.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT 5"
            )
            recent = [dict(r) for r in await cur.fetchall()]
            cur = await db.execute(
                "SELECT * FROM scans WHERE status IN ('queued','running') ORDER BY id"
            )
            active = [dict(r) for r in await cur.fetchall()]
            return {
                "sites_scanned": sites,
                "findings_total": findings,
                "critical_high": critical,
                "recent": recent,
                "active": active,
            }

    async def update_avg_duration(self, mode: str, duration: float) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT * FROM scan_stats WHERE mode=?", (mode,))
            row = await cur.fetchone()
            if row:
                samples = row["samples"] + 1
                avg = (row["avg_duration_seconds"] * row["samples"] + duration) / samples
                await db.execute(
                    "UPDATE scan_stats SET avg_duration_seconds=?, samples=? WHERE mode=?",
                    (avg, samples, mode),
                )
            else:
                await db.execute(
                    "INSERT INTO scan_stats(mode, avg_duration_seconds, samples) VALUES(?,?,?)",
                    (mode, duration, 1),
                )
            await db.commit()

    async def get_eta(self, mode: str) -> Optional[int]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT avg_duration_seconds FROM scan_stats WHERE mode=?", (mode,))
            row = await cur.fetchone()
            if row:
                return int(row["avg_duration_seconds"])
            defaults = {"basic": 180, "advanced": 600, "deep": 1800}
            return defaults.get(mode, 300)


db = Database()
