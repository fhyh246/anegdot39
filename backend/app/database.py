from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import aiosqlite

from .config import settings
from .scoring import calculate_score, host_of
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

CREATE TABLE IF NOT EXISTS lifetime_stats (
    key TEXT PRIMARY KEY,
    value INTEGER NOT NULL DEFAULT 0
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
            # soft-delete column for scans (history hide without wiping lifetime stats)
            cur = await db.execute("PRAGMA table_info(scans)")
            cols = {r[1] for r in await cur.fetchall()}
            if "deleted_at" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN deleted_at TEXT")
            if "score" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN score INTEGER")
            if "grade" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN grade TEXT")
            cur = await db.execute("PRAGMA table_info(scans)")
            if "no_cache" not in {r[1] for r in await cur.fetchall()}:
                await db.execute("ALTER TABLE scans ADD COLUMN no_cache INTEGER NOT NULL DEFAULT 0")
            cur = await db.execute("PRAGMA table_info(scan_steps)")
            if "cached" not in {r[1] for r in await cur.fetchall()}:
                await db.execute("ALTER TABLE scan_steps ADD COLUMN cached INTEGER NOT NULL DEFAULT 0")
            await db.commit()
            # Idempotent backfill of completed scans that predate security scores.
            await db.execute("BEGIN IMMEDIATE")
            cur = await db.execute(
                "SELECT id FROM scans WHERE status='done' AND (score IS NULL OR grade IS NULL)"
            )
            for r in await cur.fetchall():
                await self._save_score(db, r["id"])
            await db.commit()
            for key in ("scans_done", "findings_total", "critical_high", "sites_unique"):
                await db.execute(
                    "INSERT OR IGNORE INTO lifetime_stats(key, value) VALUES(?, 0)",
                    (key,),
                )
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

    async def create_scan(self, target_url: str, mode: str, no_cache: bool = False) -> int:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "INSERT INTO scans(target_url, mode, status, progress, started_at, no_cache) VALUES(?,?,?,?,?,?)",
                (target_url, mode, "queued", 0, _now(), 1 if no_cache else 0),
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
        """Hide scan from history. Lifetime dashboard stats are kept."""
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                "SELECT id, deleted_at FROM scans WHERE id=?", (scan_id,)
            )
            row = await cur.fetchone()
            if not row:
                return False
            if row["deleted_at"]:
                return True
            await db.execute(
                "UPDATE scans SET deleted_at=? WHERE id=?",
                (_now(), scan_id),
            )
            await db.commit()
            return True

    async def bump_lifetime_on_done(self, scan_id: int) -> None:
        """Call once when a scan reaches done — increments lifetime counters."""
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute("SELECT status FROM scans WHERE id=?", (scan_id,))
            row = await cur.fetchone()
            if not row or row["status"] != "done":
                return
            cur = await db.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE scan_id=?", (scan_id,)
            )
            n = (await cur.fetchone())["c"]
            cur = await db.execute(
                "SELECT COUNT(*) AS c FROM findings WHERE scan_id=? AND severity IN ('Critical','High')",
                (scan_id,),
            )
            ch = (await cur.fetchone())["c"]
            cur = await db.execute(
                "SELECT target_url FROM scans WHERE id=?", (scan_id,)
            )
            url = (await cur.fetchone())["target_url"]
            # unique host bump only if first done scan for this host ever
            host = (url or "").split("/")[2] if "://" in (url or "") else (url or "")
            cur = await db.execute(
                """SELECT COUNT(*) AS c FROM scans
                   WHERE status='done' AND id!=? AND (
                     target_url LIKE ? OR target_url LIKE ?
                   )""",
                (scan_id, f"%://{host}/%", f"%://{host}"),
            )
            prior = (await cur.fetchone())["c"]
            await db.execute(
                "UPDATE lifetime_stats SET value = value + 1 WHERE key='scans_done'"
            )
            await db.execute(
                "UPDATE lifetime_stats SET value = value + ? WHERE key='findings_total'",
                (n,),
            )
            await db.execute(
                "UPDATE lifetime_stats SET value = value + ? WHERE key='critical_high'",
                (ch,),
            )
            if prior == 0:
                await db.execute(
                    "UPDATE lifetime_stats SET value = value + 1 WHERE key='sites_unique'"
                )
            await db.commit()

    async def list_scans(self, limit: int = 50) -> list[dict]:
        async with self._conn() as db:
            await self._prepare(db)
            cur = await db.execute(
                """SELECT * FROM scans WHERE deleted_at IS NULL
                   ORDER BY id DESC LIMIT ?""",
                (limit,),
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

    async def update_step(self, scan_id: int, tool: str, status: str, cached: bool = False) -> None:
        async with self._conn() as db:
            await self._prepare(db)
            if status == "running":
                await db.execute(
                    "UPDATE scan_steps SET status=?, cached=0, started_at=? WHERE scan_id=? AND tool=?",
                    (status, _now(), scan_id, tool),
                )
            else:
                await db.execute(
                    "UPDATE scan_steps SET status=?, finished_at=?, cached=? WHERE scan_id=? AND tool=?",
                    (status, _now(), 1 if cached else 0, scan_id, tool),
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
            # Lifetime counters (survive history deletes)
            cur = await db.execute("SELECT key, value FROM lifetime_stats")
            life = {r["key"]: r["value"] for r in await cur.fetchall()}
            # Backfill once from existing done scans if counters still zero but data exists
            if life.get("scans_done", 0) == 0:
                cur = await db.execute(
                    "SELECT COUNT(*) AS c FROM scans WHERE status='done'"
                )
                done_n = (await cur.fetchone())["c"]
                if done_n:
                    cur = await db.execute(
                        """SELECT COUNT(*) AS c FROM findings f
                           JOIN scans s ON s.id=f.scan_id WHERE s.status='done'"""
                    )
                    find_n = (await cur.fetchone())["c"]
                    cur = await db.execute(
                        """SELECT COUNT(*) AS c FROM findings f
                           JOIN scans s ON s.id=f.scan_id
                           WHERE s.status='done' AND f.severity IN ('Critical','High')"""
                    )
                    crit_n = (await cur.fetchone())["c"]
                    cur = await db.execute(
                        """SELECT COUNT(DISTINCT lower(
                             CASE WHEN instr(target_url, '://')>0
                               THEN substr(target_url, instr(target_url, '://')+3)
                               ELSE target_url END
                           )) AS c FROM scans WHERE status='done'"""
                    )
                    # simpler unique hosts
                    cur = await db.execute(
                        "SELECT target_url FROM scans WHERE status='done'"
                    )
                    hosts = set()
                    for r in await cur.fetchall():
                        u = r["target_url"] or ""
                        if "://" in u:
                            hosts.add(u.split("/")[2].lower())
                        elif u:
                            hosts.add(u.lower())
                    await db.execute(
                        "UPDATE lifetime_stats SET value=? WHERE key='scans_done'",
                        (done_n,),
                    )
                    await db.execute(
                        "UPDATE lifetime_stats SET value=? WHERE key='findings_total'",
                        (find_n,),
                    )
                    await db.execute(
                        "UPDATE lifetime_stats SET value=? WHERE key='critical_high'",
                        (crit_n,),
                    )
                    await db.execute(
                        "UPDATE lifetime_stats SET value=? WHERE key='sites_unique'",
                        (len(hosts),),
                    )
                    await db.commit()
                    cur = await db.execute("SELECT key, value FROM lifetime_stats")
                    life = {r["key"]: r["value"] for r in await cur.fetchall()}

            # Visible history counts (non-deleted)
            cur = await db.execute(
                "SELECT COUNT(*) AS c FROM scans WHERE status='done' AND deleted_at IS NULL"
            )
            visible_done = (await cur.fetchone())["c"]
            cur = await db.execute(
                """SELECT COUNT(*) AS c FROM findings f
                   JOIN scans s ON s.id=f.scan_id
                   WHERE s.deleted_at IS NULL"""
            )
            visible_findings = (await cur.fetchone())["c"]

            cur = await db.execute(
                """SELECT * FROM scans WHERE deleted_at IS NULL
                   ORDER BY id DESC LIMIT 8"""
            )
            recent = [dict(r) for r in await cur.fetchall()]
            cur = await db.execute(
                """SELECT * FROM scans
                   WHERE status IN ('queued','running') AND deleted_at IS NULL
                   ORDER BY id"""
            )
            active = [dict(r) for r in await cur.fetchall()]

            # Per-site rollup for dashboard cards
            cur = await db.execute(
                """SELECT target_url, mode, status, id, started_at, finished_at, progress, score, grade
                   FROM scans WHERE deleted_at IS NULL ORDER BY id DESC"""
            )
            by_host: dict = {}
            for r in await cur.fetchall():
                d = dict(r)
                u = d.get("target_url") or ""
                host = u.split("/")[2].lower() if "://" in u else u.lower()
                if host and host not in by_host:
                    by_host[host] = d
            sites = list(by_host.values())[:12]
            scored = await self._score_rows(db)
            for site in sites:
                host = host_of(site.get("target_url"))
                history = [r for r in scored if r["host"] == host]
                latest = history[-1] if history else None
                previous = history[-2] if len(history) > 1 else None
                site.update({
                    "host": host,
                    "score": latest["score"] if latest else None,
                    "grade": latest["grade"] if latest else None,
                    "score_scan_id": latest["id"] if latest else None,
                    "previous_score": previous["score"] if previous else None,
                    "score_delta": latest["score"] - previous["score"] if previous else None,
                })

            return {
                "sites_scanned": life.get("scans_done", 0),
                "findings_total": life.get("findings_total", 0),
                "critical_high": life.get("critical_high", 0),
                "sites_unique": life.get("sites_unique", 0),
                "history_done": visible_done,
                "history_findings": visible_findings,
                "recent": recent,
                "active": active,
                "sites": sites,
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


    @staticmethod
    async def _save_score(conn: aiosqlite.Connection, scan_id: int) -> dict:
        cur = await conn.execute(
            "SELECT severity, status FROM findings WHERE scan_id=?", (scan_id,)
        )
        result = calculate_score([dict(r) for r in await cur.fetchall()])
        await conn.execute(
            "UPDATE scans SET score=?, grade=? WHERE id=?",
            (result["score"], result["grade"], scan_id),
        )
        return result

    async def complete_scan(self, scan_id: int, **fields: Any) -> dict:
        '''Mark a scan done and store its score in the same transaction.'''
        async with self._conn() as conn:
            await self._prepare(conn)
            await conn.execute("BEGIN IMMEDIATE")
            result = await self._save_score(conn, scan_id)
            fields["status"] = "done"
            cols = ", ".join(f"{k}=?" for k in fields)
            await conn.execute(
                f"UPDATE scans SET {cols} WHERE id=?",
                list(fields.values()) + [scan_id],
            )
            await conn.commit()
            return result

    async def set_finding_status(self, finding_id: int, status: str) -> Optional[dict]:
        async with self._conn() as conn:
            await self._prepare(conn)
            await conn.execute("BEGIN IMMEDIATE")
            cur = await conn.execute(
                '''SELECT f.id, f.scan_id, s.status AS scan_status, s.deleted_at
                   FROM findings f JOIN scans s ON s.id=f.scan_id
                   WHERE f.id=?''',
                (finding_id,),
            )
            row = await cur.fetchone()
            if not row or row["deleted_at"]:
                return None
            await conn.execute(
                "UPDATE findings SET status=? WHERE id=?", (status, finding_id)
            )
            result = None
            if row["scan_status"] == "done":
                result = await self._save_score(conn, row["scan_id"])
            await conn.commit()
            return {
                "id": finding_id,
                "scan_id": row["scan_id"],
                "status": status,
                "score": result["score"] if result else None,
                "grade": result["grade"] if result else None,
                "score_details": result,
            }

    @staticmethod
    async def _score_rows(conn: aiosqlite.Connection, host: Optional[str] = None) -> list[dict]:
        cur = await conn.execute(
            '''SELECT id, target_url, mode, status, started_at, finished_at, score, grade
               FROM scans
               WHERE deleted_at IS NULL AND status='done' AND score IS NOT NULL
               ORDER BY COALESCE(finished_at, started_at), id'''
        )
        out = []
        wanted = host_of(host) if host is not None else None
        for row in await cur.fetchall():
            d = dict(row)
            d["host"] = host_of(d["target_url"])
            if wanted is None or d["host"] == wanted:
                out.append(d)
        return out

    async def score_history(self, host: Optional[str] = None) -> list[dict]:
        async with self._conn() as conn:
            await self._prepare(conn)
            return await self._score_rows(conn, host)


db = Database()
