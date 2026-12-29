from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone

import aiosqlite

from .database import db
from .tasks import scan_manager
from .tools import CACHE_DIR, CACHE_TOOLS

log = logging.getLogger("uvicorn.error")

DEFAULT_RETENTION_DAYS = 3
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
CLEANUP_INTERVAL_SECONDS = 6 * 3600
_lock = asyncio.Lock()


def validate_retention(value) -> int:
    error = ValueError("Срок хранения должен быть целым числом от 1 до 3650 дней")
    if isinstance(value, bool):
        raise error
    if isinstance(value, str):
        value = value.strip()
        if not value.isascii() or not value.isdigit():
            raise error
        value = int(value)
    if not isinstance(value, int) or not MIN_RETENTION_DAYS <= value <= MAX_RETENTION_DAYS:
        raise error
    return value


async def get_retention_days() -> int:
    raw = await db.get_setting("log_retention_days", str(DEFAULT_RETENTION_DAYS))
    try:
        return validate_retention(raw)
    except ValueError:
        log.warning("Некорректный срок хранения логов; используется значение по умолчанию: %s дн.", DEFAULT_RETENTION_DAYS)
        return DEFAULT_RETENTION_DAYS


async def _scalar(conn: aiosqlite.Connection, sql: str, args=()):
    cur = await conn.execute(sql, args)
    row = await cur.fetchone()
    await cur.close()
    return row[0] if row else None


async def _db_size(conn: aiosqlite.Connection) -> int:
    return int(await _scalar(conn, "PRAGMA page_count")) * int(await _scalar(conn, "PRAGMA page_size"))


async def _busy(conn: aiosqlite.Connection) -> bool:
    if scan_manager.active_count > 0 or not scan_manager._queue.empty():
        return True
    return bool(await _scalar(conn, "SELECT COUNT(*) FROM scans WHERE status IN ('queued','running')"))


async def cleanup_logs(actor: str = "system") -> dict:
    async with _lock:
        days = await get_retention_days()
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        deleted_logs = 0
        deleted_files = 0
        file_bytes = 0
        vacuumed = False
        skipped_busy = False
        vacuum_error = False

        async with aiosqlite.connect(db.path, isolation_level=None) as conn:
            await conn.execute("PRAGMA foreign_keys=ON")
            before = await _db_size(conn)
            try:
                await conn.execute("BEGIN IMMEDIATE")
                cur = await conn.execute(
                    """DELETE FROM scan_logs
                       WHERE julianday(ts) < julianday(?)
                       AND scan_id NOT IN (
                           SELECT id FROM scans WHERE status IN ('queued','running')
                       )""",
                    (cutoff.isoformat(),),
                )
                deleted_logs = max(0, cur.rowcount)
                await cur.close()
                if await _scalar(conn, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='ai_turns'"):
                    ai_cutoff = datetime.now(timezone.utc) - timedelta(days=min(3, days))
                    await conn.execute(
                        "DELETE FROM ai_turns WHERE julianday(ts) < julianday(?)",
                        (ai_cutoff.isoformat(),),
                    )
                await conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    await conn.execute("ROLLBACK")
                raise

            # The only separately stored per-tool raw output is the host cache.
            # Its entries expire after 24 hours, so anything older than the
            # minimum retention (1 day) can no longer be served to a scan.
            if CACHE_DIR.is_dir():
                for path in CACHE_DIR.iterdir():
                    try:
                        if path.is_symlink() or not path.is_file() or path.suffix != ".json":
                            continue
                        if not any(path.name.startswith(f"{tool}_http") for tool in CACHE_TOOLS):
                            continue
                        st = path.stat()
                        if st.st_mtime < cutoff.timestamp():
                            path.unlink()
                            deleted_files += 1
                            file_bytes += st.st_size
                    except FileNotFoundError:
                        continue
                    except OSError:
                        log.exception("Не удалось удалить старый кэш инструмента: %s", path.name)

            if deleted_logs or deleted_files:
                # Pause starting queued work while compacting the database.
                scan_manager.vacuuming = True
                try:
                    if await _busy(conn):
                        skipped_busy = True
                    else:
                        await conn.execute("VACUUM")
                        vacuumed = True
                        cur = await conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                        await cur.fetchall()
                        await cur.close()
                except aiosqlite.Error:
                    vacuum_error = True
                    log.exception("Не удалось сжать базу данных после очистки логов")
                finally:
                    scan_manager.vacuuming = False
            after = await _db_size(conn)

        freed = max(0, before - after) + file_bytes
        result = {
            "ok": True,
            "retention_days": days,
            "deleted_logs": deleted_logs,
            "deleted_cache_files": deleted_files,
            "freed_bytes": freed,
            "db_bytes_before": before,
            "db_bytes_after": after,
            "vacuumed": vacuumed,
            "vacuum_skipped_busy": skipped_busy,
            "vacuum_error": vacuum_error,
        }
        message = (
            f"Очистка логов (срок хранения {days} дн.): удалено записей {deleted_logs}, "
            f"файлов кэша {deleted_files}; освобождено {freed} байт; "
            f"сжатие базы: {'да' if vacuumed else 'пропущено — есть активные сканы' if skipped_busy else 'ошибка' if vacuum_error else 'не требуется'}"
        )
        log.info(message)
        try:
            await db.audit(actor, "log_cleanup", json.dumps(result, ensure_ascii=False))
        except aiosqlite.Error:
            log.exception("Не удалось записать аудит очистки логов")
        return result


async def cleanup_loop() -> None:
    while True:
        try:
            await cleanup_logs()
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Ошибка автоматической очистки логов")
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
