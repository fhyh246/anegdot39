"""Стабильное сравнение результатов двух сканирований одного сайта."""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .database import db
from .scoring import host_of

SEVERITY = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


class DiffError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


async def _query(sql: str, args=()) -> list[dict]:
    async with db._conn() as conn:
        await db._prepare(conn)
        cur = await conn.execute(sql, args)
        rows = [dict(r) for r in await cur.fetchall()]
        await cur.close()
        return rows


def _check_id(f: dict) -> str:
    for key in ("check_id", "template_id", "template-id"):
        if f.get(key):
            return str(f[key]).strip().lower()
    if str(f.get("tool") or "").startswith("nuclei"):
        try:
            data = json.loads(f.get("evidence") or "")
            if isinstance(data, dict):
                return str(data.get("template-id") or "").strip().lower()
        except (ValueError, TypeError):
            pass
    return ""


def normalize_title(title: str, tool: str = "") -> str:
    text = " ".join(str(title or "").casefold().split())
    text = re.sub(r"\b\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:z|[+-]\d{2}:?\d{2})?", "", text)
    if tool in ("ffuf", "katana", "subfinder"):
        text = re.sub(r"^(обнаружено (?:url|путей).*?|найдено поддоменов):\s*\d+$", r"\1", text)
    if tool == "httpx":
        text = re.sub(r"^(http ответ \d{3})(?:\s+[—–-].*)?$", r"\1", text)
    return text.strip(" .;,")


def _location(raw: str, fallback: str) -> tuple[str, str, str]:
    value = str(raw or fallback or "").strip()
    try:
        if "://" not in value:
            if value.startswith("/"):
                base = urlsplit(fallback)
                value = f"{base.scheme}://{base.netloc}{value}"
            else:
                value = "http://" + value
        p = urlsplit(value)
        host = (p.hostname or "").lower().rstrip(".")
        port = p.port
        if port and not ((p.scheme == "http" and port == 80) or (p.scheme == "https" and port == 443)):
            host = f"{host}:{port}"
        path = unquote(p.path or "/")
        if path != "/":
            path = path.rstrip("/") or "/"
        params = ",".join(sorted({k for k, _ in parse_qsl(p.query, keep_blank_values=True)}))
        return host, path, params
    except ValueError:
        return host_of(fallback), value, ""


def fingerprint(f: dict, target_url: str = "") -> str:
    tool = str(f.get("tool") or "").strip().lower()
    tool = re.sub(r"_(basic|deep)$", "", tool)
    check = _check_id(f)
    host, path, params = _location(str(f.get("url") or ""), target_url)
    # Stable template identifiers survive small changes in displayed titles.
    title = normalize_title(str(f.get("title") or ""), tool)
    if check:
        title = ""
        try:
            evidence = json.loads(f.get("evidence") or "{}")
            if isinstance(evidence, dict) and evidence.get("matcher-name"):
                title = str(evidence["matcher-name"]).strip().lower()
        except (ValueError, TypeError):
            pass
    parts = [tool, check, title, host, path, params]
    return hashlib.sha256(json.dumps(parts, ensure_ascii=False).encode()).hexdigest()[:24]


def _scan_info(s: dict) -> dict:
    return {k: s.get(k) for k in (
        "id", "target_url", "mode", "status", "started_at", "finished_at", "score", "grade"
    )}


async def list_host_scans(host: str) -> list[dict]:
    rows = await _query("SELECT * FROM scans WHERE deleted_at IS NULL ORDER BY id DESC")
    host = host.lower()
    return [_scan_info(s) for s in rows if host_of(s["target_url"]) == host]


async def previous_scan(scan: dict) -> dict | None:
    host = host_of(scan["target_url"])
    rows = await _query(
        "SELECT * FROM scans WHERE deleted_at IS NULL AND status='done' AND id<? ORDER BY id DESC",
        (scan["id"],),
    )
    return next((s for s in rows if host_of(s["target_url"]) == host), None)


async def compare_scans(a: int, b: int) -> dict:
    before = await db.get_scan(a)
    after = await db.get_scan(b)
    if not before or not after or before.get("deleted_at") or after.get("deleted_at"):
        raise DiffError(404, "Сканирование не найдено")
    host = host_of(before["target_url"])
    if host != host_of(after["target_url"]):
        raise DiffError(400, "Можно сравнивать только сканирования одного сайта")
    if a == b:
        raise DiffError(400, "Выберите два разных сканирования")

    async def indexed(s):
        result = {}
        for f in await db.get_findings(s["id"]):
            fp = fingerprint(f, s["target_url"])
            if fp not in result:
                item = {k: f.get(k) for k in ("id", "title", "severity", "url", "tool", "status")}
                item["fingerprint"] = fp
                result[fp] = item
        return result

    old = await indexed(before)
    new = await indexed(after)

    def ordered(items):
        return sorted(items, key=lambda f: (SEVERITY.get(f.get("severity"), 5), f.get("title") or "", f.get("url") or ""))

    groups = {
        "new": ordered(new[k] for k in new.keys() - old.keys()),
        "fixed": ordered(old[k] for k in old.keys() - new.keys()),
        "unchanged": [],
    }
    for k in old.keys() & new.keys():
        item = dict(new[k])
        item["previous_id"] = old[k]["id"]
        item["previous_severity"] = old[k]["severity"]
        groups["unchanged"].append(item)
    groups["unchanged"] = ordered(groups["unchanged"])

    sa, sb = before.get("score"), after.get("score")
    delta = int(sb) - int(sa) if sa is not None and sb is not None else None
    warnings = []
    if before["status"] != "done" or after["status"] != "done":
        warnings.append("Одно из сканирований не завершено, поэтому сравнение может быть неполным.")
    if before["mode"] != after["mode"]:
        warnings.append("Сканирования выполнялись в разных режимах: набор проверок мог отличаться.")
    else:
        old_steps = await db.get_steps(a)
        new_steps = await db.get_steps(b)
        old_done = {s["tool"] for s in old_steps if s["status"] == "done"}
        new_done = {s["tool"] for s in new_steps if s["status"] == "done"}
        if old_done != new_done:
            warnings.append("В этих сканированиях успешно завершились разные проверки. Отсутствие находки не всегда означает, что она исправлена.")
    return {
        "host": host,
        "before": _scan_info(before),
        "after": _scan_info(after),
        **groups,
        "counts": {k: len(v) for k, v in groups.items()},
        "score_delta": delta,
        "warnings": warnings,
    }


async def diff_with_previous(scan_id: int) -> dict | None:
    scan = await db.get_scan(scan_id)
    if not scan:
        return None
    prev = await previous_scan(scan)
    if not prev:
        return None
    return await compare_scans(prev["id"], scan_id)


def delta_text(diff: dict) -> str:
    d = diff.get("score_delta")
    if d is None:
        return "нет данных"
    return f"↑{d}" if d > 0 else f"↓{abs(d)}" if d < 0 else "0"


def score_transition(diff: dict) -> str:
    a = diff["before"].get("score")
    b = diff["after"].get("score")
    return f"{a if a is not None else '—'} → {b if b is not None else '—'}"


def telegram_diff_line(diff: dict) -> str:
    c = diff["counts"]
    a = diff["before"].get("score")
    b = diff["after"].get("score")
    return (
        f"+{int(c['new'])} новых, −{int(c['fixed'])} исправлено, "
        f"оценка {int(a) if a is not None else '—'}→{int(b) if b is not None else '—'}"
    )
