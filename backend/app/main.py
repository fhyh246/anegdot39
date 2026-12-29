from __future__ import annotations

import asyncio
import json
import mimetypes
import os
import shutil
import time
from typing import Literal, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sse_starlette.sse import EventSourceResponse

from .config import FRONTEND, REPORTS, settings
from .database import db
from .scoring import host_of, report_score
from .reports import build_html_report, build_pdf_report
from .security import (
    create_token,
    decode_token,
    hash_password,
    host_matches_allowlist,
    normalize_host,
    rate_limiter,
    validate_scan_target,
    verify_password,
)
from .tasks import scan_manager
from .remediation import enrich_finding
from .cleanup import cleanup_logs, cleanup_loop, get_retention_days, validate_retention
from .tools import TOOL_PATHS, tool_available
from . import ai
from . import verdict

app = FastAPI(title="BLACKBOX SCANNER", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    username: str
    password: str


class PasswordChangeIn(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8)


class AllowIn(BaseModel):
    host: str
    note: str = ""


class ScanIn(BaseModel):
    url: str
    mode: str = "basic"
    no_cache: bool = False


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def require_auth(request: Request) -> str:
    auth = request.headers.get("Authorization") or ""
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.cookies.get("bbs_token") or ""
    if not token:
        raise HTTPException(401, "Требуется вход")
    sub = decode_token(token)
    if not sub:
        raise HTTPException(401, "Сессия истекла")
    return sub


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if not rate_limiter.allow(_client_key(request)):
        return JSONResponse({"detail": "Слишком много запросов"}, status_code=429)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; manifest-src 'self'; worker-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; connect-src 'self'; base-uri 'self'; form-action 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    # Hide server fingerprint a bit
    if "server" in response.headers:
        del response.headers["server"]
    return response


@app.on_event("startup")
async def startup():
    await db.init()
    await ai.init()
    await verdict.init()
    await scan_manager.start()
    # recover scans left over from a previous server process
    for s_ in (await db.dashboard_stats())["active"]:
        if s_["status"] == "running":
            await db.update_scan(s_["id"], status="error", error="Прерван перезапуском сервера")
            await db.add_log(s_["id"], "Сканирование прервано перезапуском сервера", "warn")
        else:
            await scan_manager.enqueue(s_["id"])
    app.state.cleanup_task = asyncio.create_task(cleanup_loop())
    monitor_module.monitor.start()
    from .telegram_bot import bot
    await bot.restart()


@app.on_event("shutdown")
async def shutdown():
    await verdict.shutdown()
    await ai.shutdown()
    await monitor_module.monitor.stop()
    from .telegram_bot import bot
    await bot.stop()
    task = getattr(app.state, "cleanup_task", None)
    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    await scan_manager.stop()


app.include_router(ai.make_router(require_auth))


@app.post("/api/login")
async def login(body: LoginIn, response: Response, request: Request):
    user = await db.get_user(body.username)
    if not user or not verify_password(body.password, user["password_hash"]):
        await db.audit(body.username, "login_failed", _client_key(request))
        raise HTTPException(401, "Неверный логин или пароль")
    token = create_token(user["username"])
    await db.audit(user["username"], "login", _client_key(request))
    response.set_cookie(
        "bbs_token",
        token,
        httponly=True,
        samesite="lax",
        max_age=settings.session_hours * 3600,
    )
    return {"token": token, "username": user["username"]}


@app.post("/api/logout")
async def logout(response: Response, user: str = Depends(require_auth)):
    response.delete_cookie("bbs_token")
    await db.audit(user, "logout", "")
    return {"ok": True}


@app.get("/api/me")
async def me(user: str = Depends(require_auth)):
    return {"username": user}


@app.post("/api/password")
async def change_password(body: PasswordChangeIn, user: str = Depends(require_auth)):
    row = await db.get_user(user)
    if not row or not verify_password(body.current_password, row["password_hash"]):
        raise HTTPException(400, "Текущий пароль неверен")
    await db.update_password(user, hash_password(body.new_password))
    await db.audit(user, "password_change", "")
    return {"ok": True}


@app.get("/api/dashboard")
async def dashboard(user: str = Depends(require_auth)):
    stats = await db.dashboard_stats()
    # server status
    load = os.getloadavg() if hasattr(os, "getloadavg") else (0, 0, 0)
    mem = _meminfo()
    tools = {name: tool_available(name if name != "testssl" else "testssl") for name in TOOL_PATHS}
    # fix testssl key
    tools = {}
    for name in ("nmap", "whatweb", "httpx", "katana", "nuclei", "nikto", "testssl", "ffuf", "curl"):
        tools[name] = tool_available(name)
    return {
        **stats,
        "server": {
            "load": load,
            "memory": mem,
            "active_scans": scan_manager.active_count,
            "queue_size": scan_manager._queue.qsize(),
        },
        "tools": tools,
    }


@app.get("/api/allowlist")
async def get_allowlist(user: str = Depends(require_auth)):
    return await db.list_allowlist()


@app.post("/api/allowlist")
async def add_allowlist(body: AllowIn, user: str = Depends(require_auth)):
    host = normalize_host(body.host)
    if not host or "/" in host or " " in host:
        raise HTTPException(400, "Укажите домен без схемы и пути, например example.com")
    try:
        item = await db.add_allowlist(host, body.note)
    except Exception as e:
        raise HTTPException(400, f"Не удалось добавить: {e}")
    await monitor_module.init()
    await monitor_module.ensure_host(item["host"])
    await monitor_module.execute("UPDATE monitor_hosts SET enabled=1,next_check=NULL WHERE host=?", (item["host"],))
    await db.audit(user, "allowlist_add", host)
    return item


@app.delete("/api/allowlist/{item_id}")
async def del_allowlist(item_id: int, user: str = Depends(require_auth)):
    await db.remove_allowlist(item_id)
    await db.audit(user, "allowlist_del", str(item_id))
    return {"ok": True}

@app.get("/api/settings")
async def get_settings(user: str = Depends(require_auth)):
    from .tools import TOOL_SETTING_IDS, TOOL_SETTING_LABELS, tool_default
    keys = [
        "obfuscation_enabled",
        "obfuscation_ua",
        "obfuscation_delay_ms",
        "log_verbosity",
        "scan_power",
    ] + [f"tool_enabled_{t}" for t in TOOL_SETTING_IDS]
    raw = await db.get_settings_map(keys)
    tools = {
        t: {
            "id": t,
            "label": TOOL_SETTING_LABELS.get(t, t),
            "enabled": raw.get(f"tool_enabled_{t}", tool_default(t)) == "1",
        }
        for t in TOOL_SETTING_IDS
    }
    return {
        "obfuscation_enabled": raw.get("obfuscation_enabled", "0") == "1",
        "obfuscation_ua": raw.get("obfuscation_ua", "1") == "1",
        "obfuscation_delay_ms": int(raw.get("obfuscation_delay_ms", "0") or 0),
        "log_verbosity": raw.get("log_verbosity", "normal"),
        "scan_power": int(raw.get("scan_power", "2") or 2),
        "log_retention_days": await get_retention_days(),
        "tools": tools,
        "ai_verdict_tg": (await verdict.settings())["tg"],
    }


@app.post("/api/settings")
async def save_settings(body: dict, user: str = Depends(require_auth)):
    from .tools import TOOL_SETTING_IDS
    if "log_retention_days" in body:
        try:
            retention = validate_retention(body["log_retention_days"])
        except ValueError as e:
            raise HTTPException(400, str(e))
        await db.set_setting("log_retention_days", str(retention))
    if "obfuscation_enabled" in body:
        await db.set_setting("obfuscation_enabled", "1" if body.get("obfuscation_enabled") else "0")
    if "obfuscation_ua" in body:
        await db.set_setting("obfuscation_ua", "1" if body.get("obfuscation_ua") else "0")
    if "obfuscation_delay_ms" in body:
        v = max(0, min(2000, int(body.get("obfuscation_delay_ms") or 0)))
        await db.set_setting("obfuscation_delay_ms", str(v))
    if "log_verbosity" in body and body["log_verbosity"] in ("quiet", "normal", "verbose"):
        await db.set_setting("log_verbosity", body["log_verbosity"])
    if "scan_power" in body:
        await db.set_setting("scan_power", str(max(1, min(3, int(body.get("scan_power") or 2)))))
    if "ai_verdict_tg" in body:
        await db.set_setting(verdict.SETTING_TG, "1" if body.get("ai_verdict_tg") else "0")
    if isinstance(body.get("tools"), dict):
        for tid, val in body["tools"].items():
            if tid in TOOL_SETTING_IDS:
                await db.set_setting(f"tool_enabled_{tid}", "1" if val else "0")
    await db.audit(user, "settings_update", str(body)[:200])
    return await get_settings(user)




@app.post("/api/cleanup")
async def cleanup_now(user: str = Depends(require_auth)):
    return await cleanup_logs(user)


# ---- Telegram notifications ----
@app.get("/api/telegram")
async def tg_get(user: str = Depends(require_auth)):
    from .notify import tg_config
    from .telegram_bot import bot
    c = await tg_config()
    tok = c["token"]
    return {
        "enabled": c["enabled"], "chat_id": c["chat_id"], "min_sev": c["min_sev"],
        "on_done": c["on_done"], "has_token": bool(tok),
        "muted": c["muted"],
        "menu_active": bool(c["enabled"] and tok and bot.status()),
        "token_hint": (tok[:6] + "…" + tok[-4:]) if len(tok) > 12 else "",
    }


@app.post("/api/telegram")
async def tg_save(body: dict, user: str = Depends(require_auth)):
    if "token" in body and body["token"] is not None:
        tok = str(body["token"]).strip()
        if tok and (":" not in tok or len(tok) < 30):
            raise HTTPException(400, "Похоже на неверный токен бота (формат 123456:ABC…)")
        await db.set_setting("tg_token", tok)
    if "chat_id" in body:
        await db.set_setting("tg_chat_id", str(body.get("chat_id") or "").strip())
    if "enabled" in body:
        await db.set_setting("tg_enabled", "1" if body.get("enabled") else "0")
    if "muted" in body:
        await db.set_setting("tg_muted", "1" if body.get("muted") else "0")
    if "on_done" in body:
        await db.set_setting("tg_on_done", "1" if body.get("on_done") else "0")
    if body.get("min_sev") in ("Critical", "High", "Medium", "Low", "Informational"):
        await db.set_setting("tg_min_sev", body["min_sev"])
    await db.audit(user, "telegram_update", "")
    from .telegram_bot import bot
    await bot.restart()
    return await tg_get(user)


@app.post("/api/telegram/detect")
async def tg_detect(user: str = Depends(require_auth)):
    from .notify import tg_config, tg_detect_chat
    c = await tg_config()
    if not c["token"]:
        raise HTTPException(400, "Сначала сохраните токен бота")
    try:
        chat_id, name = await tg_detect_chat(c["token"])
    except Exception as e:
        raise HTTPException(400, str(e))
    await db.set_setting("tg_chat_id", chat_id)
    from .telegram_bot import bot
    await bot.restart()
    return {"chat_id": chat_id, "name": name}


@app.post("/api/telegram/test")
async def tg_test(user: str = Depends(require_auth)):
    from .notify import tg_config, tg_send
    c = await tg_config()
    ok, err = await tg_send(c["token"], c["chat_id"], "✅ <b>BLACKBOX SCANNER</b>\nТестовое уведомление. Всё работает.")
    if not ok:
        raise HTTPException(400, f"Не отправилось: {err}")
    return {"ok": True}


@app.post("/api/scans")
async def create_scan(body: ScanIn, user: str = Depends(require_auth)):
    if body.mode not in ("basic", "advanced", "deep"):
        raise HTTPException(400, "Режим: basic | advanced | deep")
    allow = [a["host"] for a in await db.list_allowlist()]
    ok, err, normalized = validate_scan_target(body.url, allow)
    if not ok:
        raise HTTPException(400, err)
    from .tools import SCAN_OPTS, TOOL_SETTING_IDS, tool_default, waves_for_mode
    from .tasks import NO_MODULES_MESSAGE
    enabled = {
        t: (await db.get_setting(f"tool_enabled_{t}", tool_default(t))) == "1"
        for t in TOOL_SETTING_IDS
    }
    token = SCAN_OPTS.set({"tools": enabled})
    try:
        has_steps = bool(waves_for_mode(body.mode))
    finally:
        SCAN_OPTS.reset(token)
    if not has_steps:
        raise HTTPException(400, NO_MODULES_MESSAGE)
    # concurrency soft check
    if scan_manager.active_count >= settings.max_concurrent_scans and scan_manager._queue.qsize() >= 5:
        raise HTTPException(429, "Очередь переполнена, подождите")
    scan_id = await db.create_scan(normalized, body.mode, no_cache=body.no_cache)
    await db.audit(user, "scan_create", f"id={scan_id} url={normalized} mode={body.mode}")
    await scan_manager.enqueue(scan_id)
    return {"id": scan_id, "url": normalized, "mode": body.mode}


@app.get("/api/scans")
async def list_scans(user: str = Depends(require_auth)):
    return await db.list_scans(100)


@app.get("/api/scans/{scan_id}")
async def get_scan(scan_id: int, user: str = Depends(require_auth)):
    scan = await db.get_scan(scan_id)
    if not scan or scan.get("deleted_at"):
        raise HTTPException(404, "Не найдено")
    findings = await db.get_findings(scan_id)
    steps = await db.get_steps(scan_id)
    return {
        "scan": scan,
        "findings": [enrich_finding(f) for f in findings],
        "steps": steps,
        "score": scan.get("score"),
        "grade": scan.get("grade"),
        "score_details": report_score(scan, findings),
        "ai_verdict": await verdict.get_verdict(scan_id),
    }


@app.get("/api/findings/{finding_id}")
async def get_finding(finding_id: int, user: str = Depends(require_auth)):
    async with db._conn() as conn:
        await db._prepare(conn)
        cur = await conn.execute(
            "SELECT f.* FROM findings f JOIN scans s ON s.id=f.scan_id "
            "WHERE f.id=? AND s.deleted_at IS NULL",
            (finding_id,),
        )
        row = await cur.fetchone()
    if row is None:
        raise HTTPException(404, "Находка не найдена")
    return enrich_finding(dict(row))


@app.get("/api/scans/compare/list")
async def compare_list(host: str, user: str = Depends(require_auth)):
    from .scan_diff import list_host_scans
    return {"host": host, "scans": await list_host_scans(host)}


@app.get("/api/scans/{a}/diff/{b}")
async def scans_diff(a: int, b: int, user: str = Depends(require_auth)):
    from .scan_diff import DiffError, compare_scans
    try:
        return await compare_scans(a, b)
    except DiffError as e:
        raise HTTPException(e.status, e.message)


@app.get("/api/scores/history")
async def score_history(host: Optional[str] = None, user: str = Depends(require_auth)):
    points = await db.score_history(host)
    hosts: dict[str, list[dict]] = {}
    for p in points:
        hosts.setdefault(p["host"], []).append(p)
    if host is None:
        return {"hosts": hosts}
    key = host_of(host)
    return {"host": key, "history": points}


class FindingStatusIn(BaseModel):
    status: Literal["confirmed", "potential", "false-positive"]


@app.post("/api/findings/{finding_id}/status")
async def change_finding_status(
    finding_id: int, body: FindingStatusIn, user: str = Depends(require_auth)
):
    result = await db.set_finding_status(finding_id, body.status)
    if result is None:
        raise HTTPException(404, "Не найдено")
    await db.audit(user, "finding_status", f"id={finding_id} status={body.status}")
    return result


@app.delete("/api/scans/{scan_id}")
async def delete_scan(scan_id: int, user: str = Depends(require_auth)):
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Не найдено")
    if scan["status"] in ("queued", "running"):
        scan_manager.request_cancel(scan_id)
    ok = await db.delete_scan(scan_id)
    if not ok:
        raise HTTPException(404, "Не найдено")
    # Soft-delete: leave findings/reports so lifetime stats stay truthful
    await db.audit(user, "scan_delete", str(scan_id))
    return {"ok": True}


@app.post("/api/scans/{scan_id}/cancel")
async def cancel_scan(scan_id: int, user: str = Depends(require_auth)):
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Не найдено")
    if scan["status"] in ("done", "error", "canceled"):
        return {"ok": True, "status": scan["status"]}
    scan_manager.request_cancel(scan_id)
    if scan["status"] == "queued":
        await db.update_scan(scan_id, status="canceled")
    await db.audit(user, "scan_cancel", str(scan_id))
    return {"ok": True}


@app.get("/api/scans/{scan_id}/events")
async def scan_events(scan_id: int, request: Request):
    # auth via query token for EventSource (no custom headers)
    token = request.query_params.get("token") or request.cookies.get("bbs_token") or ""
    if not decode_token(token):
        raise HTTPException(401, "Требуется вход")
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Не найдено")

    async def gen():
        last_log = 0
        seen_findings: set[int] = set()
        while True:
            if await request.is_disconnected():
                break
            s = await db.get_scan(scan_id)
            logs = await db.get_logs(scan_id, last_log)
            findings = await db.get_findings(scan_id)
            steps = await db.get_steps(scan_id)
            if logs:
                last_log = logs[-1]["id"]
            new_findings = [f for f in findings if f["id"] not in seen_findings]
            seen_findings.update(f["id"] for f in new_findings)
            payload = {
                "scan": s,
                "logs": logs,
                "findings": [enrich_finding(f) for f in new_findings],
                "findings_total": len(findings),
                "steps": steps,
            }
            yield {"event": "update", "data": json.dumps(payload, ensure_ascii=False)}
            if s and s["status"] in ("done", "error", "canceled"):
                yield {"event": "done", "data": json.dumps({"status": s["status"]})}
                break
            await asyncio.sleep(0.4)

    return EventSourceResponse(gen())


@app.get("/api/scans/{scan_id}/report.html")
async def report_html(scan_id: int, user: str = Depends(require_auth)):
    path = await build_html_report(scan_id)
    return FileResponse(path, media_type="text/html", filename=path.name)


@app.get("/api/scans/{scan_id}/report.pdf")
async def report_pdf(scan_id: int, user: str = Depends(require_auth)):
    path = await build_pdf_report(scan_id)
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.get("/api/health")
async def health():
    return {"ok": True, "app": settings.app_name}


def _meminfo() -> dict:
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k] = v.strip()
        total = int(info.get("MemTotal", "0 kB").split()[0])
        avail = int(info.get("MemAvailable", "0 kB").split()[0])
        return {"total_mb": total // 1024, "available_mb": avail // 1024}
    except Exception:
        return {}


# PWA files at the root so the service worker can control the whole app.
@app.get("/manifest.webmanifest")
async def pwa_manifest():
    return FileResponse(FRONTEND / "manifest.webmanifest", media_type="application/manifest+json")


@app.get("/sw.js")
async def pwa_service_worker():
    return FileResponse(
        FRONTEND / "sw.js",
        media_type="application/javascript",
        headers={"Cache-Control": "no-store", "Service-Worker-Allowed": "/"},
    )


@app.get("/offline.html")
async def pwa_offline():
    return FileResponse(FRONTEND / "offline.html", media_type="text/html; charset=utf-8")


@app.get("/favicon.ico")
async def favicon():
    return FileResponse(FRONTEND / "icons" / "icon-192.png", media_type="image/png")



from . import monitor as monitor_module


class MonitorSettingsIn(BaseModel):
    interval_hours: int


class MonitorHostIn(BaseModel):
    host: str
    enabled: bool


class MonitorCheckIn(BaseModel):
    host: Optional[str] = None


@app.get("/api/monitor")
async def monitor_overview(host: Optional[str] = None, user: str = Depends(require_auth)):
    try:
        return await monitor_module.overview(host)
    except monitor_module.MonitorError as e:
        raise HTTPException(e.status, e.message)


@app.post("/api/monitor/settings")
async def monitor_settings(body: MonitorSettingsIn, user: str = Depends(require_auth)):
    try:
        result = await monitor_module.set_interval(body.interval_hours)
    except monitor_module.MonitorError as e:
        raise HTTPException(e.status, e.message)
    await db.audit(user, "monitor_settings", str(body.interval_hours))
    return result


@app.post("/api/monitor/host")
async def monitor_host(body: MonitorHostIn, user: str = Depends(require_auth)):
    try:
        result = await monitor_module.set_enabled(body.host, body.enabled)
    except monitor_module.MonitorError as e:
        raise HTTPException(e.status, e.message)
    await db.audit(user, "monitor_host", f"{body.host} enabled={body.enabled}")
    return result


@app.post("/api/monitor/check")
async def monitor_check(body: MonitorCheckIn, user: str = Depends(require_auth)):
    await monitor_module.init()
    allowed = await monitor_module.allowlist()
    if body.host is not None:
        if body.host not in allowed:
            raise HTTPException(400, "Хост не в белом списке")
        hosts = [body.host]
    else:
        hosts = allowed
    ready, skipped = [], []
    for host in hosts:
        row = await monitor_module.ensure_host(host)
        if not row["enabled"]:
            if body.host is not None:
                raise HTTPException(400, "Слежка за этим хостом отключена")
            continue
        if await monitor_module.scan_running(host):
            skipped.append(host)
            if monitor_module.monitor.current != host:
                await monitor_module.execute(
                    "UPDATE monitor_hosts SET status='skipped',message=?,next_check=COALESCE(next_check,?) WHERE host=?",
                    ("Пропущено: выполняется полное сканирование этого сайта",
                     time.time() + monitor_module.RETRY_SKIPPED, host),
                )
            continue
        ready.append(host)
    queued = await monitor_module.monitor.enqueue(ready, manual=True)
    return {"queued": queued, "skipped": skipped}


# static frontend
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("image/png", ".png")
if FRONTEND.exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND)), name="assets")


@app.get("/")
async def index():
    index = FRONTEND / "index.html"
    if not index.exists():
        return HTMLResponse("<h1>BLACKBOX SCANNER</h1><p>frontend missing</p>")
    return FileResponse(index)


@app.get("/{path:path}")
async def spa(path: str):
    # serve static files from frontend; SPA fallback only for app routes
    candidate = FRONTEND / path
    if candidate.is_file() and candidate.resolve().is_relative_to(FRONTEND.resolve()):
        return FileResponse(candidate)
    # File-like or sensitive-looking paths must NOT fall back to index.html
    # (otherwise scanners see false Critical on every SPA).
    name = path.rsplit("/", 1)[-1].lower()
    fileish = (
        "." in name
        or name in {"admin", "administrator", "debug", "console", "graphql", "graphiql", "actuator", "docs", "redoc", "openapi.json"}
        or path.startswith((".git", ".env", ".svn", ".hg", ".aws", ".ssh", "actuator", "wp-"))
        or "/." in f"/{path}"
    )
    if fileish:
        raise HTTPException(404, "Not found")
    index = FRONTEND / "index.html"
    if not index.exists():
        raise HTTPException(404, "Not found")
    return FileResponse(index)
