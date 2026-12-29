"""Лёгкая фоновая слежка за изменениями разрешённых сайтов."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import ipaddress
import json
import logging
import re
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit
from xml.etree import ElementTree

import httpx
from cryptography import x509

from . import notify, tools
from .database import db
from .security import host_matches_allowlist, normalize_host, resolve_host_ips, validate_scan_target

log = logging.getLogger("uvicorn.error")

INTERVALS = (1, 3, 6, 12, 24)
MANUAL_COOLDOWN = 60
REQUEST_INTERVAL = 0.5
FLAP_COOLDOWN = 3600
MAX_ALERTS_PER_HOUR = 4
RETRY_SKIPPED = 300

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "cross-origin-opener-policy": "Cross-Origin-Opener-Policy",
    "cross-origin-resource-policy": "Cross-Origin-Resource-Policy",
}
TECH_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
SENSITIVE_PATHS = ("/.git/HEAD", "/.env", "/backup.zip", "/phpinfo.php", "/admin")
NOISY_PLUGINS = {
    "Allow", "Country", "IP", "Script", "Title", "UncommonHeaders", "Cookies",
    "Email", "Meta-Refresh", "HTTPServer", "RedirectLocation", "X-Frame-Options",
    "Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
    "X-XSS-Protection", "Frame", "MetaGenerator",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS monitor_hosts (
 host TEXT PRIMARY KEY,
 enabled INTEGER NOT NULL DEFAULT 1,
 last_check REAL,
 next_check REAL,
 status TEXT NOT NULL DEFAULT 'unknown',
 message TEXT NOT NULL DEFAULT '',
 alert_state TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS monitor_snapshots (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 host TEXT NOT NULL,
 checked_at TEXT NOT NULL,
 data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS monitor_snapshots_host ON monitor_snapshots(host,id);
CREATE TABLE IF NOT EXISTS monitor_changes (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 host TEXT NOT NULL,
 created_at TEXT NOT NULL,
 key TEXT NOT NULL,
 message TEXT NOT NULL,
 confidence TEXT NOT NULL DEFAULT 'high',
 notification TEXT NOT NULL DEFAULT 'pending'
);
CREATE INDEX IF NOT EXISTS monitor_changes_host ON monitor_changes(host,id);
CREATE TABLE IF NOT EXISTS monitor_alerts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 host TEXT NOT NULL,
 sent_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS monitor_alerts_host ON monitor_alerts(host,sent_at);
"""


class MonitorError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


class SkipCheck(Exception):
    pass


class BlockedTarget(SkipCheck):
    pass


class DNSFailure(Exception):
    pass


class TargetRateLimited(SkipCheck):
    def __init__(self, delay: int):
        super().__init__("Сайт ограничил частоту запросов (HTTP 429)")
        self.delay = delay


def dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def iso(ts: float | None = None) -> str | None:
    if ts is None:
        return None
    return datetime.fromtimestamp(ts, timezone.utc).isoformat()


async def query(sql: str, args=()) -> list[dict]:
    async with db._conn() as conn:
        await db._prepare(conn)
        cur = await conn.execute(sql, args)
        rows = [dict(r) for r in await cur.fetchall()]
        await cur.close()
        return rows


async def execute(sql: str, args=()) -> int:
    async with db._conn() as conn:
        await db._prepare(conn)
        cur = await conn.execute(sql, args)
        await conn.commit()
        last = cur.lastrowid
        await cur.close()
        return last or 0


_initialized_path = None


async def init() -> None:
    global _initialized_path
    if _initialized_path == db.path:
        return
    async with db._conn() as conn:
        await db._prepare(conn)
        await conn.executescript(SCHEMA)
        await conn.commit()
    _initialized_path = db.path


async def ensure_host(host: str) -> dict:
    await init()
    await execute("INSERT OR IGNORE INTO monitor_hosts(host) VALUES(?)", (host,))
    return (await query("SELECT * FROM monitor_hosts WHERE host=?", (host,)))[0]


async def interval_hours() -> int:
    try:
        value = int(await db.get_setting("monitor_interval_hours", "6"))
        return value if value in INTERVALS else 6
    except (TypeError, ValueError):
        return 6


async def allowlist() -> list[str]:
    return [r["host"] for r in await db.list_allowlist()]


def bare_host(url: str) -> str:
    try:
        return normalize_host(urlsplit(url if "://" in url else "//" + url).hostname or "")
    except ValueError:
        return ""


async def scan_running(host: str) -> bool:
    rows = await query("SELECT target_url FROM scans WHERE status IN ('running','queued') AND deleted_at IS NULL")
    h = normalize_host(host)
    for row in rows:
        other = bare_host(row["target_url"])
        if other and (other == h or other.endswith("." + h) or h.endswith("." + other)):
            return True
    return False


def origin(url: str) -> str:
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "/", "", ""))


def netloc(host: str, port: int | None, scheme: str) -> str:
    h = host.encode("idna").decode("ascii")
    if ":" in h:
        h = "[" + h + "]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{h}:{port}"
    return h


def parse_whatweb(raw: str) -> list[str] | None:
    # WhatWeb may emit either a pretty-printed JSON array or separate JSON lines.
    decoder = json.JSONDecoder()
    found = False
    result: set[str] = set()
    i = 0
    while i < len(raw):
        if raw[i] not in "[{":
            i += 1
            continue
        try:
            data, end = decoder.raw_decode(raw, i)
        except ValueError:
            i += 1
            continue
        i = end
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("plugins"), dict):
                continue
            found = True
            for name, meta in entry["plugins"].items():
                if name in NOISY_PLUGINS:
                    continue
                versions = meta.get("version") if isinstance(meta, dict) else None
                ver = str(versions[0]) if isinstance(versions, list) and versions else ""
                result.add((name + (" " + ver if ver else ""))[:120])
    if found:
        return sorted(result)[:60]
    return None


class Collector:
    def __init__(self, host: str, previous: dict | None):
        self.host = host
        self.previous = previous or {}
        self.delay = REQUEST_INTERVAL
        self.last_request = 0.0
        self.client: httpx.AsyncClient | None = None

    async def guard(self) -> list[str]:
        from .tasks import scan_manager
        while scan_manager.vacuuming:
            await asyncio.sleep(0.1)
        allowed = await allowlist()
        if self.host not in allowed:
            raise SkipCheck("Хост удалён из белого списка")
        row = await query("SELECT enabled FROM monitor_hosts WHERE host=?", (self.host,))
        if row and not row[0]["enabled"]:
            raise SkipCheck("Слежка за хостом отключена")
        if await scan_running(self.host):
            raise SkipCheck("Пропущено: выполняется полное сканирование этого сайта")
        return allowed

    async def validate(self, url: str) -> str:
        allowed = await self.guard()
        try:
            p = urlsplit(url)
            if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password:
                raise BlockedTarget("Недопустимый адрес")
            p.port
        except ValueError:
            raise BlockedTarget("Недопустимый адрес") from None
        if not host_matches_allowlist(p.hostname, allowed):
            raise BlockedTarget("Адрес не входит в белый список")
        ok, err, _ = await asyncio.to_thread(validate_scan_target, url, allowed)
        if not ok:
            if err == "Не удалось разрешить DNS хоста":
                raise DNSFailure(err)
            raise BlockedTarget(err)
        ips = await asyncio.to_thread(resolve_host_ips, p.hostname)
        if not ips:
            raise DNSFailure("Не удалось разрешить DNS хоста")
        from .security import is_blocked_ip
        if any(is_blocked_ip(ip) for ip in ips):
            raise BlockedTarget("DNS указывает на внутренний адрес — запрещено")
        ips.sort(key=lambda x: ipaddress.ip_address(x).version != 4)
        return ips[0]

    async def pace(self) -> None:
        wait = self.delay - (time.monotonic() - self.last_request)
        if wait > 0:
            await asyncio.sleep(wait)
        await monitor.reserve_request()
        self.last_request = time.monotonic()

    async def request(self, url: str, method: str = "GET", read_body: bool = False) -> dict:
        await self.pace()
        ip = await self.validate(url)
        p = urlsplit(url)
        host = p.hostname or ""
        if await scan_running(normalize_host(host)):
            raise SkipCheck("Пропущено: выполняется полное сканирование этого сайта")
        authority = netloc(host, p.port, p.scheme)
        ip_authority = netloc(ip, p.port, p.scheme)
        pinned = urlunsplit((p.scheme, ip_authority, p.path or "/", p.query, ""))
        assert self.client is not None
        self.client.cookies.clear()
        headers = {
            "Host": authority,
            "User-Agent": "BLACKBOX-SCANNER/1.0 (monitor)",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        async with self.client.stream(
            method, pinned, headers=headers, extensions={"sni_hostname": host.encode("idna").decode("ascii")}
        ) as r:
            if r.status_code == 429:
                try:
                    delay = int(r.headers.get("retry-after", "300"))
                except ValueError:
                    delay = 300
                raise TargetRateLimited(max(60, min(delay, 3600)))
            body = bytearray()
            if read_body:
                async for chunk in r.aiter_bytes():
                    body.extend(chunk[: max(0, 65536 - len(body))])
                    if len(body) >= 65536:
                        break
            return {
                "status": r.status_code,
                "headers": {k.lower(): v for k, v in r.headers.items()},
                "body": bytes(body),
            }

    async def page(self, start: str) -> tuple[dict, str, list]:
        current = start
        chain = []
        seen = set()
        for _ in range(6):
            r = await self.request(current, "GET", read_body=False)
            location = r["headers"].get("location")
            if r["status"] not in (301, 302, 303, 307, 308) or not location:
                return r, current, chain
            nxt = urljoin(current, location)
            seen.add(current)
            entry = {"url": current, "status": r["status"], "location": nxt}
            chain.append(entry)
            if nxt in seen:
                entry["blocked"] = "Цикл перенаправлений"
                return r, current, chain
            try:
                await self.validate(nxt)
            except (BlockedTarget, DNSFailure) as e:
                # Preserve root-host cancellation/skip semantics.
                await self.guard()
                entry["blocked"] = str(e)
                return r, current, chain
            current = nxt
        entry = chain[-1] if chain else None
        if entry is not None:
            entry["blocked"] = "Слишком много перенаправлений"
        return r, current, chain

    async def start_url(self) -> str:
        if self.previous.get("start_url") and self.previous.get("http"):
            return self.previous["start_url"]
        rows = await query("SELECT target_url FROM scans ORDER BY id DESC")
        for row in rows:
            try:
                p = urlsplit(row["target_url"])
                if normalize_host(p.hostname or "") == normalize_host(self.host) and p.scheme in ("http", "https"):
                    return urlunsplit((p.scheme, netloc(p.hostname or self.host, p.port, p.scheme), "/", "", ""))
            except ValueError:
                continue
        host = self.host.removeprefix("*.")
        return "https://" + netloc(host, None, "https") + "/"

    async def certificate(self, url: str) -> dict | None:
        await self.pace()
        ip = await self.validate(url)
        p = urlsplit(url)
        host = p.hostname or self.host
        port = p.port or 443

        def fetch():
            # Only read the presented certificate, including expired/self-signed ones.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as wrapped:
                    der = wrapped.getpeercert(binary_form=True)
            if not der:
                return None
            cert = x509.load_der_x509_certificate(der)
            return {
                "issuer": cert.issuer.rfc4514_string(),
                "expires": cert.not_valid_after_utc.isoformat(),
                "fingerprint": hashlib.sha256(der).hexdigest(),
            }

        try:
            return await asyncio.to_thread(fetch)
        except (OSError, ValueError, ssl.SSLError):
            return None

    async def file_info(self, url: str) -> dict | None:
        try:
            r = await self.request(url, "GET", read_body=True)
        except (httpx.HTTPError, OSError):
            return None
        status = r["status"]
        content = r["body"].replace(b"\r\n", b"\n").strip()
        return {
            "status": status,
            "hash": hashlib.sha256(content).hexdigest() if status == 200 else None,
        }

    async def path_status(self, url: str) -> int | None:
        try:
            r = await self.request(url, "HEAD")
            if r["status"] in (405, 501):
                r = await self.request(url, "GET", read_body=False)
            return r["status"]
        except (httpx.HTTPError, OSError):
            return None

    async def whatweb(self, url: str) -> dict:
        prev = self.previous
        if await db.get_setting("tool_enabled_whatweb", "1") != "1":
            return {"items": prev.get("whatweb"), "source": prev.get("whatweb_source"),
                    "at": prev.get("whatweb_at")}
        try:
            cp = tools._cache_path("whatweb", url)
            if cp.exists() and time.time() - cp.stat().st_mtime < tools.CACHE_TTL:
                cached = json.loads(cp.read_text())
                items = parse_whatweb(cached.get("raw", ""))
                if items is not None:
                    return {"items": items, "source": "scan", "at": cp.stat().st_mtime}
        except (OSError, ValueError, TypeError):
            pass
        # Reuse the monitor's own recent passive fingerprint for up to 24 hours.
        if prev.get("whatweb") is not None and time.time() - float(prev.get("whatweb_at") or 0) < tools.CACHE_TTL:
            return {"items": prev["whatweb"], "source": prev.get("whatweb_source"), "at": prev.get("whatweb_at")}
        if tools.tool_available("whatweb"):
            await self.pace()
            await self.validate(url)
            code, out, _ = await tools.run_cmd([
                tools.TOOL_PATHS["whatweb"], "--color=never", "-a", "1",
                "--follow-redirect=never", "--max-threads=1", "--open-timeout", "3",
                "--read-timeout", "3", "--log-json=-", url,
            ], 7)
            if code == 0:
                items = parse_whatweb(out)
                if items is not None:
                    return {"items": items, "source": "passive", "at": time.time()}
        return {"items": prev.get("whatweb"), "source": prev.get("whatweb_source"),
                "at": prev.get("whatweb_at")}

    async def ports(self, url: str) -> list[int] | None:
        if await db.get_setting("tool_enabled_nmap", "1") != "1" or not tools.tool_available("nmap"):
            return None
        await self.pace()
        ip = await self.validate(url)
        argv = [
            tools.TOOL_PATHS["nmap"], "-sT", "-Pn", "-n", "--open",
            "--top-ports", "100", "-T4", "--max-retries", "1",
            "--max-rate", "30", "--host-timeout", "20s", "-oX", "-",
        ]
        if ipaddress.ip_address(ip).version == 6:
            argv.append("-6")
        argv.append(ip)
        # Abort a running lightweight port check if a full scan of the host starts.
        task = asyncio.create_task(tools.run_cmd(argv, 25))
        try:
            while not task.done():
                await asyncio.wait({task}, timeout=1)
                await self.guard()
            code, out, _ = await task
        finally:
            if not task.done():
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        if code != 0:
            return None
        try:
            root = ElementTree.fromstring(out)
        except ElementTree.ParseError:
            return None
        hosts = root.findall("host")
        if not hosts or any(h.get("timedout") == "true" for h in hosts):
            return None
        ports = []
        for port in root.findall(".//port"):
            state = port.find("state")
            if state is not None and state.get("state") == "open":
                ports.append(int(port.get("portid", "0")))
        return sorted(set(ports))

    async def collect(self) -> dict:
        enabled = await db.get_setting("obfuscation_enabled", "0")
        if enabled == "1":
            try:
                configured = max(0, min(2000, int(await db.get_setting("obfuscation_delay_ms", "0") or 0)))
                self.delay = max(self.delay, configured / 1000)
            except ValueError:
                pass
        power = await db.get_setting("scan_power", "2")
        if power == "1":
            self.delay = max(self.delay, 1.0)

        start = await self.start_url()
        prev = self.previous
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(6.0, connect=5.0),
            follow_redirects=False,
            trust_env=False,
            limits=httpx.Limits(max_keepalive_connections=0),
        ) as client:
            self.client = client
            try:
                try:
                    response, final, chain = await self.page(start)
                except (httpx.HTTPError, OSError):
                    if prev.get("http") or not start.startswith("https://"):
                        raise
                    # A first check may discover an HTTP-only site.
                    start = "http://" + start[len("https://"):]
                    response, final, chain = await self.page(start)
            except (httpx.HTTPError, OSError, DNSFailure) as e:
                error = "Не удалось разрешить DNS хоста" if isinstance(e, DNSFailure) else "Сайт не отвечает"
                result = copy.deepcopy(prev) if prev else {}
                result.update({"start_url": start, "reachable": False, "error": error})
                if prev.get("port_pending"):
                    result["port_pending"] = {}
                return result

            headers = response["headers"]
            snap = {
                "start_url": start,
                "reachable": True,
                "error": "",
                "http": {"status": response["status"], "final_url": final, "redirects": chain},
                "security_headers": sorted(h for h in SECURITY_HEADERS if headers.get(h)),
                "tech": {h: " ".join(headers[h].split())[:200] for h in TECH_HEADERS if headers.get(h)},
            }
            base = origin(final)

            files = {}
            for name, path in (("robots.txt", "/robots.txt"), ("security.txt", "/.well-known/security.txt")):
                info = await self.file_info(urljoin(base, path))
                if name == "security.txt" and info and info["status"] in (404, 410):
                    alternative = await self.file_info(urljoin(base, "/security.txt"))
                    if alternative and alternative["status"] == 200:
                        info = {**alternative, "path": "/security.txt"}
                    elif alternative is None:
                        info = None
                if info is None:
                    info = copy.deepcopy((prev.get("files") or {}).get(name))
                if info is not None:
                    files[name] = info
            snap["files"] = files

            paths = {}
            for path in SENSITIVE_PATHS:
                status = await self.path_status(urljoin(base, path))
                if status is None:
                    status = (prev.get("paths") or {}).get(path)
                if status is not None:
                    paths[path] = status
            snap["paths"] = paths

            tls_url = next((u for u in [final, start] if urlsplit(u).scheme == "https"), None)
            if tls_url is None:
                # HTTP sites may still expose HTTPS; avoid repeating a failed probe too often.
                last_tls = float(prev.get("tls_checked_at") or 0)
                if prev.get("tls") or not last_tls or time.time() - last_tls >= 86400:
                    tls_url = "https://" + netloc(urlsplit(start).hostname or self.host, None, "https") + "/"
            tls = None
            snap["tls_checked_at"] = prev.get("tls_checked_at")
            if tls_url:
                tls = await self.certificate(tls_url)
                snap["tls_checked_at"] = time.time()
            snap["tls"] = tls or copy.deepcopy(prev.get("tls"))
            snap["tls_expiry"] = expiry_state(snap["tls"])

            ww = await self.whatweb(final)
            snap.update({"whatweb": ww["items"], "whatweb_source": ww["source"], "whatweb_at": ww["at"]})

            observed = await self.ports(start)
            snap["ports_confidence"] = "low"
            snap["ports_observed"] = observed
            old_ports = prev.get("ports")
            pending = dict(prev.get("port_pending") or {})
            if observed is None:
                snap["ports"] = old_ports
                snap["port_pending"] = {}
            elif old_ports is None:
                snap["ports"] = observed
                snap["port_pending"] = {}
            else:
                stable = set(old_ports)
                current = set(observed)
                new_pending = {}
                for port in sorted(stable ^ current):
                    key = str(port)
                    count = int(pending.get(key, 0)) + 1
                    if count >= 2:
                        if port in current:
                            stable.add(port)
                        else:
                            stable.discard(port)
                    else:
                        new_pending[key] = count
                snap["ports"] = sorted(stable)
                snap["port_pending"] = new_pending
            await self.guard()
            return snap


def expiry_state(tls: dict | None) -> str | None:
    if not tls:
        return None
    try:
        remaining = datetime.fromisoformat(tls["expires"]).timestamp() - time.time()
    except (KeyError, ValueError, TypeError):
        return None
    if remaining < 0:
        return "expired"
    if remaining <= 14 * 86400:
        return "soon"
    return "ok"


def accessible(status) -> bool:
    return isinstance(status, int) and 200 <= status < 300


def flatten(s: dict) -> dict:
    out = {"reachable": bool(s.get("reachable"))}
    if s.get("http"):
        out["http.status"] = s["http"].get("status")
        out["http.redirects"] = [
            {"status": r.get("status"), "location": r.get("location")}
            for r in s["http"].get("redirects", [])
        ]
        headers = set(s.get("security_headers") or [])
        for h in SECURITY_HEADERS:
            out["header:" + h] = h in headers
        tech = s.get("tech") or {}
        for h in TECH_HEADERS:
            out["tech:" + h] = tech.get(h, "")
    if s.get("tls"):
        out["tls"] = s["tls"]
        if s.get("tls_expiry"):
            out["tls_expiry"] = s["tls_expiry"]
    if s.get("whatweb") is not None:
        out["whatweb"] = s["whatweb"]
    for name, value in (s.get("files") or {}).items():
        out["file:" + name] = value
    for path, value in (s.get("paths") or {}).items():
        out["path:" + path] = {"status": value}
    if s.get("ports") is not None:
        for port in s["ports"]:
            out["port:" + str(port)] = True
    return out


def describe(key: str, before, after) -> str:
    if key == "reachable":
        return "сайт снова доступен" if after else "сайт недоступен"
    if key == "http.status":
        if isinstance(after, int) and after >= 500:
            return f"сайт недоступен (HTTP {before} → {after})"
        return f"HTTP-статус изменился: {before} → {after}"
    if key == "http.redirects":
        route = " → ".join(f'{r["status"]} {r["location"]}' for r in (after or []))
        return "изменилась цепочка перенаправлений" + (f": {route}" if route else " (теперь без перенаправлений)")
    if key.startswith("header:"):
        name = SECURITY_HEADERS.get(key[7:], key[7:])
        return f"появился заголовок {name}" if after else f"пропал заголовок {name}"
    if key.startswith("tech:"):
        name = "Server" if key[5:] == "server" else key[5:]
        return f"изменился {name}: {before or 'нет'} → {after or 'нет'}"
    if key == "whatweb":
        a, b = set(before or []), set(after or [])
        parts = []
        if b - a:
            parts.append("добавлено " + ", ".join(sorted(b - a)))
        if a - b:
            parts.append("пропало " + ", ".join(sorted(a - b)))
        return "изменились технологии" + (": " + "; ".join(parts) if parts else "")
    if key == "tls":
        if not before:
            return "обнаружен TLS-сертификат"
        if not after:
            return "пропал TLS-сертификат"
        return f'сертификат сменился (издатель: {after.get("issuer", "—")}; действует до {str(after.get("expires", "—"))[:10]})'
    if key == "tls_expiry":
        if after == "expired":
            return "срок действия сертификата истёк"
        if after == "soon":
            return "срок действия сертификата истекает менее чем через 14 дней"
        return "сертификат обновлён, срок действия восстановлен"
    if key.startswith("file:"):
        return f"изменился файл {key[5:]}"
    if key.startswith("path:"):
        path = key[5:]
        a, b = (before or {}).get("status"), (after or {}).get("status")
        if accessible(b) and not accessible(a):
            return f"стал доступен путь {path} (HTTP {b})"
        if accessible(a) and not accessible(b):
            return f"путь {path} больше не доступен (HTTP {b})"
        return f"статус пути {path} изменился: HTTP {a} → {b}"
    if key.startswith("port:"):
        port = key[5:]
        return f"новый порт {port} (подтверждено)" if after else f"порт {port} закрыт (подтверждено)"
    return "изменилось состояние сайта"


def compare(previous: dict | None, current: dict) -> list[dict]:
    if not previous:
        return []
    changes = []

    def add(key, a, b):
        changes.append({
            "key": key, "before": a, "after": b, "message": describe(key, a, b),
            "confidence": "low" if key.startswith("port:") else "high",
        })

    if bool(previous.get("reachable")) != bool(current.get("reachable")):
        add("reachable", bool(previous.get("reachable")), bool(current.get("reachable")))
    if not current.get("reachable") or not previous.get("http"):
        return changes

    a, b = flatten(previous), flatten(current)
    for key in sorted(set(a) | set(b)):
        if key == "reachable":
            continue
        if key.startswith("port:"):
            x, y = bool(a.get(key, False)), bool(b.get(key, False))
            if previous.get("ports") is not None and current.get("ports") is not None and x != y:
                add(key, x, y)
            continue
        # First successful collection of a component establishes its baseline.
        if key not in a or key not in b:
            if key == "tls" and key in b and previous.get("tls_checked_at"):
                add(key, None, b[key])
            continue
        x, y = a[key], b[key]
        if key == "whatweb" and previous.get("whatweb_source") != current.get("whatweb_source"):
            continue
        if key.startswith("path:"):
            # Ignore switches between two unavailable responses (e.g. 403 and 404).
            if accessible(x.get("status")) == accessible(y.get("status")):
                continue
        if x != y:
            add(key, x, y)
    return changes


def panel_button() -> list[dict]:
    url = notify.public_url()
    return [{"text": "Открыть панель", "url": url + "/#monitor"}] if url else []


async def save_alert_state(host: str, state: dict) -> None:
    await execute("UPDATE monitor_hosts SET alert_state=? WHERE host=?", (dumps(state), host))


async def mark_changes(ids: list[int], status: str) -> None:
    if not ids:
        return
    placeholders = ",".join("?" for _ in ids)
    await execute(f"UPDATE monitor_changes SET notification=? WHERE id IN ({placeholders})", (status, *ids))


async def deliver(host: str) -> bool:
    rows = await query("SELECT * FROM monitor_hosts WHERE host=?", (host,))
    if not rows:
        return False
    state = json.loads(rows[0]["alert_state"] or "{}")
    pending = state.get("pending") or {}
    if not pending:
        return False
    if host not in await allowlist() or not rows[0]["enabled"]:
        return False

    cfg = await notify.tg_config()
    if not cfg["enabled"] or cfg.get("muted") or not cfg["token"] or not cfg["chat_id"]:
        for item in pending.values():
            await mark_changes(item.get("ids", []), "disabled")
        state["pending"] = {}
        await save_alert_state(host, state)
        return False

    now = time.time()
    if float(state.get("retry_at") or 0) > now:
        return False
    last = state.setdefault("last", {})
    ready = {
        key: item for key, item in pending.items()
        if now - float(last.get(key) or 0) >= FLAP_COOLDOWN
    }
    for key, item in pending.items():
        if key not in ready:
            await mark_changes(item.get("ids", []), "suppressed")
    if not ready:
        return False

    count = (await query(
        "SELECT COUNT(*) AS n FROM monitor_alerts WHERE host=? AND sent_at>?",
        (host, now - 3600),
    ))[0]["n"]
    if count >= MAX_ALERTS_PER_HOUR:
        for item in ready.values():
            await mark_changes(item.get("ids", []), "capped")
        return False

    items = list(ready.values())
    if len(items) == 1:
        lines = [f'<b>🔔 Изменение на {notify.esc(host, 150)}: {notify.esc(items[0]["message"], 600)}</b>']
    else:
        lines = [f"<b>🔔 Изменение на {notify.esc(host, 150)}</b>", ""]
        for item in items[:12]:
            lines.append("• " + notify.esc(item["message"], 200))
        if len(items) > 12:
            lines.append(f"…и ещё {len(items) - 12}. Полный список — в панели.")
    if any(item["key"].startswith("port:") for item in items):
        lines += ["", "ℹ️ Изменение портов подтверждено двумя проверками подряд. Достоверность низкая: на результаты может влиять прокси."]
    from .telegram_bot import date_text
    lines += ["", "🕐 " + date_text(iso(now))]
    button = panel_button()
    ok, error = await notify.tg_send(
        cfg["token"], cfg["chat_id"], "\n".join(lines),
        {"inline_keyboard": [button]} if button else None,
    )
    if not ok:
        log.warning("Не удалось отправить уведомление слежки: %s", error)
        state["retry_at"] = now + 300
        state["failures"] = int(state.get("failures") or 0) + 1
        if state["failures"] >= 5:
            for item in ready.values():
                await mark_changes(item.get("ids", []), "error")
            for key in ready:
                pending.pop(key, None)
            state["failures"] = 0
        await save_alert_state(host, state)
        return False

    await execute("INSERT INTO monitor_alerts(host,sent_at) VALUES(?,?)", (host, now))
    await execute("DELETE FROM monitor_alerts WHERE sent_at<?", (now - 86400,))
    for key, item in ready.items():
        last[key] = now
        await mark_changes(item.get("ids", []), "sent")
        pending.pop(key, None)
    state["last"] = {k: v for k, v in last.items() if now - float(v) < 86400}
    state["pending"] = pending
    state.pop("retry_at", None)
    state.pop("failures", None)
    await save_alert_state(host, state)
    return True


class Monitor:
    def __init__(self):
        self.task: asyncio.Task | None = None
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self.queued: set[str] = set()
        self.current: str | None = None
        self.wake: asyncio.Event | None = None
        self.request_times: list[float] = []
        self.manual_at: dict[str, float] = {}

    async def reserve_request(self) -> None:
        # Global limiter shared by all monitored hosts.
        while True:
            now = time.monotonic()
            self.request_times = [t for t in self.request_times if now - t < 60]
            if len(self.request_times) < 60:
                self.request_times.append(now)
                return
            await asyncio.sleep(max(0.1, 60 - (now - self.request_times[0])))

    def start(self) -> None:
        if self.task and not self.task.done():
            return
        self.queue = asyncio.Queue()
        self.queued.clear()
        self.wake = asyncio.Event()
        self.task = asyncio.create_task(self.loop())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
            self.task = None
        self.current = None
        self.queued.clear()

    async def enqueue(self, hosts: list[str], manual: bool = False) -> list[str]:
        await init()
        allowed = await allowlist()
        accepted = []
        now = time.time()
        for host in hosts:
            if host not in allowed:
                if manual:
                    raise MonitorError(400, "Хост не в белом списке")
                continue
            row = await ensure_host(host)
            if not row["enabled"]:
                if manual:
                    raise MonitorError(400, "Слежка за этим хостом отключена")
                continue
            if host in self.queued or self.current == host:
                continue
            if manual:
                recent = max(float(row["last_check"] or 0), self.manual_at.get(host, 0))
                if now - recent < MANUAL_COOLDOWN:
                    continue
                self.manual_at[host] = now
            self.queued.add(host)
            self.queue.put_nowait(host)
            accepted.append(host)
        if self.wake:
            self.wake.set()
        return accepted

    async def check(self, host: str) -> dict:
        row = await ensure_host(host)
        self.current = host
        now = time.time()
        hours = await interval_hours()
        try:
            if host not in await allowlist():
                raise SkipCheck("Хост удалён из белого списка")
            if not row["enabled"]:
                return {"host": host, "skipped": True, "reason": "Слежка за хостом отключена"}
            if await scan_running(host):
                raise SkipCheck("Пропущено: выполняется полное сканирование этого сайта")
            rows = await query(
                "SELECT data FROM monitor_snapshots WHERE host=? ORDER BY id DESC LIMIT 1", (host,)
            )
            previous = json.loads(rows[0]["data"]) if rows else None
            current = await Collector(host, previous).collect()
            collector = Collector(host, previous)
            await collector.guard()
            changes = compare(previous, current)
            checked = time.time()
            status = "ok" if current.get("reachable") else "down"
            if status == "ok" and isinstance((current.get("http") or {}).get("status"), int):
                if current["http"]["status"] >= 500:
                    status = "down"
            next_check = checked + (await interval_hours()) * 3600
            # Confirm first-seen port changes sooner, without running extra checks repeatedly.
            if current.get("port_pending") and not (previous or {}).get("port_pending"):
                next_check = min(next_check, checked + 900)

            state = json.loads((await query(
                "SELECT alert_state FROM monitor_hosts WHERE host=?", (host,)
            ))[0]["alert_state"] or "{}")
            pending = state.setdefault("pending", {})
            async with db._conn() as conn:
                await db._prepare(conn)
                await conn.execute(
                    "INSERT INTO monitor_snapshots(host,checked_at,data) VALUES(?,?,?)",
                    (host, iso(checked), dumps(current)),
                )
                await conn.execute(
                    """DELETE FROM monitor_snapshots WHERE host=? AND id NOT IN
                       (SELECT id FROM monitor_snapshots WHERE host=? ORDER BY id DESC LIMIT 200)""",
                    (host, host),
                )
                for change in changes:
                    cur = await conn.execute(
                        """INSERT INTO monitor_changes(host,created_at,key,message,confidence,notification)
                           VALUES(?,?,?,?,?,'pending')""",
                        (host, iso(checked), change["key"], change["message"], change["confidence"]),
                    )
                    cid = cur.lastrowid
                    await cur.close()
                    key = change["key"]
                    existing = pending.get(key)
                    if existing:
                        existing["after"] = change["after"]
                        existing["message"] = describe(key, existing["before"], change["after"])
                        existing["ids"].append(cid)
                        if existing["before"] == existing["after"]:
                            for old_id in existing["ids"]:
                                await conn.execute(
                                    "UPDATE monitor_changes SET notification='suppressed' WHERE id=?", (old_id,)
                                )
                            pending.pop(key, None)
                    else:
                        pending[key] = {**change, "ids": [cid]}
                await conn.execute(
                    """UPDATE monitor_hosts SET last_check=?,next_check=?,status=?,message=?,alert_state=?
                       WHERE host=?""",
                    (checked, next_check, status, current.get("error") or "", dumps(state), host),
                )
                await conn.commit()
            sent = await deliver(host)
            return {"host": host, "skipped": False, "changes": changes, "sent": sent}
        except SkipCheck as e:
            delay = e.delay if isinstance(e, TargetRateLimited) else RETRY_SKIPPED
            await execute(
                "UPDATE monitor_hosts SET next_check=?,status='skipped',message=? WHERE host=?",
                (time.time() + delay, str(e), host),
            )
            return {"host": host, "skipped": True, "reason": str(e)}
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("Ошибка слежки за %s", host)
            await execute(
                "UPDATE monitor_hosts SET next_check=?,status='error',message=? WHERE host=?",
                (now + hours * 3600, "Не удалось выполнить проверку", host),
            )
            return {"host": host, "skipped": False, "error": True}
        finally:
            self.current = None

    async def loop(self) -> None:
        await init()
        # Let the server finish starting before the first background check.
        try:
            await asyncio.wait_for(self.wake.wait(), timeout=15)
        except asyncio.TimeoutError:
            pass
        while True:
            try:
                if not self.queue.empty():
                    host = self.queue.get_nowait()
                    self.queued.discard(host)
                    try:
                        await self.check(host)
                    finally:
                        self.queue.task_done()
                    continue

                found = False
                for host in await allowlist():
                    row = await ensure_host(host)
                    if row["enabled"] and time.time() >= float(row["next_check"] or 0):
                        await self.check(host)
                        found = True
                        # Give manually requested checks priority.
                        if not self.queue.empty():
                            break
                for host in await allowlist():
                    await deliver(host)
                if found and not self.queue.empty():
                    continue
                self.wake.clear()
                if not self.queue.empty():
                    continue
                try:
                    await asyncio.wait_for(self.wake.wait(), timeout=30)
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("Ошибка фоновой слежки")
                await asyncio.sleep(30)


monitor = Monitor()


async def set_interval(value) -> dict:
    if isinstance(value, bool):
        raise MonitorError(400, "Интервал: 1, 3, 6, 12 или 24 часа")
    try:
        hours = int(value)
    except (TypeError, ValueError, OverflowError):
        raise MonitorError(400, "Интервал: 1, 3, 6, 12 или 24 часа") from None
    if hours not in INTERVALS or (isinstance(value, float) and value != hours):
        raise MonitorError(400, "Интервал: 1, 3, 6, 12 или 24 часа")
    await init()
    await db.set_setting("monitor_interval_hours", str(hours))
    await execute(
        "UPDATE monitor_hosts SET next_check=last_check+? WHERE last_check IS NOT NULL AND status!='skipped'",
        (hours * 3600,),
    )
    if monitor.wake:
        monitor.wake.set()
    return {"interval_hours": hours}


async def set_enabled(host: str, enabled: bool) -> dict:
    await init()
    if host not in await allowlist():
        raise MonitorError(400, "Хост не в белом списке")
    await ensure_host(host)
    await execute("UPDATE monitor_hosts SET enabled=? WHERE host=?", (1 if enabled else 0, host))
    if enabled:
        rows = await query("SELECT data FROM monitor_snapshots WHERE host=? ORDER BY id DESC LIMIT 1", (host,))
        snap = json.loads(rows[0]["data"]) if rows else None
        status = "unknown"
        if snap:
            http_status = (snap.get("http") or {}).get("status")
            status = "ok" if snap.get("reachable") and not (isinstance(http_status, int) and http_status >= 500) else "down"
        await execute(
            """UPDATE monitor_hosts SET status=?,message=?
               WHERE host=? AND status='skipped' AND message='Слежка за хостом отключена'""",
            (status, (snap or {}).get("error") or "", host),
        )
    if monitor.wake:
        monitor.wake.set()
    return {"host": host, "enabled": enabled}


async def overview(host: str | None = None) -> dict:
    await init()
    allowed = await allowlist()
    if host and host not in allowed:
        raise MonitorError(400, "Хост не в белом списке")
    hosts = []
    for h in allowed:
        row = await ensure_host(h)
        last = await query(
            "SELECT id,created_at,message,confidence FROM monitor_changes WHERE host=? ORDER BY id DESC LIMIT 1",
            (h,),
        )
        snaps = await query(
            "SELECT data FROM monitor_snapshots WHERE host=? ORDER BY id DESC LIMIT 1", (h,)
        )
        snap = json.loads(snaps[0]["data"]) if snaps else None
        hosts.append({
            "host": h,
            "enabled": bool(row["enabled"]),
            "last_check": iso(row["last_check"]),
            "next_check": iso(row["next_check"]),
            "status": row["status"],
            "message": row["message"],
            "checking": monitor.current == h or h in monitor.queued,
            "last_change": last[0] if last else None,
            "snapshot": snap,
        })
    timeline = await query(
        "SELECT * FROM monitor_changes" + (" WHERE host=?" if host else "") + " ORDER BY id DESC LIMIT 100",
        (host,) if host else (),
    )
    timeline = [c for c in timeline if c["host"] in allowed]
    return {
        "interval_hours": await interval_hours(),
        "intervals": list(INTERVALS),
        "hosts": hosts,
        "changes": timeline,
        "busy": bool(monitor.current or monitor.queued),
    }
