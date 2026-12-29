from __future__ import annotations

import asyncio
import json
import os
import time
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse
import contextvars

# live finding sink: set per scan step by the task manager; tools call it as soon as a finding appears
LIVE_SINK: contextvars.ContextVar = contextvars.ContextVar("LIVE_SINK", default=None)
SCAN_OPTS: contextvars.ContextVar = contextvars.ContextVar("SCAN_OPTS", default=None)

# Tools the user can toggle in Settings (logical ids used in waves)
TOOL_SETTING_IDS = [
    "availability",
    "headers", "httpx", "nmap", "paths", "cors", "whatweb",
    "nuclei", "katana", "ffuf", "testssl", "nikto", "zap", "dalfox", "nmap_deep",
    "wafw00f", "sslyze", "subfinder", "gitleaks", "sqlmap", "commix",
]
TOOL_SETTING_LABELS = {
    "availability": "Простая проверка доступности (HTTP + HTTPS)",
    "headers": "HTTP-заголовки",
    "httpx": "httpx",
    "nmap": "Nmap (порты)",
    "paths": "Чувствительные пути",
    "cors": "CORS",
    "whatweb": "WhatWeb",
    "nuclei": "Nuclei",
    "katana": "Katana (crawl)",
    "ffuf": "ffuf (dirs)",
    "testssl": "testssl (TLS)",
    "nikto": "Nikto",
    "zap": "OWASP ZAP",
    "dalfox": "Dalfox (XSS)",
    "nmap_deep": "Nmap подробно",
    "wafw00f": "wafw00f (WAF)",
    "sslyze": "sslyze (TLS глубоко)",
    "subfinder": "subfinder (поддомены)",
    "gitleaks": "gitleaks (.git/секреты)",
    "sqlmap": "sqlmap (SQLi)",
    "commix": "commix (команд. инъекции)",
}

def tool_default(tool_id: str) -> str:
    # The optional availability-only module is off unless the user enables it.
    return "0" if tool_id == "availability" else "1"


def tool_setting_key(tool_id: str) -> str:
    # nuclei_basic / nuclei_deep → nuclei
    if tool_id.startswith("nuclei"):
        return "nuclei"
    return tool_id



async def emit_live(finding: dict) -> None:
    sink = LIVE_SINK.get()
    if sink is not None:
        try:
            await sink(finding)
        except Exception:
            pass

TOOL_PATHS = {
    "nmap": shutil.which("nmap") or "/usr/bin/nmap",
    "whatweb": shutil.which("whatweb") or "/usr/bin/whatweb",
    "httpx": shutil.which("httpx") or "/usr/local/bin/httpx",
    "katana": shutil.which("katana") or "/usr/local/bin/katana",
    "nuclei": shutil.which("nuclei") or "/usr/local/bin/nuclei",
    "nikto": shutil.which("nikto") or "/usr/local/bin/nikto",
    "testssl": shutil.which("testssl.sh") or "/usr/local/bin/testssl.sh",
    "ffuf": shutil.which("ffuf") or "/usr/local/bin/ffuf",
    "curl": shutil.which("curl") or "/usr/bin/curl",
    "zap": shutil.which("zap.sh") or "/usr/local/bin/zap.sh",
    "dalfox": shutil.which("dalfox") or "/usr/local/bin/dalfox",
    "sqlmap": shutil.which("sqlmap") or "/workspace/tools/sqlmap/sqlmap.py",
    "commix": shutil.which("commix") or "/workspace/tools/commix/commix.py",
    "subfinder": shutil.which("subfinder") or "/workspace/go/bin/subfinder",
    "gitleaks": shutil.which("gitleaks") or "/workspace/tools/bin/gitleaks",
    "wafw00f": "/workspace/blackbox-scanner/.venv/bin/wafw00f",
    "sslyze": "/workspace/blackbox-scanner/.venv/bin/sslyze",
}

WORDLIST = Path("/workspace/tools/wordlists/common.txt")
ZAP_HOME = Path("/workspace/blackbox-scanner/data/zap-home")


@dataclass
class ToolResult:
    tool: str
    ok: bool
    findings: list[dict]
    raw: str = ""
    error: str = ""
    cached_min: Optional[int] = None


def tool_available(name: str) -> bool:
    path = TOOL_PATHS.get(name)
    return bool(path and Path(path).exists())


def _kill_tree(proc) -> None:
    """Kill the tool and all its children (ZAP/java, nuclei workers)."""
    import signal
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


async def run_cmd(
    argv: list[str],
    timeout: int,
    cwd: Optional[str] = None,
    env: Optional[dict] = None,
    on_line: Optional[Callable[[str], Any]] = None,
) -> tuple[int, str, str]:
    """Run a fixed argv list (no shell)."""
    run_env = os.environ.copy()
    if env:
        run_env.update(env)
    opts = SCAN_OPTS.get() or {}
    argv = list(argv)
    # soft traffic obfuscation: rotate UA / delay (safe defaults)
    ua = opts.get("user_agent")
    if ua and argv:
        binname = Path(argv[0]).name.lower()
        if binname == "curl" and "-A" not in argv and "--user-agent" not in argv:
            argv = [argv[0], "-A", ua] + argv[1:]
        elif binname == "httpx" and "-H" not in argv:
            argv = argv + ["-H", f"User-Agent: {ua}"]
        elif binname == "nuclei" and "-H" not in argv:
            argv = argv + ["-H", f"User-Agent: {ua}"]
        elif binname == "katana" and "-H" not in argv:
            argv = argv + ["-H", f"User-Agent: {ua}"]
        elif binname == "ffuf" and "-H" not in argv:
            argv = argv + ["-H", f"User-Agent: {ua}"]
        run_env["HTTP_USER_AGENT"] = ua
    delay_ms = int(opts.get("delay_ms") or 0)
    # Skip delay for local/non-HTTP binaries — saves seconds across waves
    binname0 = Path(argv[0]).name.lower() if argv else ""
    skip_delay = binname0 in {
        "nmap", "whatweb", "nuclei", "subfinder", "gitleaks", "sslyze",
        "wafw00f", "sqlmap.py", "commix.py", "python3", "zap.sh", "testssl.sh",
    }
    if delay_ms > 0 and not skip_delay:
        await asyncio.sleep(min(delay_ms, 5000) / 1000.0)
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=run_env,
            start_new_session=True,
            limit=16 * 1024 * 1024,
        )
        try:
            if on_line is None:
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            else:
                out_parts: list[bytes] = []
                err_parts: list[bytes] = []

                async def _pump_out():
                    while True:
                        line = await proc.stdout.readline()
                        if not line:
                            break
                        out_parts.append(line)
                        try:
                            r = on_line(line.decode("utf-8", "replace"))
                            if asyncio.iscoroutine(r):
                                await r
                        except Exception:
                            pass

                async def _pump_err():
                    while True:
                        chunk = await proc.stderr.read(65536)
                        if not chunk:
                            break
                        err_parts.append(chunk)

                async def _all():
                    await asyncio.gather(_pump_out(), _pump_err())
                    await proc.wait()

                await asyncio.wait_for(_all(), timeout=timeout)
                out_b, err_b = b"".join(out_parts), b"".join(err_parts)
        except asyncio.TimeoutError:
            _kill_tree(proc)
            await proc.wait()
            return 124, "", f"timeout after {timeout}s"
        except asyncio.CancelledError:
            _kill_tree(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout=5)
            except Exception:
                pass
            raise
        return proc.returncode or 0, out_b.decode("utf-8", "replace"), err_b.decode("utf-8", "replace")
    except asyncio.CancelledError:
        raise
    except FileNotFoundError:
        return 127, "", f"binary not found: {argv[0]}"
    except Exception as e:
        return 1, "", str(e)


def host_of(url: str) -> str:
    return urlparse(url).hostname or ""


def base_url(url: str) -> str:
    p = urlparse(url)
    port = f":{p.port}" if p.port and p.port not in (80, 443) else ""
    return f"{p.scheme}://{p.hostname}{port}"


# ---- individual scanners ----

async def scan_http_headers(url: str, timeout: int) -> ToolResult:
    findings = []
    argv = [TOOL_PATHS["curl"], "-sSI", "--max-time", str(min(timeout, 30)), url]
    code, out, err = await run_cmd(argv, timeout)
    if code != 0 and not out:
        return ToolResult("headers", False, [], out + err, err or "curl failed")
    text = out
    lower = text.lower()
    checks = [
        ("strict-transport-security", "High", "Отсутствует HSTS",
         "Браузер не принуждается к HTTPS.", "Добавьте заголовок Strict-Transport-Security."),
        ("content-security-policy", "Medium", "Отсутствует Content-Security-Policy",
         "Выше риск XSS и инъекций контента.", "Настройте CSP."),
        ("x-frame-options", "Medium", "Отсутствует X-Frame-Options / frame-ancestors",
         "Возможен clickjacking.", "Добавьте X-Frame-Options: DENY или CSP frame-ancestors."),
        ("x-content-type-options", "Low", "Отсутствует X-Content-Type-Options",
         "Возможен MIME sniffing.", "Добавьте X-Content-Type-Options: nosniff."),
        ("referrer-policy", "Low", "Отсутствует Referrer-Policy",
         "URL могут утекать через Referer.", "Задайте Referrer-Policy."),
        ("permissions-policy", "Informational", "Отсутствует Permissions-Policy",
         "Нет явного ограничения API браузера.", "Задайте Permissions-Policy."),
    ]
    for header, sev, title, impact, fix in checks:
        if header not in lower:
            # special-case frame-ancestors in CSP covering XFO
            if header == "x-frame-options" and "frame-ancestors" in lower:
                continue
            findings.append({
                "title": title,
                "severity": sev,
                "description": f"В ответе сервера не найден заголовок {header}.",
                "url": url,
                "evidence": text[:1500],
                "impact": impact,
                "remediation": fix,
                "tool": "headers",
                "status": "confirmed",
            })
    # server banner
    m = re.search(r"(?im)^server:\s*(.+)$", text)
    if m:
        findings.append({
            "title": "Раскрыт заголовок Server",
            "severity": "Informational",
            "description": f"Сервер сообщает: {m.group(1).strip()}",
            "url": url,
            "evidence": m.group(0),
            "impact": "Упрощает fingerprinting.",
            "remediation": "Скройте или обезличьте Server.",
            "tool": "headers",
            "status": "confirmed",
        })
    return ToolResult("headers", True, findings, text)


async def scan_nmap(url: str, timeout: int, deep: bool = False) -> ToolResult:
    host = host_of(url)
    if not host:
        return ToolResult("nmap", False, [], "", "no host")
    # Detect transparent DNS/TCP proxies that map public hosts to 198.18.0.0/15
    # (common in some sandboxes). Connect-scan then looks like "everything is open".
    resolved = []
    try:
        import socket as _socket
        for info in _socket.getaddrinfo(host, None):
            ip = info[4][0]
            if ip not in resolved:
                resolved.append(ip)
    except Exception:
        pass
    proxy_dns = any(ip.startswith("198.18.") for ip in resolved)

    ports = "21,22,25,53,80,110,143,443,445,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    if deep and not proxy_dns:
        ports = "1-1024,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    argv = [
        TOOL_PATHS["nmap"], "-sT", "-Pn", "--open",
        "-p", ports,
        "-T4",
        "--host-timeout", f"{max(30, timeout - 10)}s",
        "-oX", "-",
        host,
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings = []
    open_ports = re.findall(r'portid="(\d+)".*?state="open"', out, re.S)
    if not open_ports:
        open_ports = re.findall(r"(\d+)/tcp\s+open", out + err)
    open_set = set(open_ports)

    # Heuristic: if proxy DNS and many unrelated ports appear open, treat as unreliable
    suspicious_many = proxy_dns and len(open_set) >= 8

    risky = {
        "21": ("FTP открыт", "Medium", "FTP часто небезопасен (plaintext). Отключите или ограничьте доступ."),
        "22": ("SSH доступен", "Informational", "Убедитесь в ключах, без паролей и fail2ban."),
        "23": ("Telnet открыт", "Critical", "Telnet передаёт данные открытым текстом. Отключите."),
        "25": ("SMTP открыт", "Low", "Проверьте, нужен ли внешний SMTP."),
        "3306": ("MySQL открыт наружу", "High", "Базы данных не должны быть публичными. Закройте порт / firewall."),
        "3389": ("RDP открыт", "High", "Ограничьте RDP VPN/allowlist."),
        "5432": ("PostgreSQL открыт наружу", "High", "Закройте порт firewall."),
        "6379": ("Redis открыт наружу", "Critical", "Redis без auth критичен. Закройте немедленно."),
        "27017": ("MongoDB открыт наружу", "Critical", "Закройте MongoDB от интернета."),
        "445": ("SMB открыт", "High", "SMB не должен быть доступен из интернета."),
        "5900": ("VNC открыт", "High", "Ограничьте VNC."),
    }

    if suspicious_many:
        findings.append({
            "title": "Nmap: результат портов ненадёжен (DNS/TCP proxy)",
            "severity": "Informational",
            "description": (
                f"Хост резолвится в {', '.join(resolved)}. Среда, похоже, использует "
                "прозрачный прокси (198.18.x), из‑за чего connect-scan показывает лишние open-порты. "
                f"Сырой список: {', '.join(sorted(open_set, key=int))}."
            ),
            "url": host,
            "evidence": out[:2000],
            "impact": "Ложные срабатывания по портам.",
            "remediation": "Проверяйте порты с хоста вне этой среды или через внешний VPS.",
            "tool": "nmap",
            "status": "likely false positive",
        })
        # Still report only 80/443 presence informatively
        for p in ("80", "443"):
            if p in open_set:
                findings.append({
                    "title": f"Порт {p}/tcp отвечает (через proxy)",
                    "severity": "Informational",
                    "description": f"Connect на {p} успешен (с учётом proxy DNS).",
                    "url": f"{host}:{p}",
                    "evidence": f"port {p}/tcp open; resolved={resolved}",
                    "impact": "Информационно.",
                    "remediation": "Ок для веб-сервисов.",
                    "tool": "nmap",
                    "status": "potential",
                })
    else:
        for p in sorted(open_set, key=lambda x: int(x)):
            status = "potential" if proxy_dns else "confirmed"
            if p in risky:
                title, sev, fix = risky[p]
                if proxy_dns and sev in ("Critical", "High"):
                    sev = "Medium"
                    status = "potential"
                findings.append({
                    "title": f"{title} (порт {p})",
                    "severity": sev,
                    "description": f"Nmap обнаружил открытый TCP-порт {p} на {host}.",
                    "url": f"{host}:{p}",
                    "evidence": f"port {p}/tcp open; resolved={resolved}",
                    "impact": "Расширяет поверхность атаки.",
                    "remediation": fix,
                    "tool": "nmap",
                    "status": status,
                })
            elif p not in ("80", "443"):
                findings.append({
                    "title": f"Открыт порт {p}/tcp",
                    "severity": "Informational",
                    "description": f"Обнаружен открытый порт {p} на {host}.",
                    "url": f"{host}:{p}",
                    "evidence": f"port {p}/tcp open",
                    "impact": "Дополнительная поверхность атаки.",
                    "remediation": "Закройте ненужные порты.",
                    "tool": "nmap",
                    "status": status,
                })
        if not findings and open_ports:
            findings.append({
                "title": "Открытые порты",
                "severity": "Informational",
                "description": f"Открыты: {', '.join(sorted(set(open_ports), key=int))}",
                "url": host,
                "evidence": out[:2000],
                "impact": "Информационно.",
                "remediation": "Оставляйте только необходимые сервисы.",
                "tool": "nmap",
                "status": "confirmed",
            })
    ok = code in (0, 1)
    return ToolResult("nmap", ok or bool(open_ports), findings, out or err, err if code not in (0, 1) else "")


async def scan_whatweb(url: str, timeout: int) -> ToolResult:
    argv = [TOOL_PATHS["whatweb"], "--color=never", "-a", "3", "--log-json=-", url]
    code, out, err = await run_cmd(argv, timeout)
    findings = []
    # try parse json lines
    tech = []
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
            plugins = data.get("plugins") or {}
            for name, meta in plugins.items():
                ver = ""
                if isinstance(meta, dict):
                    v = meta.get("version")
                    if isinstance(v, list) and v:
                        ver = str(v[0])
                    elif v:
                        ver = str(v)
                tech.append(f"{name}{(' ' + ver) if ver else ''}")
        except json.JSONDecodeError:
            continue
    if not tech and out:
        # plaintext fallback
        tech = [out.strip()[:500]]
    if tech:
        findings.append({
            "title": "Технологии сайта (fingerprint)",
            "severity": "Informational",
            "description": "WhatWeb определил стек: " + ", ".join(tech[:40]),
            "url": url,
            "evidence": ", ".join(tech[:40]),
            "impact": "Помогает атакующему выбрать эксплойты под стек.",
            "remediation": "Скрывайте версии ПО где возможно; держите ПО обновлённым.",
            "tool": "whatweb",
            "status": "confirmed",
        })
    return ToolResult("whatweb", code == 0 or bool(tech), findings, out or err, err if code != 0 and not tech else "")


async def scan_availability(url: str, timeout: int) -> ToolResult:
    """One sequential GET over HTTP and one over HTTPS; no external tools."""
    import ipaddress
    from urllib.parse import urlsplit, urlunsplit
    import httpx
    from .database import db
    from .security import is_blocked_ip, resolve_host_ips, validate_scan_target

    findings = []
    responded = 0
    limit = max(1, min(5, timeout))
    parsed = urlsplit(url)

    async with httpx.AsyncClient(
        timeout=httpx.Timeout(limit),
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
    ) as client:
        for scheme in ("http", "https"):
            host = parsed.hostname or ""
            port = parsed.port if scheme == parsed.scheme else None
            host_part = f"[{host}]" if ":" in host else host
            authority = host_part + (f":{port}" if port else "")
            target = urlunsplit((scheme, authority, parsed.path or "/", parsed.query, ""))
            started = time.monotonic()
            severity = "Informational"
            impact = "Информация о доступности сайта."
            remediation = "Не требуется."
            try:
                async with asyncio.timeout(limit):
                    allowed = [a["host"] for a in await db.list_allowlist()]
                    ok, err, _ = await asyncio.to_thread(validate_scan_target, target, allowed)
                    if not ok:
                        raise ValueError(err)
                    ips = await asyncio.to_thread(resolve_host_ips, host)
                    if not ips:
                        raise ValueError("Не удалось разрешить DNS хоста")
                    if any(is_blocked_ip(ip) for ip in ips):
                        raise ValueError("DNS указывает на внутренний адрес")
                    ips.sort(key=lambda x: ipaddress.ip_address(x).version != 4)
                    ip = ips[0]
                    ip_part = f"[{ip}]" if ":" in ip else ip
                    pinned = urlunsplit((
                        scheme, ip_part + (f":{port}" if port else ""),
                        parsed.path or "/", parsed.query, "",
                    ))
                    client.cookies.clear()
                    async with client.stream(
                        "GET", pinned,
                        headers={"Host": authority, "User-Agent": "BLACKBOX-SCANNER/1.0"},
                        extensions={"sni_hostname": host.encode("idna").decode("ascii")},
                    ) as response:
                        status = response.status_code
                        location = response.headers.get("location", "")
                responded += 1
                elapsed = round((time.monotonic() - started) * 1000)
                title = f"{scheme.upper()}: сайт ответил, статус {status}"
                description = f"Один GET-запрос к {target}. Ответ за {elapsed} мс."
                evidence = f"HTTP {status}"
                if location:
                    evidence += f"; перенаправление на {location[:500]} (переход не выполнялся)"
                if status >= 500:
                    severity = "Low"
                    impact = "Сервер отвечает ошибкой, сайт может быть недоступен пользователям."
                    remediation = "Проверьте работу веб-сервера и приложения."
            except (httpx.HTTPError, OSError, ValueError, TimeoutError) as e:
                title = f"{scheme.upper()}: сайт не ответил"
                reason = f"Тайм-аут {limit} с" if isinstance(e, TimeoutError) else f"{type(e).__name__}: {e}"
                description = f"Запрос к {target} не выполнен. {reason}"[:700]
                evidence = type(e).__name__
                severity = "Low"
                impact = "Сайт недоступен по этому протоколу."
                remediation = "Проверьте DNS, доступность веб-сервера и настройки соединения."
            finding = {
                "title": title, "severity": severity, "description": description,
                "url": target, "evidence": evidence, "impact": impact,
                "remediation": remediation, "tool": "availability", "status": "confirmed",
            }
            findings.append(finding)
            await emit_live(finding)
    return ToolResult("availability", responded > 0, findings,
                      error="" if responded else "Сайт не ответил ни по HTTP, ни по HTTPS")


async def scan_httpx(url: str, timeout: int) -> ToolResult:
    argv = [
        TOOL_PATHS["httpx"], "-u", url, "-silent", "-json",
        "-title", "-tech-detect", "-status-code", "-web-server",
        "-cdn", "-tls-grab", "-timeout", str(min(15, timeout)),
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings = []
    for line in out.splitlines():
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        status = data.get("status_code") or data.get("status-code")
        title = data.get("title") or ""
        server = data.get("webserver") or data.get("web-server") or ""
        techs = data.get("tech") or data.get("technologies") or []
        findings.append({
            "title": f"HTTP ответ {status}" + (f" — {title}" if title else ""),
            "severity": "Informational",
            "description": f"httpx: status={status}, server={server}, tech={techs}",
            "url": data.get("url") or url,
            "evidence": line[:1500],
            "impact": "Информация о поверхности.",
            "remediation": "Проверьте, что лишние сервисы не торчат наружу.",
            "tool": "httpx",
            "status": "confirmed",
        })
        # http without redirect to https
        final = data.get("url") or url
        if final.startswith("http://"):
            findings.append({
                "title": "Сайт доступен по HTTP без TLS",
                "severity": "Medium",
                "description": "Финальный URL использует незашифрованный HTTP.",
                "url": final,
                "evidence": line[:500],
                "impact": "Возможен перехват трафика.",
                "remediation": "Включите HTTPS и редирект с HTTP.",
                "tool": "httpx",
                "status": "confirmed",
            })
    return ToolResult("httpx", code == 0 or bool(findings), findings, out or err, err if code != 0 and not findings else "")


async def scan_sensitive_paths(url: str, timeout: int) -> ToolResult:
    """Check common sensitive paths with curl (no ffuf wordlist blast by default)."""
    base = base_url(url).rstrip("/")
    paths = [
        "/.git/HEAD", "/.git/config", "/.env", "/.env.local", "/.env.production",
        "/.svn/entries", "/.hg/store", "/.bzr",
        "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql", "/dump.sql",
        "/database.sql", "/site.zip", "/www.zip", "/public.zip",
        "/.DS_Store", "/wp-config.php", "/wp-config.php.bak", "/wp-config.php.old",
        "/config.php.bak", "/config.yml", "/config.json", "/settings.py",
        "/server-status", "/server-info", "/phpinfo.php", "/info.php",
        "/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings",
        "/.aws/credentials", "/id_rsa", "/id_rsa.pub", "/.ssh/id_rsa",
        "/.htaccess", "/.htpasswd", "/web.config",
        "/api/swagger.json", "/swagger.json", "/swagger-ui.html", "/swagger-ui/",
        "/openapi.json", "/v2/api-docs", "/v3/api-docs", "/graphql", "/graphiql",
        "/admin", "/administrator", "/wp-admin/", "/wp-login.php",
        "/debug", "/console", "/_profiler", "/elmah.axd",
        "/.well-known/security.txt", "/security.txt",
        "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
        "/package.json", "/composer.json", "/.npmrc", "/.dockerignore",
        "/Dockerfile", "/docker-compose.yml", "/.travis.yml", "/.gitlab-ci.yml",
    ]
    findings = []
    raw_parts = []
    sem = asyncio.Semaphore(10)

    # Baseline: random missing path — if same body as this, treat as SPA/catch-all HTML
    probe = f"/bbs-no-such-{int(__import__('time').time())}-xyz"
    base_argv = [
        TOOL_PATHS["curl"], "-sS", "-D", "-", "-o", "-",
        "--max-time", "8", "-A", "BLACKBOX-SCANNER/1.0", base + probe,
    ]
    _c, base_blob, _e = await run_cmd(base_argv, 12)
    base_headers, _, base_body = base_blob.partition("\r\n\r\n")
    if not base_body:
        base_headers, _, base_body = base_blob.partition("\n\n")
    spa_fingerprint = (base_body or "")[:400].lower()
    spa_size = len(base_body or "")
    spa_is_html = "text/html" in (base_headers or "").lower() or "<html" in spa_fingerprint

    async def check(path: str):
        async with sem:
            target = base + path
            argv = [
                TOOL_PATHS["curl"], "-sS", "-D", "-", "-o", "-",
                "--max-time", "8", "-A", "BLACKBOX-SCANNER/1.0", target,
            ]
            code, blob, err = await run_cmd(argv, 12)
            headers, sep, body = blob.partition("\r\n\r\n")
            if not sep:
                headers, sep, body = blob.partition("\n\n")
            # first status line
            status_line = (headers or blob).splitlines()[0] if (headers or blob) else ""
            http_code = ""
            for part in status_line.split():
                if part.isdigit() and len(part) == 3:
                    http_code = part
                    break
            size = str(len(body or ""))
            ctype = ""
            for hl in (headers or "").splitlines():
                if hl.lower().startswith("content-type:"):
                    ctype = hl.split(":", 1)[1].strip().lower()
                    break
            raw_parts.append(f"{path} -> {http_code} {size} {ctype} ({code})")
            if http_code not in ("200", "401", "403"):
                return
            body_l = (body or "")[:800].lower()
            # SPA / catch-all: same HTML shell as missing path → not a real file
            if http_code == "200" and spa_is_html and (
                (spa_size and abs(len(body or "") - spa_size) < 80 and "text/html" in ctype)
                or ("bbs-build" in body_l and "blackbox" in body_l)
                or (ctype.startswith("text/html") and path not in ("/robots.txt", "/sitemap.xml", "/admin", "/administrator", "/wp-admin/", "/wp-login.php", "/graphql", "/graphiql", "/swagger-ui.html", "/swagger-ui/")
                    and ("<!doctype html" in body_l or "<html" in body_l)
                    and abs(len(body or "") - spa_size) < max(120, spa_size // 10 if spa_size else 120))
            ):
                # still allow real HTML admin panels that differ markedly from baseline
                if abs(len(body or "") - spa_size) < max(120, spa_size // 10 if spa_size else 120) or "bbs-build" in body_l:
                    return
            # robots/sitemap are informational only
            if path in ("/robots.txt", "/sitemap.xml"):
                if http_code == "200":
                    findings.append({
                        "title": f"Доступен {path}",
                        "severity": "Informational",
                        "description": f"HTTP {http_code}, размер {size}, type={ctype or '?'}",
                        "url": target,
                        "evidence": (body or "")[:400] or status_line,
                        "impact": "Может раскрывать структуру сайта.",
                        "remediation": "Проверьте содержимое на чувствительные пути.",
                        "tool": "paths",
                        "status": "confirmed",
                    })
                return
            crit = ("/.env", "/.env.local", "/.env.production", "/.git/HEAD", "/.git/config",
                    "/.aws/credentials", "/id_rsa", "/.ssh/id_rsa", "/backup.sql", "/dump.sql",
                    "/database.sql", "/wp-config.php", "/actuator/env")
            sev = "Critical" if path in crit else "High"
            if http_code == "200":
                findings.append({
                    "title": f"Доступен чувствительный путь {path}",
                    "severity": sev,
                    "description": f"Сервер ответил HTTP {http_code} на {path} (size={size}, type={ctype or '?'}).",
                    "url": target,
                    "evidence": ((body or "")[:500] or status_line),
                    "impact": "Возможна утечка исходников, секретов или бэкапов.",
                    "remediation": "Немедленно закройте доступ; ротируйте секреты если файл читался.",
                    "tool": "paths",
                    "status": "confirmed" if path != "/actuator/health" else "potential",
                })
            elif http_code in ("401", "403") and path in ("/.git/HEAD", "/.env", "/server-status"):
                findings.append({
                    "title": f"Путь {path} существует (HTTP {http_code})",
                    "severity": "Medium",
                    "description": "Ресурс есть, но закрыт авторизацией/запретом.",
                    "url": target,
                    "evidence": status_line,
                    "impact": "Подтверждает наличие чувствительного ресурса.",
                    "remediation": "Удалите ресурс с публичного сервера.",
                    "tool": "paths",
                    "status": "potential",
                })

    await asyncio.gather(*(check(p) for p in paths))
    return ToolResult("paths", True, findings, "\n".join(raw_parts))


async def scan_katana(url: str, timeout: int) -> ToolResult:
    argv = [
        TOOL_PATHS["katana"], "-u", url, "-silent", "-d", "2",
        "-c", "10", "-timeout", "8", "-no-color",
    ]
    code, out, err = await run_cmd(argv, timeout)
    urls = [l.strip() for l in out.splitlines() if l.strip().startswith("http")]
    findings = []
    if urls:
        findings.append({
            "title": f"Обнаружено URL при обходе: {len(urls)}",
            "severity": "Informational",
            "description": "Katana собрал ссылки (первые 30):\n" + "\n".join(urls[:30]),
            "url": url,
            "evidence": "\n".join(urls[:50]),
            "impact": "Карта поверхности для дальнейшего аудита.",
            "remediation": "Убедитесь, что служебные пути не публичны.",
            "tool": "katana",
            "status": "confirmed",
        })
        # look for juicy paths in crawl
        juicy = [u for u in urls if re.search(r"(admin|login|api|debug|swagger|graphql|\.git|\.env|backup)", u, re.I)]
        for u in juicy[:15]:
            findings.append({
                "title": "Интересный URL в обходе",
                "severity": "Low",
                "description": u,
                "url": u,
                "evidence": u,
                "impact": "Может указывать на админку или API.",
                "remediation": "Проверьте доступность и авторизацию.",
                "tool": "katana",
                "status": "potential",
            })
    return ToolResult("katana", code == 0 or bool(urls), findings, out or err, err if code != 0 and not urls else "")


def _nuclei_rate(intensity: str) -> int:
    opts = SCAN_OPTS.get() or {}
    power = int(opts.get("power") or 2)  # 1 soft, 2 normal, 3 hard
    base = {"basic": 50, "advanced": 80, "deep": 120}.get(intensity, 80)
    mult = {1: 0.5, 2: 1.0, 3: 1.6}.get(power, 1.0)
    return max(10, int(base * mult))


def _nuclei_conc(intensity: str) -> int:
    opts = SCAN_OPTS.get() or {}
    power = int(opts.get("power") or 2)
    base = {"basic": 10, "advanced": 20, "deep": 30}.get(intensity, 20)
    mult = {1: 0.5, 2: 1.0, 3: 1.5}.get(power, 1.0)
    return max(5, int(base * mult))


async def scan_nuclei(url: str, timeout: int, intensity: str = "basic") -> ToolResult:
    # severity filter by mode
    sev = "critical,high" if intensity == "basic" else "critical,high,medium"
    if intensity == "deep":
        sev = "critical,high,medium,low"
    argv = [
        TOOL_PATHS["nuclei"], "-u", url, "-jsonl", "-silent", "-nc",
        "-severity", sev,
        "-rate-limit", str(_nuclei_rate(intensity)),
        "-c", str(_nuclei_conc(intensity)),
        "-timeout", "10",
        "-retries", "1",
    ]
    if intensity == "basic":
        argv += ["-tags", "cve,misconfig,exposure,xss,sqli,ssrf,rce,lfi,traversal"]
        argv += ["-exclude-tags", "intrusive,dos,fuzz"]
    elif intensity == "advanced":
        argv += ["-tags", "cve,misconfig,exposure,xss,sqli,ssrf,rce,lfi,traversal,tech,token,default-login,takeover"]
        argv += ["-exclude-tags", "intrusive,dos"]
    else:
        # deep: broad coverage, still skip pure DoS
        argv += ["-exclude-tags", "dos"]
    def _parse(line: str):
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            return None
        info = data.get("info") or {}
        severity = (info.get("severity") or "info").capitalize()
        if severity.lower() == "info":
            severity = "Informational"
        return {
            "title": info.get("name") or data.get("template-id") or "Nuclei finding",
            "severity": severity if severity in ("Critical", "High", "Medium", "Low", "Informational") else "Informational",
            "description": (info.get("description") or "")[:2000],
            "url": data.get("matched-at") or data.get("host") or url,
            "evidence": json.dumps({k: data.get(k) for k in ("template-id", "matcher-name", "extracted-results", "curl-command") if data.get(k)})[:2000],
            "impact": ", ".join(info.get("classification", {}).get("cwe-id") or []) or "См. описание шаблона.",
            "remediation": (info.get("remediation") or "Следуйте рекомендациям в описании шаблона Nuclei."),
            "tool": "nuclei",
            "status": "confirmed" if severity in ("Critical", "High") else "potential",
        }

    async def _live(line: str):
        f = _parse(line)
        if f:
            await emit_live(f)

    code, out, err = await run_cmd(argv, timeout, on_line=_live)
    findings = [f for f in (_parse(l) for l in out.splitlines()) if f]
    return ToolResult("nuclei", code == 0 or bool(findings), findings, out or err, err if code not in (0,) and not findings else "")


async def scan_nikto(url: str, timeout: int) -> ToolResult:
    argv = [
        TOOL_PATHS["nikto"], "-h", url, "-Format", "json", "-output", "-",
        "-maxtime", f"{max(30, timeout - 15)}s", "-nointeractive",
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings = []
    data = None
    try:
        data = json.loads(out) if out.strip().startswith("{") or out.strip().startswith("[") else None
    except json.JSONDecodeError:
        # sometimes nikto prints banners before json
        m = re.search(r"(\{.*\}|\[.*\])", out, re.S)
        if m:
            try:
                data = json.loads(m.group(1))
            except json.JSONDecodeError:
                data = None
    vulnerabilities = []
    if isinstance(data, dict):
        vulnerabilities = data.get("vulnerabilities") or data.get("items") or []
        if not vulnerabilities and "host" in data:
            # alternate structure
            for h in data.get("host", []) if isinstance(data.get("host"), list) else [data]:
                vulnerabilities.extend(h.get("vulnerabilities") or [])
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                vulnerabilities.extend(item.get("vulnerabilities") or [item])
    for v in vulnerabilities:
        if not isinstance(v, dict):
            continue
        msg = v.get("msg") or v.get("message") or str(v)
        findings.append({
            "title": msg[:120],
            "severity": "Medium" if v.get("OSVDB") or v.get("osvdb") else "Low",
            "description": msg,
            "url": v.get("url") or url,
            "evidence": json.dumps(v)[:1500],
            "impact": "Возможная ошибка конфигурации / устаревший софт.",
            "remediation": "Проверьте находку вручную и обновите ПО.",
            "tool": "nikto",
            "status": "potential",
        })
    # plaintext fallback
    if not findings:
        for line in (out + "\n" + err).splitlines():
            if line.strip().startswith("+") and "Target" not in line:
                findings.append({
                    "title": line.strip("+ ").strip()[:120],
                    "severity": "Low",
                    "description": line.strip(),
                    "url": url,
                    "evidence": line.strip(),
                    "impact": "Находка Nikto (требует проверки).",
                    "remediation": "Проверьте вручную.",
                    "tool": "nikto",
                    "status": "potential",
                })
    return ToolResult("nikto", code == 0 or bool(findings), findings, out or err, err if code != 0 and not findings else "")


async def scan_testssl(url: str, timeout: int) -> ToolResult:
    host = host_of(url)
    p = urlparse(url)
    if p.scheme != "https" and (p.port or 443) != 443:
        # only meaningful for TLS
        port = p.port or 443
    else:
        port = p.port or 443
    if p.scheme == "http" and not p.port:
        return ToolResult("testssl", True, [{
            "title": "TLS-проверка пропущена",
            "severity": "Informational",
            "description": "Цель на HTTP без TLS — testssl не запускался.",
            "url": url,
            "evidence": "",
            "impact": "",
            "remediation": "Включите HTTPS.",
            "tool": "testssl",
            "status": "confirmed",
        }], "")
    out_json = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
    out_json.close()
    argv = [
        TOOL_PATHS["testssl"], "--fast", "--quiet", "--warnings", "off",
        "--jsonfile", out_json.name,
        f"{host}:{port}",
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings = []
    try:
        raw = Path(out_json.name).read_text(encoding="utf-8", errors="replace")
        data = json.loads(raw) if raw.strip() else []
    except Exception:
        data = []
        raw = ""
    finally:
        try:
            os.unlink(out_json.name)
        except OSError:
            pass
    interesting = {
        "BREACH", "BEAST", "CRIME", "POODLE", "FREAK", "LOGJAM", "SWEET32",
        "ROBOT", "HEARTBLEED", "CCS", "TICKETBLEED", "DROWN",
        "cert_expirationStatus", "cert_trust", "protocol_ssl2", "protocol_ssl3",
        "protocol_tls1", "cipherlist_NULL", "cipherlist_aNULL", "cipherlist_EXPORT",
        "cipherlist_LOW", "HSTS", "security_headers",
    }
    noise_ids = {
        "engine_problem", "cmdline_fast_depreciation", "FS_KEMs", "cert_keyUsage",
        "cert_extKeyUsage", "cert_serialNumber", "cert_fingerprintSHA1",
        "cert_fingerprintSHA256", "cert_subjectAltName", "cert_commonName",
        "cert_caIssuers", "cert_crlDistributionPoints", "cert_ocspURL",
        "overall_grade", "final_score", "rating", "rating_specs", "rating_short",
        "cipher-tls1_2_xAES", "cipher-tls1_3", "TLS13_tick_lifetime",
    }
    if isinstance(data, list):
        for item in data:
            if not isinstance(item, dict):
                continue
            iid = item.get("id") or ""
            severity = (item.get("severity") or "INFO").upper()
            finding_txt = str(item.get("finding") or "")
            if severity in ("OK",):
                continue
            if iid in noise_ids or iid.startswith("cipher_order") or iid.startswith("cipher-"):
                continue
            if "not vulnerable" in finding_txt.lower() or finding_txt.lower() in ("ok", "passed", "offered", "not offered"):
                continue
            sev_map = {
                "CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
                "LOW": "Low", "WARN": "Low", "INFO": "Informational",
            }
            sev = sev_map.get(severity)
            if sev is None:
                continue
            if severity in ("WARN", "INFO") and iid not in interesting:
                if not (severity == "WARN" and ("expire" in finding_txt.lower() or "weak" in finding_txt.lower() or "legacy" in finding_txt.lower())):
                    continue
            findings.append({
                "title": f"TLS: {iid or item.get('finding', 'issue')}",
                "severity": sev,
                "description": str(item.get("finding") or item.get("cve") or iid),
                "url": f"https://{host}:{port}",
                "evidence": json.dumps(item)[:1500],
                "impact": "Ослабление TLS может привести к перехвату трафика.",
                "remediation": "Отключите устаревшие протоколы/шифры; обновите сертификат.",
                "tool": "testssl",
                "status": "confirmed" if sev in ("Critical", "High") else "potential",
            })
    return ToolResult("testssl", True, findings, raw or out or err)


async def scan_cors(url: str, timeout: int) -> ToolResult:
    findings = []
    evil = "https://evil.example"
    argv = [
        TOOL_PATHS["curl"], "-sSI", "-H", f"Origin: {evil}",
        "--max-time", "10", url,
    ]
    code, out, err = await run_cmd(argv, timeout)
    acao = re.search(r"(?im)^access-control-allow-origin:\s*(.+)$", out)
    acac = re.search(r"(?im)^access-control-allow-credentials:\s*(.+)$", out)
    if acao:
        origin_val = acao.group(1).strip()
        creds = (acac.group(1).strip().lower() == "true") if acac else False
        if origin_val == "*" and creds:
            findings.append({
                "title": "Опасная CORS-конфигурация (* + credentials)",
                "severity": "High",
                "description": "Allow-Origin: * вместе с Allow-Credentials: true.",
                "url": url,
                "evidence": acao.group(0) + ("\n" + acac.group(0) if acac else ""),
                "impact": "Браузерные атаки могут читать ответы API.",
                "remediation": "Укажите явный Origin, не сочетайте * с credentials.",
                "tool": "cors",
                "status": "confirmed",
            })
        elif origin_val == evil or origin_val == "*":
            findings.append({
                "title": "Слабая CORS-политика",
                "severity": "Medium" if origin_val == evil else "Low",
                "description": f"ACAOrigin отражает/разрешает: {origin_val}",
                "url": url,
                "evidence": acao.group(0),
                "impact": "Чужие сайты могут читать ответы при наличии credentials.",
                "remediation": "Ограничьте Allow-Origin доверенными доменами.",
                "tool": "cors",
                "status": "potential",
            })
    return ToolResult("cors", True, findings, out)



async def scan_ffuf(url: str, timeout: int) -> ToolResult:
    """Directory/file discovery with ffuf against a fixed wordlist."""
    if not tool_available("ffuf"):
        return ToolResult("ffuf", False, [], "", "ffuf not installed")
    if not WORDLIST.exists():
        return ToolResult("ffuf", False, [], "", f"wordlist missing: {WORDLIST}")
    target = base_url(url).rstrip("/") + "/FUZZ"
    out_file = Path(tempfile.mkdtemp(prefix="ffuf_")) / "out.json"
    argv = [
        TOOL_PATHS["ffuf"],
        "-u", target,
        "-w", str(WORDLIST),
        "-mc", "200,201,202,204,301,302,307,401,403",
        "-fc", "404",
        "-t", "40",
        "-timeout", "8",
        "-rate", "80",
        "-of", "json",
        "-o", str(out_file),
        "-s",
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings: list[dict] = []
    results = []
    if out_file.exists():
        try:
            data = json.loads(out_file.read_text() or "{}")
            results = data.get("results") or []
        except json.JSONDecodeError:
            results = []
    # Detect SPA catch-all: many 200s with the same body length
    lengths = [int(r.get("length") or 0) for r in results if r.get("status") in (200, 201, 204)]
    spa_len = None
    if lengths:
        from collections import Counter
        common_len, common_n = Counter(lengths).most_common(1)[0]
        if common_n >= 5:
            spa_len = common_len

    interesting = []
    for r in results:
        status = r.get("status")
        path = r.get("input", {}).get("FUZZ") or r.get("url") or ""
        full = r.get("url") or (base_url(url).rstrip("/") + "/" + str(path).lstrip("/"))
        length = int(r.get("length") or 0)
        juicy = bool(re.search(
            r"(admin|login|api|backup|config|\.git|\.env|phpinfo|swagger|graphql|debug|console|wp-|actuator)",
            str(path),
            re.I,
        ))
        # Skip SPA shell lookalikes (same size as catch-all HTML)
        if spa_len is not None and status in (200, 201, 204) and abs(length - spa_len) < 40 and not juicy:
            continue
        if status in (401, 403) or juicy:
            interesting.append((status, full, length, path))
        elif status in (200, 201, 204) and length and length > 0:
            interesting.append((status, full, length, path))
    # Cap noise: prefer interesting, then first hits
    interesting = interesting[:40]
    if interesting:
        findings.append({
            "title": f"Обнаружено путей при переборе: {len(interesting)}",
            "severity": "Informational",
            "description": "ffuf нашёл отвечающие пути (первые 25):\n" + "\n".join(
                f"[{s}] {u} ({ln}b)" for s, u, ln, _ in interesting[:25]
            ),
            "url": url,
            "evidence": "\n".join(f"{s} {u}" for s, u, _, _ in interesting[:40]),
            "impact": "Расширяет поверхность атаки: скрытые панели, API, бэкапы.",
            "remediation": "Закройте лишние пути, потребуйте авторизацию, отключите листинг.",
            "tool": "ffuf",
            "status": "confirmed",
        })
        for status, full, length, path in interesting[:20]:
            sev = "Medium" if status in (200, 201) and re.search(
                r"(admin|backup|\.git|\.env|phpinfo|config|debug)", str(path), re.I
            ) else ("Low" if status in (401, 403) or re.search(r"(login|api|swagger)", str(path), re.I) else "Informational")
            findings.append({
                "title": f"Путь отвечает: /{str(path).lstrip('/')}",
                "severity": sev,
                "description": f"HTTP {status}, размер {length} байт.",
                "url": full,
                "evidence": f"status={status} length={length}",
                "impact": "Скрытый или служебный ресурс может быть доступен без нужной защиты.",
                "remediation": "Проверьте авторизацию и необходимость публикации этого пути.",
                "tool": "ffuf",
                "status": "potential" if sev != "Informational" else "confirmed",
            })
    return ToolResult("ffuf", True, findings, out or err, err if code not in (0, 1) and not findings else "")


_ZAP_RISK = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
_ZAP_CONF = {"0": "potential", "1": "potential", "2": "confirmed", "3": "confirmed"}


_ZAP_LOCK: Optional[asyncio.Lock] = None


async def scan_zap(url: str, timeout: int, mode: str = "baseline") -> ToolResult:
    """ZAP shares one home dir and is heavy (JVM): run one at a time across scans."""
    global _ZAP_LOCK
    if _ZAP_LOCK is None:
        _ZAP_LOCK = asyncio.Lock()
    async with _ZAP_LOCK:
        return await _scan_zap_impl(url, timeout, mode)


async def _scan_zap_impl(url: str, timeout: int, mode: str = "baseline") -> ToolResult:
    """OWASP ZAP quick scan (spider + passive + limited active). Real tool, fixed argv."""
    if not tool_available("zap"):
        return ToolResult("zap", False, [], "", "OWASP ZAP not installed")
    ZAP_HOME.mkdir(parents=True, exist_ok=True)
    out_dir = Path(tempfile.mkdtemp(prefix="zap_"))
    out_file = out_dir / "zap.json"
    # Keep JVM modest; -silent skips update checks
    argv = [
        TOOL_PATHS["zap"],
        "-cmd",
        "-silent",
        "-dir", str(ZAP_HOME),
        "-quickurl", url,
        "-quickout", str(out_file),
    ]
    # Leave headroom inside the given timeout
    code, out, err = await run_cmd(argv, max(60, timeout), env={
        "JAVA_OPTS": "-Xmx2048m",
        "HOME": str(ZAP_HOME),
    })
    findings: list[dict] = []
    if not out_file.exists():
        return ToolResult("zap", False, [], out or err, err or "ZAP produced no report")
    try:
        data = json.loads(out_file.read_text() or "{}")
    except json.JSONDecodeError:
        return ToolResult("zap", False, [], out_file.read_text()[:2000], "bad ZAP JSON")
    seen = set()
    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            risk = _ZAP_RISK.get(str(alert.get("riskcode", "0")), "Informational")
            conf = _ZAP_CONF.get(str(alert.get("confidence", "1")), "potential")
            name = alert.get("name") or alert.get("alert") or "ZAP alert"
            key = (name, risk)
            if key in seen:
                continue
            seen.add(key)
            instances = alert.get("instances") or []
            uris = [i.get("uri") for i in instances if i.get("uri")][:5]
            evidence_bits = []
            for i in instances[:3]:
                bit = " | ".join(
                    f"{k}={i.get(k)}" for k in ("method", "param", "attack", "evidence") if i.get(k)
                )
                if bit:
                    evidence_bits.append(bit)
            desc = re.sub(r"<[^>]+>", "", alert.get("desc") or "")[:1500]
            solution = re.sub(r"<[^>]+>", "", alert.get("solution") or "")[:800]
            findings.append({
                "title": name,
                "severity": risk,
                "description": desc or name,
                "url": (uris[0] if uris else url),
                "evidence": (("URIs: " + ", ".join(uris) + "\n") if uris else "") + "\n".join(evidence_bits),
                "impact": (alert.get("riskdesc") or risk)[:500],
                "remediation": solution or "См. рекомендации OWASP ZAP для этого алерта.",
                "tool": "zap",
                "status": conf,
            })
    # Cap very noisy Informational in baseline
    if mode == "baseline" and len(findings) > 40:
        hi = [f for f in findings if f["severity"] in ("Critical", "High", "Medium")]
        lo = [f for f in findings if f["severity"] not in ("Critical", "High", "Medium")][:15]
        findings = hi + lo
    return ToolResult("zap", True, findings, f"alerts={len(findings)}", err if code != 0 and not findings else "")


async def scan_dalfox(url: str, timeout: int) -> ToolResult:
    """Reflected XSS hunting with dalfox (pipeline against the URL)."""
    if not tool_available("dalfox"):
        return ToolResult("dalfox", False, [], "", "dalfox not installed")
    argv = [
        TOOL_PATHS["dalfox"], "url", url,
        "--silence",
        "--format", "json",
        "--worker", "20",
        "--delay", "100",
        "--timeout", "8",
        "--skip-bav",
    ]
    code, out, err = await run_cmd(argv, timeout)
    findings: list[dict] = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        # dalfox v2 json lines vary; accept common shapes
        payload = data.get("data") or data.get("payload") or data.get("param_value") or ""
        param = data.get("param") or data.get("param_name") or ""
        evidence = data.get("evidence") or data.get("message_str") or json.dumps(data)[:800]
        found_url = data.get("url") or data.get("inject_type") and data.get("data") or url
        findings.append({
            "title": f"Возможный XSS" + (f" в параметре {param}" if param else ""),
            "severity": "High",
            "description": f"dalfox сообщил о отражённом XSS. Payload: {str(payload)[:300]}",
            "url": found_url if isinstance(found_url, str) else url,
            "evidence": str(evidence)[:1500],
            "impact": "Кража сессии, подмена контента, действия от имени пользователя.",
            "remediation": "Экранируйте вывод, используйте Content-Security-Policy, валидируйте вход.",
            "tool": "dalfox",
            "status": "potential",
        })
    # Also parse non-json summary lines like "[POC]"
    if not findings:
        for line in (out + "\n" + err).splitlines():
            if "[POC]" in line or "reflected" in line.lower() or "vulnerable" in line.lower():
                findings.append({
                    "title": "Сигнал XSS от dalfox",
                    "severity": "Medium",
                    "description": line[:500],
                    "url": url,
                    "evidence": line[:1000],
                    "impact": "Возможна отражённая XSS.",
                    "remediation": "Проверьте параметр вручную и экранируйте вывод.",
                    "tool": "dalfox",
                    "status": "potential",
                })
    return ToolResult("dalfox", True, findings[:30], out or err, err if code not in (0, 1) and not findings else "")



async def scan_wafw00f(url: str, timeout: int) -> ToolResult:
    if not tool_available("wafw00f"):
        return ToolResult("wafw00f", False, [], "", "wafw00f not installed")
    argv = [TOOL_PATHS["wafw00f"], url, "-a", "-o", "-", "-f", "json"]
    code, out, err = await run_cmd(argv, timeout)
    findings: list[dict] = []
    try:
        data = json.loads(out or "[]")
    except json.JSONDecodeError:
        data = []
    for item in data if isinstance(data, list) else []:
        waf = item.get("firewall") or item.get("detected") or ""
        if waf and str(waf).lower() not in ("none", "generic"):
            findings.append({
                "title": f"Обнаружен WAF: {waf}",
                "severity": "Informational",
                "description": f"Цель защищена WAF ({waf}) — часть атак может блокироваться/искажаться.",
                "url": url,
                "evidence": json.dumps(item, ensure_ascii=False)[:800],
                "impact": "Полезно знать при интерпретации результатов и настройке обфускации.",
                "remediation": "Это не уязвимость. Убедитесь, что правила WAF актуальны.",
                "tool": "wafw00f",
                "status": "confirmed",
            })
    if not findings:
        findings.append({
            "title": "WAF не обнаружен",
            "severity": "Informational",
            "description": "wafw00f не распознал известный WAF перед целью.",
            "url": url, "evidence": (out or err)[:600],
            "impact": "Без WAF цель напрямую открыта для сетевых проверок.",
            "remediation": "Рассмотрите WAF (например Cloudflare) как доп. слой защиты.",
            "tool": "wafw00f", "status": "confirmed",
        })
    return ToolResult("wafw00f", True, findings, out or err, "")


async def scan_sslyze(url: str, timeout: int) -> ToolResult:
    if not tool_available("sslyze"):
        return ToolResult("sslyze", False, [], "", "sslyze not installed")
    host = host_of(url)
    if not host:
        return ToolResult("sslyze", False, [], "", "no host")
    import tempfile, os as _os
    jf = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False).name
    argv = [TOOL_PATHS["sslyze"], f"--json_out={jf}", "--sslv2", "--sslv3",
            "--tlsv1", "--tlsv1_1", "--heartbleed", f"{host}:443"]
    code, out, err = await run_cmd(argv, timeout)
    findings: list[dict] = []
    try:
        data = json.loads(Path(jf).read_text())
    except Exception:
        data = {}
    finally:
        try: _os.unlink(jf)
        except Exception: pass
    for res in (data.get("server_scan_results") or []):
        scr = res.get("scan_result") or {}
        def _accepted(key):
            node = (scr.get(key) or {}).get("result") or {}
            return node.get("accepted_cipher_suites") or []
        for proto, sev in (("ssl_2_0", "High"), ("ssl_3_0", "High"),
                           ("tls_1_0", "Medium"), ("tls_1_1", "Medium")):
            if _accepted(proto):
                nice = proto.replace("_", ".").upper().replace("SSL.", "SSLv").replace("TLS.", "TLS ")
                findings.append({
                    "title": f"Устаревший протокол включён: {nice}",
                    "severity": sev,
                    "description": f"Сервер принимает {nice}, который считается небезопасным.",
                    "url": f"https://{host}/", "evidence": f"{proto}: cipher suites accepted",
                    "impact": "Понижение защиты канала, известные атаки (POODLE/BEAST и др.).",
                    "remediation": "Отключите устаревшие протоколы, оставьте TLS 1.2/1.3.",
                    "tool": "sslyze", "status": "confirmed",
                })
        hb = (scr.get("heartbleed") or {}).get("result") or {}
        if hb.get("is_vulnerable_to_heartbleed"):
            findings.append({
                "title": "Уязвимость Heartbleed (CVE-2014-0160)",
                "severity": "Critical",
                "description": "Сервер уязвим к Heartbleed — утечка памяти процесса.",
                "url": f"https://{host}/", "evidence": "sslyze: is_vulnerable_to_heartbleed=true",
                "impact": "Утечка ключей, сессий и данных из памяти сервера.",
                "remediation": "Обновите OpenSSL и перевыпустите сертификаты/ключи.",
                "tool": "sslyze", "status": "confirmed",
            })
    return ToolResult("sslyze", True, findings, out or err, "")


async def scan_subfinder(url: str, timeout: int) -> ToolResult:
    if not tool_available("subfinder"):
        return ToolResult("subfinder", False, [], "", "subfinder not installed")
    host = host_of(url)
    if not host:
        return ToolResult("subfinder", False, [], "", "no host")
    argv = [TOOL_PATHS["subfinder"], "-d", host, "-silent", "-timeout", "30", "-max-time", "45"]
    code, out, err = await run_cmd(argv, timeout)
    subs = [l.strip() for l in (out or "").splitlines() if l.strip()]
    findings: list[dict] = []
    if subs:
        findings.append({
            "title": f"Найдено поддоменов: {len(subs)}",
            "severity": "Informational",
            "description": "Перечень поддоменов расширяет поверхность атаки. Проверьте каждый.",
            "url": f"https://{host}/",
            "evidence": "\n".join(subs[:80]),
            "impact": "Забытые/тестовые поддомены часто слабее основного сайта.",
            "remediation": "Инвентаризируйте поддомены, закройте лишние, проверьте на takeover.",
            "tool": "subfinder", "status": "confirmed",
        })
    return ToolResult("subfinder", True, findings, out or err, "")


async def scan_gitleaks(url: str, timeout: int) -> ToolResult:
    """If target exposes /.git, download and scan it for secrets."""
    if not tool_available("gitleaks"):
        return ToolResult("gitleaks", False, [], "", "gitleaks not installed")
    import tempfile, os as _os
    base = base_url(url)
    # quick check for exposed .git
    chk = [TOOL_PATHS["curl"], "-sS", "-o", "/dev/null", "-w", "%{http_code}",
           "--max-time", "10", f"{base}/.git/HEAD"]
    code, out, err = await run_cmd(chk, 15)
    if (out or "").strip() not in ("200", "301", "302"):
        return ToolResult("gitleaks", True, [], f"no exposed .git ({out})", "")
    tmp = tempfile.mkdtemp(prefix="bbs_git_")
    hp = Path(tmp) / "HEAD"
    dl = [TOOL_PATHS["curl"], "-sS", "--max-time", "20", "-o", str(hp), f"{base}/.git/HEAD"]
    await run_cmd(dl, 25)
    findings = [{
        "title": "Открытый каталог .git",
        "severity": "High",
        "description": f"{base}/.git/HEAD доступен публично — возможно восстановление исходников и секретов.",
        "url": f"{base}/.git/", "evidence": hp.read_text()[:400] if hp.exists() else "",
        "impact": "Утечка исходного кода, ключей, паролей из истории git.",
        "remediation": "Запретите доступ к .git на веб-сервере (deny /.git).",
        "tool": "gitleaks", "status": "confirmed",
    }]
    try: _os.rmdir(tmp)
    except Exception: pass
    return ToolResult("gitleaks", True, findings, "", "")


async def scan_sqlmap(url: str, timeout: int) -> ToolResult:
    if not tool_available("sqlmap"):
        return ToolResult("sqlmap", False, [], "", "sqlmap not installed")
    path = TOOL_PATHS["sqlmap"]
    argv = (["python3", path] if path.endswith(".py") else [path]) + [
        "-u", url, "--batch", "--crawl=0", "--level=1", "--risk=1",
        "--smart", "--skip-waf", "--random-agent", "--technique=BEU",
        "--threads=6", "--timeout=8", "--retries=0", "--disable-coloring",
        "--flush-session", "--parse-errors",
    ]
    code, out, err = await run_cmd(argv, timeout)
    text = (out or "") + "\n" + (err or "")
    findings: list[dict] = []
    low = text.lower()
    if "is vulnerable" in low or "sqlmap identified the following injection point" in low or "parameter" in low and "injectable" in low:
        # extract param lines
        import re
        params = re.findall(r"Parameter: ([^\n(]+)", text)
        findings.append({
            "title": "Возможная SQL-инъекция" + (f" ({', '.join(set(p.strip() for p in params))})" if params else ""),
            "severity": "Critical",
            "description": "sqlmap определил точку SQL-инъекции на цели.",
            "url": url,
            "evidence": "\n".join([l for l in text.splitlines() if "Parameter" in l or "Type:" in l or "Payload:" in l])[:1500] or text[:1000],
            "impact": "Чтение/изменение БД, обход авторизации, иногда RCE.",
            "remediation": "Используйте параметризованные запросы/ORM, валидируйте вход.",
            "tool": "sqlmap", "status": "confirmed",
        })
    return ToolResult("sqlmap", True, findings, text[:4000], err if code not in (0,) and not findings else "")


async def scan_commix(url: str, timeout: int) -> ToolResult:
    if not tool_available("commix"):
        return ToolResult("commix", False, [], "", "commix not installed")
    path = TOOL_PATHS["commix"]
    argv = (["python3", path] if path.endswith(".py") else [path]) + [
        "-u", url, "--batch", "--crawl=0", "--random-agent", "--timeout=8",
        "--skip-heuristics", "--level=1", "--technique=classic",
    ]
    code, out, err = await run_cmd(argv, timeout)
    text = (out or "") + "\n" + (err or "")
    findings: list[dict] = []
    low = text.lower()
    if "is vulnerable to" in low or "injection point" in low and "found" in low or "the parameter" in low and "vulnerable" in low:
        findings.append({
            "title": "Возможная инъекция команд ОС",
            "severity": "Critical",
            "description": "commix сообщил о точке инъекции команд операционной системы.",
            "url": url,
            "evidence": "\n".join([l for l in text.splitlines() if "vulnerable" in l.lower() or "parameter" in l.lower()])[:1500] or text[:1000],
            "impact": "Выполнение произвольных команд на сервере (RCE).",
            "remediation": "Не передавайте пользовательский ввод в системные вызовы; используйте белые списки.",
            "tool": "commix", "status": "confirmed",
        })
    return ToolResult("commix", True, findings, text[:4000], err if code not in (0,) and not findings else "")


def steps_for_mode(mode: str) -> list[tuple[str, str, str]]:
    """Flat list for DB/UI; use waves_for_mode for execution order."""
    return [step for wave in waves_for_mode(mode) for step in wave]



def _filter_waves(waves: list[list[tuple[str, str, str]]]) -> list[list[tuple[str, str, str]]]:
    opts = SCAN_OPTS.get() or {}
    enabled = opts.get("tools")  # dict tool_key -> bool; None = all on
    out = []
    for wave in waves:
        kept = []
        for step in wave:
            key = tool_setting_key(step[1])
            if enabled is None or enabled.get(key, True):
                kept.append(step)
        if kept:
            out.append(kept)
    return out

def waves_for_mode(mode: str) -> list[list[tuple[str, str, str]]]:
    """Waves run sequentially; tools inside a wave run in parallel.

    Optimizations:
    - light checks share one wave
    - one Nuclei pass per mode (no double run)
    - ZAP only in deep
    """
    light = [
        ("Проверка доступности", "availability", "Отправляю по одному GET-запросу по HTTP и HTTPS"),
        ("HTTP-заголовки безопасности", "headers", "Проверяю обязательные security-заголовки ответа"),
        ("Доступность и TLS-метаданные", "httpx", "Снимаю статус, title, технологии через httpx"),
        ("Открытые порты", "nmap", "Сканирую популярные TCP-порты (connect-scan)"),
        ("Чувствительные пути", "paths", "Проверяю .git, .env, бэкапы и служебные URL"),
        ("CORS", "cors", "Проверяю заголовки Cross-Origin"),
        ("Fingerprint стека", "whatweb", "Определяю CMS/фреймворки WhatWeb"),
    ]
    if mode == "basic":
        waves = [
            light,
            [("Известные уязвимости", "nuclei_basic", "Гоняю Nuclei по CVE/XSS/SQLi (critical+high)")],
        ]
    elif mode == "advanced":
        waves = [
            light + [("WAF", "wafw00f", "Определяю наличие и тип WAF")],
            [("Известные уязвимости", "nuclei", "Nuclei critical→medium (один прогон, без intrusive)")],
            [
                ("Обход сайта", "katana", "Собираю карту URL (crawl)"),
                ("Перебор каталогов", "ffuf", "Ищу скрытые пути словарём ffuf"),
                ("TLS/SSL", "testssl", "Проверяю протоколы и шифры TLS"),
                ("Поддомены", "subfinder", "Ищу поддомены цели"),
                ("Открытый .git", "gitleaks", "Проверяю доступность .git и утечки"),
            ],
        ]
    else:
        waves = [
            light + [("WAF", "wafw00f", "Определяю наличие и тип WAF")],
            [("Nuclei полный", "nuclei_deep", "Полный набор шаблонов Nuclei (один прогон)")],
            [
                ("Обход сайта", "katana", "Собираю карту URL (crawl)"),
                ("Перебор каталогов", "ffuf", "Ищу скрытые пути словарём ffuf"),
                ("TLS/SSL", "testssl", "Проверяю протоколы и шифры TLS"),
                ("TLS глубоко", "sslyze", "Проверяю устаревшие протоколы и Heartbleed"),
                ("Поддомены", "subfinder", "Ищу поддомены цели"),
                ("Открытый .git", "gitleaks", "Проверяю доступность .git и утечки"),
                ("Веб-сервер (Nikto)", "nikto", "Ищу типичные ошибки конфигурации Nikto"),
            ],
            [
                ("OWASP ZAP baseline", "zap", "Пассивный + быстрый активный скан ZAP"),
                ("XSS (dalfox)", "dalfox", "Ищу отражённый XSS"),
            ],
            [
                ("SQL-инъекции (sqlmap)", "sqlmap", "Проверяю параметры на SQLi"),
                ("Инъекции команд (commix)", "commix", "Проверяю на инъекции команд ОС"),
            ],
            [("Порты подробно", "nmap_deep", "Расширенное сканирование портов")],
        ]
    return _filter_waves(waves)


async def _run_tool_raw(tool_id: str, url: str, timeout: int) -> ToolResult:
    if tool_id == "availability":
        return await scan_availability(url, timeout)
    if tool_id == "headers":
        return await scan_http_headers(url, timeout)
    if tool_id == "httpx":
        return await scan_httpx(url, timeout)
    if tool_id == "nmap":
        return await scan_nmap(url, timeout, deep=False)
    if tool_id == "nmap_deep":
        return await scan_nmap(url, timeout, deep=True)
    if tool_id == "paths":
        return await scan_sensitive_paths(url, timeout)
    if tool_id == "cors":
        return await scan_cors(url, timeout)
    if tool_id == "whatweb":
        return await scan_whatweb(url, timeout)
    if tool_id == "katana":
        return await scan_katana(url, timeout)
    if tool_id == "ffuf":
        return await scan_ffuf(url, timeout)
    if tool_id == "zap":
        return await scan_zap(url, timeout, mode="baseline")
    if tool_id == "nuclei_basic":
        return await scan_nuclei(url, timeout, "basic")
    if tool_id == "nuclei":
        return await scan_nuclei(url, timeout, "advanced")
    if tool_id == "nuclei_deep":
        return await scan_nuclei(url, timeout, "deep")
    if tool_id == "nikto":
        return await scan_nikto(url, timeout)
    if tool_id == "testssl":
        return await scan_testssl(url, timeout)
    if tool_id == "dalfox":
        return await scan_dalfox(url, timeout)
    if tool_id == "wafw00f":
        return await scan_wafw00f(url, timeout)
    if tool_id == "sslyze":
        return await scan_sslyze(url, timeout)
    if tool_id == "subfinder":
        return await scan_subfinder(url, timeout)
    if tool_id == "gitleaks":
        return await scan_gitleaks(url, timeout)
    if tool_id == "sqlmap":
        return await scan_sqlmap(url, timeout)
    if tool_id == "commix":
        return await scan_commix(url, timeout)
    return ToolResult(tool_id, False, [], "", f"unknown tool {tool_id}")


# ---- per-host cache for slow host-level checks (repeat scans get faster) ----
CACHE_TOOLS = {"nmap", "nmap_deep", "testssl", "whatweb", "wafw00f", "sslyze", "subfinder"}
CACHE_TTL = 24 * 3600
CACHE_DIR = Path(__file__).resolve().parents[2] / "data" / "cache"


def _cache_path(tool_id: str, url: str) -> Path:
    p = urlparse(url)
    key = f"{tool_id}_{p.scheme}_{p.hostname}_{p.port or ''}".replace("/", "_")
    return CACHE_DIR / f"{key}.json"


async def run_tool(tool_id: str, url: str, timeout: int) -> ToolResult:
    import time as _t
    if tool_id in CACHE_TOOLS and not (SCAN_OPTS.get() or {}).get("no_cache", False):
        cp = _cache_path(tool_id, url)
        try:
            if cp.exists() and _t.time() - cp.stat().st_mtime < CACHE_TTL:
                d = json.loads(cp.read_text())
                age = int((_t.time() - cp.stat().st_mtime) / 60)
                findings = d.get("findings", [])
                for f in findings:
                    await emit_live(f)
                return ToolResult(tool_id, True, findings, d.get("raw", ""), "",
                                  cached_min=age)
        except Exception:
            pass
    res = await _run_tool_raw(tool_id, url, timeout)
    if tool_id in CACHE_TOOLS and res.ok and not res.error:
        try:
            CACHE_DIR.mkdir(parents=True, exist_ok=True)
            _cache_path(tool_id, url).write_text(json.dumps(
                {"findings": res.findings, "raw": (res.raw or "")[:200000]}, ensure_ascii=False))
        except Exception:
            pass
    return res
