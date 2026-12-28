from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import socket
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Optional
from urllib.parse import urlparse

from jose import JWTError, jwt
from passlib.context import CryptContext

from .config import settings

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

PRIVATE_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

URL_RE = re.compile(r"^https?://", re.I)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return pwd_context.verify(password, password_hash)


def create_token(subject: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)
    return jwt.encode(
        {"sub": subject, "exp": expire},
        settings.secret_key,
        algorithm="HS256",
    )


def decode_token(token: str) -> Optional[str]:
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        return payload.get("sub")
    except JWTError:
        return None


def normalize_host(host: str) -> str:
    host = host.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def host_matches_allowlist(host: str, allowlist: list[str]) -> bool:
    host = normalize_host(host)
    for entry in allowlist:
        entry = normalize_host(entry)
        if not entry:
            continue
        if host == entry or host.endswith("." + entry):
            return True
    return False


def is_blocked_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in PRIVATE_NETWORKS)


def resolve_host_ips(host: str) -> list[str]:
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(host, None):
            ip = info[4][0]
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror:
        pass
    return ips


def validate_scan_target(url: str, allowlist: list[str]) -> tuple[bool, str, str]:
    """Return (ok, error_message, normalized_url)."""
    url = (url or "").strip()
    if not url:
        return False, "Укажите URL", ""
    if not URL_RE.match(url):
        url = "https://" + url
    try:
        parsed = urlparse(url)
    except Exception:
        return False, "Некорректный URL", ""
    if parsed.scheme not in ("http", "https"):
        return False, "Разрешены только http и https", ""
    if not parsed.hostname:
        return False, "В URL нет хоста", ""
    host = parsed.hostname
    if host.lower() in ("localhost", "localhost.localdomain"):
        return False, "Локальные адреса запрещены (SSRF)", ""
    # literal IP?
    try:
        ipaddress.ip_address(host)
        if is_blocked_ip(host):
            return False, "Внутренние IP запрещены (SSRF)", ""
    except ValueError:
        pass
    if not host_matches_allowlist(host, allowlist):
        return False, "Хост не в белом списке. Добавьте его в Настройках.", ""
    ips = resolve_host_ips(host)
    if not ips:
        return False, "Не удалось разрешить DNS хоста", ""
    for ip in ips:
        if is_blocked_ip(ip):
            return False, f"DNS указывает на внутренний адрес ({ip}) — запрещено", ""
    # rebuild without credentials/fragments
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    normalized = f"{parsed.scheme}://{host.lower()}"
    if parsed.port and parsed.port not in (80, 443):
        normalized += f":{parsed.port}"
    normalized += path + query
    return True, "", normalized


class RateLimiter:
    def __init__(self, limit: int = 60, window: int = 60):
        self.limit = limit
        self.window = window
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.time()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True


rate_limiter = RateLimiter(settings.rate_limit_per_minute)
