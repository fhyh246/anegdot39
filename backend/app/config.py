from __future__ import annotations

import secrets
from pathlib import Path
from pydantic_settings import BaseSettings

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / "data"
REPORTS = ROOT / "reports"
LOGS = ROOT / "logs"
FRONTEND = ROOT / "frontend"

DATA.mkdir(parents=True, exist_ok=True)
REPORTS.mkdir(parents=True, exist_ok=True)
LOGS.mkdir(parents=True, exist_ok=True)


class Settings(BaseSettings):
    app_name: str = "BLACKBOX SCANNER"
    secret_key: str = ""
    host: str = "0.0.0.0"
    port: int = 8787
    db_path: Path = DATA / "blackbox.db"
    password_file: Path = DATA / "admin_password.txt"
    secret_file: Path = DATA / "secret_key.txt"
    session_hours: int = 168
    max_concurrent_scans: int = 1
    rate_limit_per_minute: int = 60
    # Soft time budgets (seconds) per mode
    budget_basic: int = 8 * 60
    budget_advanced: int = 35 * 60
    budget_deep: int = 120 * 60
    tool_timeout_basic: int = 120
    tool_timeout_advanced: int = 420
    tool_timeout_deep: int = 900
    cors_origins: list[str] = ["*"]  # tightened after first login via tunnel URL

    class Config:
        env_prefix = "BBS_"


settings = Settings()

if settings.secret_file.exists():
    settings.secret_key = settings.secret_file.read_text().strip()
else:
    settings.secret_key = secrets.token_urlsafe(48)
    settings.secret_file.write_text(settings.secret_key + "\n")
    settings.secret_file.chmod(0o600)
