"""Environment-driven production configuration for Aegis Labyrinth."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List


@dataclass(frozen=True)
class Settings:
    app_name: str
    environment: str
    db_path: Path
    admin_token: str
    require_soc_auth: bool
    allowed_origins: List[str]
    proxy_timeout_sec: float
    webhook_timeout_sec: float
    allow_private_upstreams: bool
    log_level: str


def load_settings() -> Settings:
    base_dir = Path(__file__).resolve().parent.parent
    raw_db = os.getenv("AEGIS_DB_PATH", str(base_dir / "data" / "aegis.db"))
    origins_raw = os.getenv("AEGIS_ALLOWED_ORIGINS", "*")
    origins = [o.strip() for o in origins_raw.split(",") if o.strip()]

    return Settings(
        app_name="Aegis Labyrinth",
        environment=os.getenv("AEGIS_ENV", "development"),
        db_path=Path(raw_db),
        admin_token=os.getenv("AEGIS_ADMIN_TOKEN", "aegis-admin-dev-token"),
        require_soc_auth=os.getenv("AEGIS_REQUIRE_SOC_AUTH", "false").lower() == "true",
        allowed_origins=origins or ["*"],
        proxy_timeout_sec=float(os.getenv("AEGIS_PROXY_TIMEOUT_SEC", "10.0")),
        webhook_timeout_sec=float(os.getenv("AEGIS_WEBHOOK_TIMEOUT_SEC", "5.0")),
        allow_private_upstreams=os.getenv("AEGIS_ALLOW_PRIVATE_UPSTREAMS", "true").lower() == "true",
        log_level=os.getenv("AEGIS_LOG_LEVEL", "INFO").upper(),
    )


settings = load_settings()
