"""Runtime configuration.

Secrets are never read from source code. Each secret can be supplied either
as ``NAME`` (plain env var, local dev only) or ``NAME_FILE`` (path to a file,
e.g. a Vault Agent template or a mounted Kubernetes Secret). ``*_FILE`` wins.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


def read_secret(name: str) -> str | None:
    file_path = os.getenv(f"{name}_FILE")
    if file_path:
        with open(file_path, encoding="utf-8") as handle:
            return handle.read().strip()
    return os.getenv(name)


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str
    db_sslmode: str
    db_pool_max: int
    seed_data: bool
    log_level: str


@lru_cache
def get_settings() -> Settings:
    password = read_secret("DB_PASSWORD")
    if not password:
        raise RuntimeError("DB_PASSWORD or DB_PASSWORD_FILE must be set")
    return Settings(
        db_host=os.getenv("DB_HOST", "localhost"),
        db_port=int(os.getenv("DB_PORT", "5432")),
        db_name=os.getenv("DB_NAME", "secureshop"),
        db_user=os.getenv("DB_USER", "secureshop"),
        db_password=password,
        db_sslmode=os.getenv("DB_SSLMODE", "prefer"),
        db_pool_max=int(os.getenv("DB_POOL_MAX", "10")),
        seed_data=_env_bool("SEED_DATA", True),
        log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
    )
