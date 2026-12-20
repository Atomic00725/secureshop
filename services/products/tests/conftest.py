"""Tests run against a real PostgreSQL (a service container in CI).

Connection settings come from the same DB_* environment variables the
service uses; defaults match docker-compose / the CI service container.
"""

from __future__ import annotations

import os
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("DB_HOST", "localhost")
os.environ.setdefault("DB_NAME", "secureshop_test")
os.environ.setdefault("DB_USER", "secureshop")
os.environ.setdefault("DB_PASSWORD", "test-only-password")
os.environ.setdefault("LOG_LEVEL", "WARNING")

from app.main import app  # noqa: E402


@pytest.fixture(scope="session")
def client() -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture(autouse=True)
def reset_catalogue(client: TestClient) -> None:
    repo = client.app.state.repo
    with repo._pool.connection() as conn:  # noqa: SLF001 - test helper
        conn.execute("TRUNCATE products RESTART IDENTITY")
    repo.migrate(seed=True)
