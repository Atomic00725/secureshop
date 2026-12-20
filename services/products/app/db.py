"""Data access for the products catalogue."""

from __future__ import annotations

from typing import Any

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

from .config import Settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS products (
    id          SERIAL PRIMARY KEY,
    sku         TEXT UNIQUE NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    price_cents INTEGER NOT NULL CHECK (price_cents >= 0),
    stock       INTEGER NOT NULL CHECK (stock >= 0)
)
"""

SEED_PRODUCTS: list[tuple[str, str, str, int, int]] = [
    ("SS-001", "Hardware Security Key", "FIDO2 key for phishing-resistant MFA.", 4999, 120),
    ("SS-002", "Privacy Screen Filter", "Stops shoulder surfing on a 14-inch laptop.", 2999, 75),
    ("SS-003", "Webcam Cover (3-pack)", "Slide-to-close webcam covers.", 599, 500),
    ("SS-004", "Faraday Pouch", "Blocks RF signals to and from your phone.", 1999, 60),
    ("SS-005", "Encrypted USB Drive 64GB", "Hardware-encrypted drive with a PIN pad.", 8999, 25),
    ("SS-006", "Threat Modeling Card Deck", "STRIDE cards for design reviews.", 1499, 200),
]

_MIGRATION_LOCK_ID = 7_315_001  # serialises concurrent migrations across replicas


def build_pool(settings: Settings) -> ConnectionPool:
    return ConnectionPool(
        kwargs={
            "host": settings.db_host,
            "port": settings.db_port,
            "dbname": settings.db_name,
            "user": settings.db_user,
            "password": settings.db_password,
            "sslmode": settings.db_sslmode,
            "connect_timeout": 5,
            "application_name": "products",
            "row_factory": dict_row,
        },
        min_size=1,
        max_size=settings.db_pool_max,
        open=True,
        timeout=10,
    )


def escape_like(term: str) -> str:
    """Escape LIKE/ILIKE metacharacters (PostgreSQL's default escape is a backslash)."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class ProductRepository:
    def __init__(self, pool: ConnectionPool) -> None:
        self._pool = pool

    def migrate(self, seed: bool) -> None:
        with self._pool.connection() as conn, conn.transaction():
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK_ID,))
            conn.execute(SCHEMA)
            if seed:
                with conn.cursor() as cur:
                    cur.executemany(
                        "INSERT INTO products (sku, name, description, price_cents, stock) "
                        "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (sku) DO NOTHING",
                        SEED_PRODUCTS,
                    )

    def ping(self) -> bool:
        with self._pool.connection() as conn:
            return conn.execute("SELECT 1 AS ok").fetchone() is not None

    def list(self, limit: int, offset: int) -> list[dict[str, Any]]:
        with self._pool.connection() as conn:
            return conn.execute(
                "SELECT id, sku, name, description, price_cents, stock FROM products "
                "ORDER BY id LIMIT %s OFFSET %s",
                (limit, offset),
            ).fetchall()

    def get(self, product_id: int) -> dict[str, Any] | None:
        with self._pool.connection() as conn:
            return conn.execute(
                "SELECT id, sku, name, description, price_cents, stock FROM products WHERE id = %s",
                (product_id,),
            ).fetchone()

    def search(self, term: str) -> list[dict[str, Any]]:
        # The term is sent as a bound parameter, never as SQL text, and its LIKE
        # wildcards are escaped so "%" or "_" match literally (docs/findings.md F-01).
        pattern = f"%{escape_like(term)}%"
        with self._pool.connection() as conn:
            return conn.execute(
                "SELECT id, sku, name, description, price_cents, stock FROM products "
                "WHERE name ILIKE %s OR description ILIKE %s ORDER BY id",
                (pattern, pattern),
            ).fetchall()

    def reserve(self, product_id: int, quantity: int) -> tuple[str, dict[str, Any] | None]:
        """Atomically decrement stock. Returns (outcome, product)."""
        with self._pool.connection() as conn:
            row = conn.execute(
                "UPDATE products SET stock = stock - %s WHERE id = %s AND stock >= %s "
                "RETURNING id, sku, name, description, price_cents, stock",
                (quantity, product_id, quantity),
            ).fetchone()
            if row is not None:
                return "reserved", row
            exists = conn.execute("SELECT 1 FROM products WHERE id = %s", (product_id,)).fetchone()
            return ("insufficient_stock" if exists else "not_found"), None
