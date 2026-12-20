"""SecureShop products API."""

from __future__ import annotations

import logging
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter
from prometheus_fastapi_instrumentator import Instrumentator
from pydantic import BaseModel, Field

from . import __version__
from .config import get_settings
from .db import ProductRepository, build_pool
from .logging_config import configure_logging

log = logging.getLogger("products")

SEARCHES = Counter("secureshop_product_searches_total", "Product searches served")
RESERVATIONS = Counter(
    "secureshop_stock_reservations_total", "Stock reservation attempts", ["outcome"]
)


class Product(BaseModel):
    id: int
    sku: str
    name: str
    description: str
    price_cents: int
    stock: int


class ReserveRequest(BaseModel):
    quantity: int = Field(ge=1, le=100)


class ReserveResponse(BaseModel):
    product: Product
    reserved: int


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    pool = build_pool(settings)
    repo = ProductRepository(pool)
    repo.migrate(seed=settings.seed_data)
    app.state.repo = repo
    log.info("products service started", extra={"path": "startup"})
    try:
        yield
    finally:
        pool.close()


app = FastAPI(
    title="SecureShop Products API",
    version=__version__,
    lifespan=lifespan,
    # Swagger UI pulls assets from a CDN, which our CSP blocks -- expose only the spec.
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/products/openapi.json",
)

Instrumentator(excluded_handlers=["/metrics", "/healthz", "/readyz"]).instrument(app).expose(
    app, include_in_schema=False
)


@app.middleware("http")
async def access_log(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
    start = time.perf_counter()
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    if request.url.path not in ("/healthz", "/readyz", "/metrics"):
        log.info(
            "request",
            extra={
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round((time.perf_counter() - start) * 1000, 2),
            },
        )
    return response


def _repo(request: Request) -> ProductRepository:
    return request.app.state.repo


@app.get("/healthz", include_in_schema=False)
def healthz() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/readyz", include_in_schema=False)
def readyz(request: Request) -> JSONResponse:
    try:
        _repo(request).ping()
    except Exception:  # noqa: BLE001 - readiness must never raise
        log.warning("readiness check failed: database unreachable")
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return JSONResponse({"status": "ready"})


@app.get("/api/products", response_model=list[Product])
def list_products(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0, le=10_000)] = 0,
) -> list[dict]:
    return _repo(request).list(limit=limit, offset=offset)


@app.get("/api/products/search", response_model=list[Product])
def search_products(
    request: Request,
    # Printable text only: a NUL byte made PostgreSQL raise and the API return
    # 500 (found by the ZAP API scan); control characters are now a 422.
    q: Annotated[str, Query(min_length=1, max_length=100, pattern=r"^[^\x00-\x1f\x7f]+$")],
) -> list[dict]:
    SEARCHES.inc()
    return _repo(request).search(q)


@app.get("/api/products/{product_id}", response_model=Product)
def get_product(request: Request, product_id: Annotated[int, Path(gt=0)]) -> dict:
    product = _repo(request).get(product_id)
    if product is None:
        raise HTTPException(status_code=404, detail="product not found")
    return product


# Internal endpoint: called by the orders service only. It is not routed by the
# frontend's reverse proxy, and a NetworkPolicy only admits traffic from orders.
@app.post(
    "/internal/products/{product_id}/reserve",
    response_model=ReserveResponse,
    include_in_schema=False,
)
def reserve_stock(
    request: Request, product_id: Annotated[int, Path(gt=0)], body: ReserveRequest
) -> dict:
    outcome, product = _repo(request).reserve(product_id, body.quantity)
    RESERVATIONS.labels(outcome=outcome).inc()
    if outcome == "not_found":
        raise HTTPException(status_code=404, detail="product not found")
    if outcome == "insufficient_stock":
        raise HTTPException(status_code=409, detail="insufficient stock")
    return {"product": product, "reserved": body.quantity}
