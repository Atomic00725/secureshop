import pytest
from fastapi.testclient import TestClient

from app.db import escape_like


def test_healthz(client: TestClient) -> None:
    assert client.get("/healthz").json() == {"status": "ok"}


def test_readyz_checks_database(client: TestClient) -> None:
    response = client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


def test_list_products_returns_seed_catalogue(client: TestClient) -> None:
    products = client.get("/api/products").json()
    assert len(products) == 6
    assert products[0]["sku"] == "SS-001"


def test_list_products_validates_paging(client: TestClient) -> None:
    assert client.get("/api/products?limit=0").status_code == 422
    assert client.get("/api/products?limit=1000").status_code == 422
    assert len(client.get("/api/products?limit=2&offset=1").json()) == 2


def test_get_product(client: TestClient) -> None:
    response = client.get("/api/products/1")
    assert response.status_code == 200
    assert response.json()["name"] == "Hardware Security Key"


def test_get_missing_product_is_404(client: TestClient) -> None:
    assert client.get("/api/products/9999").status_code == 404


def test_get_product_rejects_non_integer_id(client: TestClient) -> None:
    assert client.get("/api/products/abc").status_code == 422


def test_search_by_name(client: TestClient) -> None:
    names = [p["name"] for p in client.get("/api/products/search", params={"q": "key"}).json()]
    assert names == ["Hardware Security Key"]


@pytest.mark.parametrize(
    "payload",
    [
        "' OR '1'='1",
        "%' OR 1=1 --",
        "zz%' UNION SELECT 1, current_user, version(), '', 0, 0 --",
        "'; DROP TABLE products; --",
    ],
)
def test_search_is_not_injectable(client: TestClient, payload: str) -> None:
    """Regression test for docs/findings.md F-01: SQL in the term is just text."""
    response = client.get("/api/products/search", params={"q": payload})
    assert response.status_code == 200
    assert response.json() == []
    # the table is intact and nothing leaked into the catalogue
    assert len(client.get("/api/products").json()) == 6


def test_search_treats_wildcards_literally(client: TestClient) -> None:
    assert client.get("/api/products/search", params={"q": "%"}).json() == []
    assert client.get("/api/products/search", params={"q": "_"}).json() == []


def test_escape_like() -> None:
    assert escape_like("50%_off\\") == "50\\%\\_off\\\\"


@pytest.mark.parametrize("term", ["\x00", "abc\x00def", "line\nbreak", "\x7f"])
def test_search_rejects_control_characters(client: TestClient, term: str) -> None:
    """A NUL byte used to reach PostgreSQL and turn into a 500 (ZAP finding)."""
    assert client.get("/api/products/search", params={"q": term}).status_code == 422


def test_search_requires_a_term(client: TestClient) -> None:
    assert client.get("/api/products/search").status_code == 422
    assert client.get("/api/products/search", params={"q": "x" * 101}).status_code == 422


def test_reserve_decrements_stock(client: TestClient) -> None:
    response = client.post("/internal/products/4/reserve", json={"quantity": 10})
    assert response.status_code == 200
    assert response.json()["product"]["stock"] == 50
    assert client.get("/api/products/4").json()["stock"] == 50


def test_reserve_insufficient_stock_is_409(client: TestClient) -> None:
    response = client.post("/internal/products/5/reserve", json={"quantity": 26})
    assert response.status_code == 409
    assert client.get("/api/products/5").json()["stock"] == 25


def test_reserve_missing_product_is_404(client: TestClient) -> None:
    assert client.post("/internal/products/999/reserve", json={"quantity": 1}).status_code == 404


def test_reserve_validates_quantity(client: TestClient) -> None:
    assert client.post("/internal/products/1/reserve", json={"quantity": 0}).status_code == 422
    assert client.post("/internal/products/1/reserve", json={"quantity": 101}).status_code == 422


def test_internal_routes_are_not_in_public_openapi(client: TestClient) -> None:
    spec = client.get("/api/products/openapi.json").json()
    assert all(not path.startswith("/internal") for path in spec["paths"])
    assert "/api/products/search" in spec["paths"]


def test_metrics_exposed(client: TestClient) -> None:
    client.get("/api/products")
    body = client.get("/metrics").text
    assert "http_requests_total" in body
