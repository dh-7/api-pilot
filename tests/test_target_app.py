"""Unit and integration tests for built-in target_app (T02)."""

from collections.abc import AsyncIterator

import httpx
import jwt
import pytest
from httpx import ASGITransport

from target_app.main import JWT_ALGORITHM, JWT_SECRET_KEY, app, reset_state


@pytest.fixture(autouse=True)
def _clean_target_state() -> None:
    """Reset target_app in-memory store before every test."""
    reset_state()


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    """Provide an AsyncClient directly bound to target_app."""
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://target") as async_client:
        yield async_client


async def _register_and_login(
    client: httpx.AsyncClient,
    username: str,
    password: str = "secret123",
    email: str | None = None,
) -> tuple[int, str]:
    """Register a user and return (user_id, access_token)."""
    user_email = email or f"{username}@example.com"
    reg_resp = await client.post(
        "/auth/register",
        json={"username": username, "password": password, "email": user_email},
    )
    assert reg_resp.status_code == 201
    user_id = reg_resp.json()["data"]["id"]

    login_resp = await client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["data"]["access_token"]
    return user_id, token


def test_openapi_schema_validity() -> None:
    """Verify app.openapi() emits a valid OpenAPI 3.x document with expected paths."""
    schema = app.openapi()

    assert str(schema.get("openapi", "")).startswith("3.")
    assert schema["info"]["title"] == "ApiPilot Target E-Commerce Service"

    paths = schema.get("paths", {})
    expected_paths = {
        "/health",
        "/auth/register",
        "/auth/login",
        "/products",
        "/products/{product_id}",
        "/orders",
        "/orders/{order_id}",
    }
    assert expected_paths.issubset(set(paths.keys()))
    assert "/_internal/reset" not in paths

    assert "post" in paths["/auth/register"]
    assert "post" in paths["/auth/login"]
    assert "get" in paths["/products"]
    assert "get" in paths["/products/{product_id}"]
    assert {"get", "post"}.issubset(set(paths["/orders"].keys()))
    assert "get" in paths["/orders/{order_id}"]

    components = schema.get("components", {})
    assert "schemas" in components
    assert "HTTPBearer" in components.get("securitySchemes", {})


async def test_normal_ecommerce_flow(client: httpx.AsyncClient) -> None:
    """Verify normal business flow: register -> login JWT -> products -> create/query orders."""
    health_resp = await client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["data"]["status"] == "ok"
    assert health_resp.json()["data"]["product_count"] == 4

    user_id, token = await _register_and_login(client, "alice")
    decoded = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
    assert decoded["sub"] == str(user_id)
    assert decoded["username"] == "alice"

    # Duplicate registration should fail cleanly.
    dup_resp = await client.post(
        "/auth/register",
        json={"username": "alice", "password": "secret123", "email": "alice2@example.com"},
    )
    assert dup_resp.status_code == 400

    # Wrong password should return 401.
    bad_login = await client.post(
        "/auth/login",
        json={"username": "alice", "password": "wrong-password"},
    )
    assert bad_login.status_code == 401

    # Query products list & detail.
    list_resp = await client.get("/products", params={"category": "peripherals"})
    assert list_resp.status_code == 200
    products = list_resp.json()["data"]["items"]
    assert len(products) == 2

    detail_resp = await client.get("/products/1")
    assert detail_resp.status_code == 200
    initial_stock = detail_resp.json()["data"]["stock"]
    unit_price = detail_resp.json()["data"]["price"]
    assert initial_stock == 10

    missing_product = await client.get("/products/9999")
    assert missing_product.status_code == 404

    # Protected endpoints require authentication.
    unauth_resp = await client.get("/orders")
    assert unauth_resp.status_code == 401

    headers = {"Authorization": f"Bearer {token}"}
    create_resp = await client.post(
        "/orders",
        headers=headers,
        json={"product_id": 1, "quantity": 2},
    )
    assert create_resp.status_code == 201
    order_data = create_resp.json()["data"]
    assert order_data["user_id"] == user_id
    assert order_data["product_id"] == 1
    assert order_data["quantity"] == 2
    assert order_data["total_price"] == round(unit_price * 2, 2)
    assert order_data["remaining_stock"] == initial_stock - 2

    # Query own orders list and order detail.
    orders_list = await client.get("/orders", headers=headers)
    assert orders_list.status_code == 200
    assert orders_list.json()["data"]["total"] == 1
    assert orders_list.json()["data"]["items"][0]["id"] == order_data["id"]

    order_detail = await client.get(f"/orders/{order_data['id']}", headers=headers)
    assert order_detail.status_code == 200
    assert order_detail.json()["data"]["id"] == order_data["id"]

    # Reset restores seeded stock and clears users/orders.
    reset_resp = await client.post("/_internal/reset")
    assert reset_resp.status_code == 200
    restored_product = await client.get("/products/1")
    assert restored_product.json()["data"]["stock"] == 10


async def test_defect_1_order_missing_quantity_and_stock_validation(
    client: httpx.AsyncClient,
) -> None:
    """Reproduce Defect #1: POST /orders allows quantity <= 0 and stock overselling."""
    _, token = await _register_and_login(client, "buyer_defect1")
    headers = {"Authorization": f"Bearer {token}"}

    # 1a. Negative quantity creates an invalid negative-amount order and inflates stock.
    neg_resp = await client.post(
        "/orders",
        headers=headers,
        json={"product_id": 1, "quantity": -2},
    )
    assert neg_resp.status_code == 201
    neg_order = neg_resp.json()["data"]
    assert neg_order["quantity"] == -2
    assert neg_order["total_price"] < 0
    assert neg_order["remaining_stock"] == 12

    # 1b. Zero quantity is also accepted without validation.
    zero_resp = await client.post(
        "/orders",
        headers=headers,
        json={"product_id": 2, "quantity": 0},
    )
    assert zero_resp.status_code == 201
    assert zero_resp.json()["data"]["quantity"] == 0
    assert zero_resp.json()["data"]["total_price"] == 0

    # 1c. Ordering far more than available stock (5) succeeds and drives stock negative.
    oversell_resp = await client.post(
        "/orders",
        headers=headers,
        json={"product_id": 3, "quantity": 50},
    )
    assert oversell_resp.status_code == 201
    oversell_order = oversell_resp.json()["data"]
    assert oversell_order["remaining_stock"] == -45

    product_after = await client.get("/products/3")
    assert product_after.json()["data"]["stock"] == -45


async def test_defect_2_order_horizontal_privilege_escalation(
    client: httpx.AsyncClient,
) -> None:
    """Reproduce Defect #2: user B can read user A's orders (IDOR vulnerability)."""
    user_a_id, token_a = await _register_and_login(client, "victim_user_a")
    user_b_id, token_b = await _register_and_login(client, "attacker_user_b")
    assert user_a_id != user_b_id

    create_resp = await client.post(
        "/orders",
        headers={"Authorization": f"Bearer {token_a}"},
        json={"product_id": 1, "quantity": 1},
    )
    assert create_resp.status_code == 201
    user_a_order_id = create_resp.json()["data"]["id"]

    # User B accesses User A's order detail without ownership check.
    idor_detail = await client.get(
        f"/orders/{user_a_order_id}",
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert idor_detail.status_code == 200
    assert idor_detail.json()["data"]["id"] == user_a_order_id
    assert idor_detail.json()["data"]["user_id"] == user_a_id

    # User B can also query User A's orders list via user_id filter.
    idor_list = await client.get(
        "/orders",
        params={"user_id": user_a_id},
        headers={"Authorization": f"Bearer {token_b}"},
    )
    assert idor_list.status_code == 200
    assert idor_list.json()["data"]["total"] == 1
    assert idor_list.json()["data"]["items"][0]["id"] == user_a_order_id
