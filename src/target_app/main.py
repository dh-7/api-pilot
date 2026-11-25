"""Built-in FastAPI e-commerce target service with deliberate defects for ApiPilot MVP."""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import RLock
from typing import Annotated

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

JWT_SECRET_KEY = "apipilot-target-app-dev-secret-key-2026"
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = 60

security_scheme = HTTPBearer(auto_error=False)


class ApiResponse[T](BaseModel):
    """Standard response envelope returned by all target_app endpoints."""

    code: int = Field(default=0, description="Business status code, 0 indicates success")
    message: str = Field(default="ok", description="Human-readable status message")
    data: T


class HealthData(BaseModel):
    """Health check payload."""

    status: str
    service: str
    product_count: int


class RegisterRequest(BaseModel):
    """User registration payload."""

    username: str = Field(..., min_length=3, max_length=50, description="Unique username")
    password: str = Field(..., min_length=6, max_length=128, description="Account password")
    email: str = Field(..., min_length=5, max_length=120, description="User email address")


class UserOut(BaseModel):
    """Public user representation without password hash."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    created_at: datetime


class LoginRequest(BaseModel):
    """User login payload."""

    username: str = Field(..., min_length=1, description="Registered username")
    password: str = Field(..., min_length=1, description="Account password")


class TokenData(BaseModel):
    """JWT login response data."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


class ProductOut(BaseModel):
    """Product catalog item."""

    id: int
    name: str
    category: str
    description: str
    price: float
    stock: int


class ProductListData(BaseModel):
    """Paginated/filtered product list wrapper."""

    items: list[ProductOut]
    total: int


class CreateOrderRequest(BaseModel):
    """Order creation request body."""

    product_id: int = Field(..., description="Target product ID")
    # Deliberate omission of gt=0 constraint so Defect #1 can be exercised via API.
    quantity: int = Field(..., description="Quantity to purchase")


class OrderOut(BaseModel):
    """Order representation returned by order endpoints."""

    id: int
    user_id: int
    product_id: int
    product_name: str
    quantity: int
    unit_price: float
    total_price: float
    status: str
    remaining_stock: int
    created_at: datetime


class OrderListData(BaseModel):
    """Order list wrapper."""

    items: list[OrderOut]
    total: int


@dataclass
class _UserRecord:
    id: int
    username: str
    email: str
    password_hash: str
    created_at: datetime


@dataclass
class _ProductRecord:
    id: int
    name: str
    category: str
    description: str
    price: float
    stock: int


@dataclass
class _OrderRecord:
    id: int
    user_id: int
    product_id: int
    product_name: str
    quantity: int
    unit_price: float
    total_price: float
    status: str
    remaining_stock: int
    created_at: datetime


def _seed_products() -> dict[int, _ProductRecord]:
    return {
        1: _ProductRecord(
            id=1,
            name="Mechanical Keyboard Pro",
            category="peripherals",
            description="Hot-swappable 75% wireless mechanical keyboard",
            price=129.0,
            stock=10,
        ),
        2: _ProductRecord(
            id=2,
            name="Ergonomic Wireless Mouse",
            category="peripherals",
            description="Lightweight 2.4GHz and Bluetooth office mouse",
            price=59.5,
            stock=25,
        ),
        3: _ProductRecord(
            id=3,
            name="USB-C 4K Docking Station",
            category="accessories",
            description="10-in-1 aluminum hub with 100W PD charging",
            price=89.0,
            stock=5,
        ),
        4: _ProductRecord(
            id=4,
            name="27-Inch IPS Studio Monitor",
            category="displays",
            description="Factory-calibrated 4K UHD USB-C display",
            price=399.0,
            stock=3,
        ),
    }


@dataclass
class _TargetStore:
    lock: RLock = field(default_factory=RLock)
    users: dict[int, _UserRecord] = field(default_factory=dict)
    users_by_username: dict[str, int] = field(default_factory=dict)
    products: dict[int, _ProductRecord] = field(default_factory=_seed_products)
    orders: dict[int, _OrderRecord] = field(default_factory=dict)
    next_user_id: int = 1
    next_order_id: int = 1


_store = _TargetStore()


def reset_state() -> None:
    """Reset in-memory users, orders, and seeded product stock for clean test runs."""
    with _store.lock:
        _store.users.clear()
        _store.users_by_username.clear()
        _store.products = _seed_products()
        _store.orders.clear()
        _store.next_user_id = 1
        _store.next_order_id = 1


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return f"{salt}${digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    salt, _, expected_hex = stored_hash.partition("$")
    if not salt or not expected_hex:
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000)
    return hmac.compare_digest(digest.hex(), expected_hex)


def _create_access_token(user: _UserRecord) -> tuple[str, int]:
    expires_delta = timedelta(minutes=JWT_EXPIRE_MINUTES)
    now = datetime.now(UTC)
    payload = {
        "sub": str(user.id),
        "username": user.username,
        "iat": int(now.timestamp()),
        "exp": int((now + expires_delta).timestamp()),
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token, int(expires_delta.total_seconds())


def _to_user_out(record: _UserRecord) -> UserOut:
    return UserOut(
        id=record.id,
        username=record.username,
        email=record.email,
        created_at=record.created_at,
    )


def _to_product_out(record: _ProductRecord) -> ProductOut:
    return ProductOut(
        id=record.id,
        name=record.name,
        category=record.category,
        description=record.description,
        price=record.price,
        stock=record.stock,
    )


def _to_order_out(record: _OrderRecord) -> OrderOut:
    return OrderOut(
        id=record.id,
        user_id=record.user_id,
        product_id=record.product_id,
        product_name=record.product_name,
        quantity=record.quantity,
        unit_price=record.unit_price,
        total_price=record.total_price,
        status=record.status,
        remaining_stock=record.remaining_stock,
        created_at=record.created_at,
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security_scheme)],
) -> _UserRecord:
    """Validate Bearer JWT and return the authenticated user record."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid authentication credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
        )
        subject = payload.get("sub")
        user_id = int(subject) if subject is not None else -1
    except (jwt.InvalidTokenError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    with _store.lock:
        user = _store.users.get(user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


app = FastAPI(
    title="ApiPilot Target E-Commerce Service",
    version="0.1.0",
    description=(
        "Built-in e-commerce target service for ApiPilot test generation, "
        "execution, and AI root-cause diagnosis verification."
    ),
)


@app.post("/_internal/reset", include_in_schema=False)
def internal_reset() -> dict[str, str]:
    """Internal helper endpoint to reset in-memory state between external subprocess runs."""
    reset_state()
    return {"status": "reset"}


@app.get(
    "/health",
    response_model=ApiResponse[HealthData],
    tags=["system"],
    summary="Target service health check",
)
def health_check() -> ApiResponse[HealthData]:
    """Return target service readiness and seeded catalog count."""
    with _store.lock:
        product_count = len(_store.products)
    return ApiResponse(
        data=HealthData(
            status="ok",
            service="target_app",
            product_count=product_count,
        )
    )


@app.post(
    "/auth/register",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[UserOut],
    tags=["auth"],
    summary="Register a new user account",
)
def register_user(payload: RegisterRequest) -> ApiResponse[UserOut]:
    """Register a user in the in-memory store."""
    with _store.lock:
        if payload.username in _store.users_by_username:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Username already exists",
            )
        user_id = _store.next_user_id
        _store.next_user_id += 1
        user = _UserRecord(
            id=user_id,
            username=payload.username,
            email=payload.email,
            password_hash=_hash_password(payload.password),
            created_at=datetime.now(UTC),
        )
        _store.users[user_id] = user
        _store.users_by_username[payload.username] = user_id

    return ApiResponse(message="registered", data=_to_user_out(user))


@app.post(
    "/auth/login",
    response_model=ApiResponse[TokenData],
    tags=["auth"],
    summary="Authenticate user and issue JWT",
)
def login_user(payload: LoginRequest) -> ApiResponse[TokenData]:
    """Verify credentials and return a signed JWT access token."""
    with _store.lock:
        user_id = _store.users_by_username.get(payload.username)
        user = _store.users.get(user_id) if user_id is not None else None

    if user is None or not _verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
        )

    token, expires_in = _create_access_token(user)
    return ApiResponse(
        message="logged_in",
        data=TokenData(
            access_token=token,
            expires_in=expires_in,
            user=_to_user_out(user),
        ),
    )


@app.get(
    "/products",
    response_model=ApiResponse[ProductListData],
    tags=["products"],
    summary="List available products",
)
def list_products(
    keyword: Annotated[str | None, Query(description="Filter by product name/description")] = None,
    category: Annotated[str | None, Query(description="Filter by exact category")] = None,
) -> ApiResponse[ProductListData]:
    """Return seeded e-commerce products with optional keyword and category filters."""
    with _store.lock:
        products = list(_store.products.values())

    if category:
        products = [p for p in products if p.category == category]
    if keyword:
        lowered = keyword.lower()
        products = [
            p
            for p in products
            if lowered in p.name.lower() or lowered in p.description.lower()
        ]

    items = [_to_product_out(p) for p in products]
    return ApiResponse(data=ProductListData(items=items, total=len(items)))


@app.get(
    "/products/{product_id}",
    response_model=ApiResponse[ProductOut],
    tags=["products"],
    summary="Get product details",
)
def get_product(product_id: int) -> ApiResponse[ProductOut]:
    """Fetch a single product by ID."""
    with _store.lock:
        product = _store.products.get(product_id)

    if product is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Product not found",
        )
    return ApiResponse(data=_to_product_out(product))


@app.post(
    "/orders",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiResponse[OrderOut],
    tags=["orders"],
    summary="Create a new order",
)
def create_order(
    payload: CreateOrderRequest,
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
) -> ApiResponse[OrderOut]:
    """Create an order for the authenticated user.

    Deliberate Defect #1:
    Does not validate `payload.quantity <= 0` or `payload.quantity > product.stock`,
    allowing zero/negative-quantity orders and negative inventory overselling.
    """
    with _store.lock:
        product = _store.products.get(payload.product_id)
        if product is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Product not found",
            )

        # Intentionally missing validation for quantity <= 0 and stock availability.
        product.stock -= payload.quantity
        total_price = round(product.price * payload.quantity, 2)

        order_id = _store.next_order_id
        _store.next_order_id += 1
        order = _OrderRecord(
            id=order_id,
            user_id=current_user.id,
            product_id=product.id,
            product_name=product.name,
            quantity=payload.quantity,
            unit_price=product.price,
            total_price=total_price,
            status="created",
            remaining_stock=product.stock,
            created_at=datetime.now(UTC),
        )
        _store.orders[order_id] = order

    return ApiResponse(message="order_created", data=_to_order_out(order))


@app.get(
    "/orders",
    response_model=ApiResponse[OrderListData],
    tags=["orders"],
    summary="List orders",
)
def list_orders(
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
    user_id: Annotated[int | None, Query(description="Optional user ID filter")] = None,
) -> ApiResponse[OrderListData]:
    """List orders for the current user, or an arbitrary user_id when supplied.

    Deliberate Defect #2 (list):
    Accepts `user_id` query filter without verifying `user_id == current_user.id`.
    """
    target_user_id = current_user.id if user_id is None else user_id
    with _store.lock:
        matched = [
            _to_order_out(order)
            for order in _store.orders.values()
            if order.user_id == target_user_id
        ]
    return ApiResponse(data=OrderListData(items=matched, total=len(matched)))


@app.get(
    "/orders/{order_id}",
    response_model=ApiResponse[OrderOut],
    tags=["orders"],
    summary="Get order details by ID",
)
def get_order(
    order_id: int,
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
) -> ApiResponse[OrderOut]:
    """Fetch order details by ID.

    Deliberate Defect #2 (detail IDOR):
    Requires authentication (`current_user`), but intentionally omits ownership
    verification (`order.user_id == current_user.id`), exposing other users' orders.
    """
    _ = current_user
    with _store.lock:
        order = _store.orders.get(order_id)

    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Order not found",
        )
    return ApiResponse(data=_to_order_out(order))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("target_app.main:app", host="127.0.0.1", port=8001, reload=False)
