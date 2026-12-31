"""Built-in FastAPI e-commerce target service with deliberate defects for ApiPilot MVP."""

import asyncio
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from threading import RLock
from typing import Annotated, Any

import jwt
from fastapi import (
    Depends,
    FastAPI,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import JSONResponse, StreamingResponse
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
    defects_enabled: bool = True


_store = _TargetStore()


def set_defects_enabled(enabled: bool) -> bool:
    """切换靶场缺陷开关（True=含缺陷版，False=已修复版，用于差分评测）。"""
    with _store.lock:
        _store.defects_enabled = bool(enabled)
        return _store.defects_enabled


def is_defects_enabled() -> bool:
    """返回靶场当前是否开启缺陷模式。"""
    with _store.lock:
        return _store.defects_enabled


def reset_state(*, defects_enabled: bool | None = None) -> None:
    """Reset in-memory users, orders, and seeded product stock for clean test runs."""
    with _store.lock:
        _store.users.clear()
        _store.users_by_username.clear()
        _store.products = _seed_products()
        _store.orders.clear()
        _store.next_user_id = 1
        _store.next_order_id = 1
        _store.defects_enabled = True if defects_enabled is None else bool(defects_enabled)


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


class _DefectsToggleRequest(BaseModel):
    enabled: bool = True


_INTERNAL_LOOPBACK_CLIENTS = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})


def _is_internal_caller_allowed(request: Request) -> bool:
    """内部端点仅放行回环来源，或配置共享令牌且 X-Internal-Token 恒定时间匹配的调用方。"""
    expected_token = (os.environ.get("TARGET_APP_INTERNAL_TOKEN") or "").strip()
    provided_token = (request.headers.get("x-internal-token") or "").strip()
    if expected_token and provided_token and hmac.compare_digest(
        provided_token.encode("utf-8"), expected_token.encode("utf-8")
    ):
        return True
    client = request.client
    if client is None:
        return True
    raw_host = (client.host or "").strip().lower()
    if raw_host.startswith("[") and raw_host.endswith("]"):
        raw_host = raw_host[1:-1]
    if raw_host in _INTERNAL_LOOPBACK_CLIENTS:
        return True
    return raw_host == "::ffff:127.0.0.1"


def _require_internal_caller(request: Request) -> None:
    if not _is_internal_caller_allowed(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Internal endpoints are restricted to loopback callers",
        )


@app.post("/_internal/reset", include_in_schema=False)
def internal_reset(
    request: Request,
    defects_enabled: bool | None = None,
) -> dict[str, str | bool]:
    """Internal helper endpoint to reset in-memory state between external subprocess runs."""
    _require_internal_caller(request)
    reset_state(defects_enabled=defects_enabled)
    return {"status": "reset", "defects_enabled": is_defects_enabled()}


@app.post("/_internal/defects", include_in_schema=False)
def internal_set_defects(
    request: Request,
    payload: _DefectsToggleRequest,
) -> dict[str, bool]:
    """内部控制端点：在差分评测时切换靶场缺陷/已修复模式（不暴露到 OpenAPI）。"""
    _require_internal_caller(request)
    return {"defects_enabled": set_defects_enabled(payload.enabled)}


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
    responses={
        401: {"description": "Authentication required"},
        404: {"description": "Product not found"},
        409: {"description": "Insufficient product stock"},
        422: {"description": "Invalid order quantity or request payload"},
    },
)
def create_order(
    payload: CreateOrderRequest,
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
) -> ApiResponse[OrderOut]:
    """Create an order for the authenticated user.

    Quantity must be a positive integer within available product stock.
    """
    # 内置缺陷 D1：defects_enabled=True 时故意跳过 quantity <= 0 与超库存校验。
    with _store.lock:
        product = _store.products.get(payload.product_id)
        if product is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Product not found",
            )

        if not _store.defects_enabled:
            if payload.quantity <= 0:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Quantity must be greater than 0",
                )
            if payload.quantity > product.stock:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Insufficient product stock",
                )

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
    responses={
        401: {"description": "Authentication required"},
        403: {"description": "Forbidden when querying another user's orders"},
    },
)
def list_orders(
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
    user_id: Annotated[int | None, Query(description="Optional user ID filter")] = None,
) -> ApiResponse[OrderListData]:
    """List orders belonging to the authenticated user."""
    # 内置缺陷 D2（列表越权）：defects_enabled=True 时允许传入他人 user_id 越权查询。
    with _store.lock:
        if not _store.defects_enabled and user_id is not None and user_id != current_user.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: cannot view other users' orders",
            )
        target_user_id = current_user.id if user_id is None else user_id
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
    responses={
        401: {"description": "Authentication required"},
        404: {"description": "Order not found or not owned by current user"},
    },
)
def get_order(
    order_id: int,
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
) -> ApiResponse[OrderOut]:
    """Fetch order details by ID for the authenticated owner."""
    # 内置缺陷 D2（详情 IDOR）：defects_enabled=True 时跳过归属校验暴露他人订单。
    with _store.lock:
        order = _store.orders.get(order_id)
        defects_on = _store.defects_enabled

    if order is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Order not found",
        )
    if not defects_on and order.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Order not found",
        )
    return ApiResponse(data=_to_order_out(order))


class _SseStreamRequest(BaseModel):
    """内置演示 SSE 流式请求参数（不暴露到既有 REST OpenAPI 契约）。"""

    prompt: str = Field(default="hello", max_length=200)
    chunks: int = Field(default=3, ge=1, le=20)
    delay_ms: int = Field(default=5, ge=0, le=500)
    emit_done: bool = True
    include_secret_sample: bool = False


async def _iter_demo_sse_frames(
    payload: _SseStreamRequest,
    *,
    username: str | None = None,
) -> AsyncIterator[str]:
    delay_s = payload.delay_ms / 1000.0
    words = [f"{payload.prompt}-{idx + 1}" for idx in range(payload.chunks)]
    yield ": stream-open\n\n"
    for idx, word in enumerate(words):
        if delay_s > 0:
            await asyncio.sleep(delay_s)
        frame: dict[str, Any] = {
            "index": idx,
            "delta": word,
            "done": False,
        }
        if username:
            frame["user"] = username
        if payload.include_secret_sample and idx == 0:
            frame["api_key"] = "sk-live-secret-should-mask-9999"
        yield f"id: evt-{idx + 1}\nevent: delta\ndata: {json.dumps(frame, ensure_ascii=False)}\n\n"

    summary_frame: dict[str, Any] = {
        "done": True,
        "total_chunks": payload.chunks,
        "prompt": payload.prompt,
        "finish_reason": "stop",
    }
    if username:
        summary_frame["user"] = username
    yield (
        f"id: evt-summary\nevent: summary\n"
        f"data: {json.dumps(summary_frame, ensure_ascii=False)}\n\n"
    )
    if payload.emit_done:
        yield "event: done\ndata: [DONE]\n\n"


@app.post("/events/stream", include_in_schema=False)
async def demo_sse_stream(
    payload: _SseStreamRequest | None = None,
) -> StreamingResponse:
    """内置离线 SSE 演示端点（用于阶段 A 流式解析、TTFB、哨兵、超时与脱敏回归测试）。"""
    req = payload or _SseStreamRequest()
    return StreamingResponse(
        _iter_demo_sse_frames(req),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/events/secure-stream", include_in_schema=False)
async def demo_secure_sse_stream(
    current_user: Annotated[_UserRecord, Depends(get_current_user)],
    payload: _SseStreamRequest | None = None,
) -> StreamingResponse:
    """带 JWT 鉴权的内置 SSE 演示端点（验证 401 自动刷新与鉴权流式消费）。"""
    req = payload or _SseStreamRequest()
    return StreamingResponse(
        _iter_demo_sse_frames(req, username=current_user.username),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _resolve_ws_user(auth_header: str | None) -> _UserRecord | None:
    """复用靶场 JWT 校验逻辑解析 WebSocket 握手 Bearer 令牌。"""
    if not auth_header:
        return None
    scheme, _, credentials = auth_header.partition(" ")
    token = credentials.strip()
    if scheme.strip().lower() != "bearer" or not token:
        return None
    try:
        payload = jwt.decode(token, JWT_SECRET_KEY, algorithms=[JWT_ALGORITHM])
        subject = payload.get("sub")
        user_id = int(subject) if subject is not None else -1
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None
    with _store.lock:
        return _store.users.get(user_id)


def _parse_ws_echo_payload(raw_text: str) -> tuple[bool, Any]:
    """解析 WebSocket 回显消息，返回 (是否请求优雅关闭, 回显数据)。"""
    stripped = raw_text.strip()
    if stripped == "close":
        return True, None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict) and parsed.get("action") == "close":
        return True, None
    return False, parsed if parsed is not None else raw_text


async def _receive_ws_text(websocket: WebSocket) -> str | None:
    """读取下一帧文本消息（二进制帧按 UTF-8 解码），断开时返回 None。"""
    message = await websocket.receive()
    if message.get("type") == "websocket.disconnect":
        return None
    text_value = message.get("text")
    if isinstance(text_value, str):
        return text_value
    bytes_value = message.get("bytes")
    if isinstance(bytes_value, bytes):
        return bytes_value.decode("utf-8", errors="replace")
    return ""


@app.websocket("/ws/echo")
async def demo_ws_echo(websocket: WebSocket) -> None:
    """内置离线 WebSocket 回显靶场端点（文本/JSON 回显与优雅关闭）。"""
    await websocket.accept()
    seq = 0
    try:
        while True:
            raw_text = await _receive_ws_text(websocket)
            if raw_text is None:
                return
            should_close, echo_value = _parse_ws_echo_payload(raw_text)
            if should_close:
                await websocket.close(code=1000)
                return
            seq += 1
            await websocket.send_json({"echo": echo_value, "seq": seq})
    except WebSocketDisconnect:
        return


@app.websocket("/ws/secure-echo")
async def demo_ws_secure_echo(websocket: WebSocket) -> None:
    """带 JWT 握手鉴权的离线 WebSocket 回显靶场端点。"""
    user = _resolve_ws_user(websocket.headers.get("authorization"))
    if user is None:
        extensions = websocket.scope.get("extensions")
        if isinstance(extensions, dict) and "websocket.http.response" in extensions:
            await websocket.send_denial_response(
                JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={"detail": "Invalid or missing access token"},
                    headers={"WWW-Authenticate": "Bearer"},
                )
            )
            return
        await websocket.accept()
        await websocket.close(code=1008)
        return
    await websocket.accept()
    try:
        while True:
            raw_text = await _receive_ws_text(websocket)
            if raw_text is None:
                return
            should_close, echo_value = _parse_ws_echo_payload(raw_text)
            if should_close:
                await websocket.close(code=1000)
                return
            await websocket.send_json({"user": user.username, "echo": echo_value})
    except WebSocketDisconnect:
        return


# WebSocket 路由天然不进入 OpenAPI 契约（保持既有 7 路径 8 操作零回归）


class _GraphQLDemoRequest(BaseModel):
    """内置轻量演示 GraphQL 请求体（不暴露到既有 REST OpenAPI 契约）。"""

    query: str = Field(min_length=1, max_length=20_000)
    variables: dict[str, Any] | None = None
    operationName: str | None = None


_DEMO_GRAPHQL_INTROSPECTION: dict[str, Any] = {
    "__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "types": [
            {
                "kind": "OBJECT",
                "name": "Query",
                "fields": [
                    {
                        "name": "products",
                        "description": "List seeded e-commerce products",
                        "isDeprecated": False,
                        "args": [
                            {
                                "name": "category",
                                "description": "Optional category filter",
                                "defaultValue": None,
                                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                            }
                        ],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {
                                "kind": "LIST",
                                "name": None,
                                "ofType": {
                                    "kind": "NON_NULL",
                                    "name": None,
                                    "ofType": {"kind": "OBJECT", "name": "Product", "ofType": None},
                                },
                            },
                        },
                    },
                    {
                        "name": "product",
                        "description": "Fetch a single product by integer ID",
                        "isDeprecated": False,
                        "args": [
                            {
                                "name": "id",
                                "description": "Product ID",
                                "defaultValue": None,
                                "type": {
                                    "kind": "NON_NULL",
                                    "name": None,
                                    "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None},
                                },
                            }
                        ],
                        "type": {"kind": "OBJECT", "name": "Product", "ofType": None},
                    },
                    {
                        "name": "myOrders",
                        "description": "List orders owned by authenticated user",
                        "isDeprecated": False,
                        "args": [],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {
                                "kind": "LIST",
                                "name": None,
                                "ofType": {
                                    "kind": "NON_NULL",
                                    "name": None,
                                    "ofType": {"kind": "OBJECT", "name": "Order", "ofType": None},
                                },
                            },
                        },
                    },
                ],
                "inputFields": None,
                "enumValues": None,
            },
            {
                "kind": "OBJECT",
                "name": "Mutation",
                "fields": [
                    {
                        "name": "createOrder",
                        "description": "Create an order for the authenticated user",
                        "isDeprecated": False,
                        "args": [
                            {
                                "name": "productId",
                                "description": "Target product ID",
                                "defaultValue": None,
                                "type": {
                                    "kind": "NON_NULL",
                                    "name": None,
                                    "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None},
                                },
                            },
                            {
                                "name": "quantity",
                                "description": "Positive purchase quantity",
                                "defaultValue": None,
                                "type": {
                                    "kind": "NON_NULL",
                                    "name": None,
                                    "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None},
                                },
                            },
                        ],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {"kind": "OBJECT", "name": "Order", "ofType": None},
                        },
                    }
                ],
                "inputFields": None,
                "enumValues": None,
            },
            {
                "kind": "OBJECT",
                "name": "Product",
                "fields": [
                    {
                        "name": "id",
                        "args": [],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None},
                        },
                    },
                    {
                        "name": "name",
                        "args": [],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {"kind": "SCALAR", "name": "String", "ofType": None},
                        },
                    },
                    {
                        "name": "category",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                    },
                    {
                        "name": "price",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "Float", "ofType": None},
                    },
                    {
                        "name": "stock",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "Int", "ofType": None},
                    },
                ],
                "inputFields": None,
                "enumValues": None,
            },
            {
                "kind": "OBJECT",
                "name": "Order",
                "fields": [
                    {
                        "name": "id",
                        "args": [],
                        "type": {
                            "kind": "NON_NULL",
                            "name": None,
                            "ofType": {"kind": "SCALAR", "name": "Int", "ofType": None},
                        },
                    },
                    {
                        "name": "productId",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "Int", "ofType": None},
                    },
                    {
                        "name": "quantity",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "Int", "ofType": None},
                    },
                    {
                        "name": "totalPrice",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "Float", "ofType": None},
                    },
                    {
                        "name": "status",
                        "args": [],
                        "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                    },
                ],
                "inputFields": None,
                "enumValues": None,
            },
        ],
    }
}


def _try_optional_user(
    credentials: HTTPAuthorizationCredentials | None,
) -> _UserRecord | None:
    if credentials is None or credentials.scheme.lower() != "bearer":
        return None
    try:
        payload = jwt.decode(
            credentials.credentials,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM],
        )
        user_id = int(payload.get("sub", -1))
    except (jwt.InvalidTokenError, ValueError, TypeError):
        return None
    with _store.lock:
        return _store.users.get(user_id)


@app.post("/graphql", include_in_schema=False)
def demo_graphql_endpoint(
    payload: _GraphQLDemoRequest,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(security_scheme)],
) -> dict[str, Any]:
    """内置离线 GraphQL 演示端点（支持 Introspection、Query/Mutation 与标准 errors 结构）。"""
    q = payload.query.strip()
    vars_map = dict(payload.variables or {})
    if "__schema" in q:
        return {"data": _DEMO_GRAPHQL_INTROSPECTION}

    if "createOrder" in q:
        user = _try_optional_user(credentials)
        if user is None:
            return {
                "data": None,
                "errors": [
                    {
                        "message": "Authentication required",
                        "path": ["createOrder"],
                        "extensions": {"code": "UNAUTHENTICATED"},
                    }
                ],
            }
        raw_pid = vars_map.get("productId")
        raw_qty = vars_map.get("quantity")
        if not isinstance(raw_pid, int) or isinstance(raw_pid, bool) or not isinstance(
            raw_qty, int
        ) or isinstance(raw_qty, bool):
            return {
                "data": None,
                "errors": [
                    {
                        "message": "Variables productId and quantity must be integers",
                        "path": ["createOrder"],
                        "extensions": {"code": "BAD_USER_INPUT"},
                    }
                ],
            }
        with _store.lock:
            product = _store.products.get(raw_pid)
            if product is None:
                return {
                    "data": None,
                    "errors": [
                        {
                            "message": "Product not found",
                            "path": ["createOrder"],
                            "extensions": {"code": "NOT_FOUND"},
                        }
                    ],
                }
            if not _store.defects_enabled:
                if raw_qty <= 0:
                    return {
                        "data": None,
                        "errors": [
                            {
                                "message": "Quantity must be greater than 0",
                                "path": ["createOrder"],
                                "extensions": {"code": "BAD_USER_INPUT"},
                            }
                        ],
                    }
                if raw_qty > product.stock:
                    return {
                        "data": None,
                        "errors": [
                            {
                                "message": "Insufficient product stock",
                                "path": ["createOrder"],
                                "extensions": {"code": "CONFLICT"},
                            }
                        ],
                    }
            product.stock -= raw_qty
            oid = _store.next_order_id
            _store.next_order_id += 1
            order = _OrderRecord(
                id=oid,
                user_id=user.id,
                product_id=product.id,
                product_name=product.name,
                quantity=raw_qty,
                unit_price=product.price,
                total_price=round(product.price * raw_qty, 2),
                status="created",
                remaining_stock=product.stock,
                created_at=datetime.now(UTC),
            )
            _store.orders[oid] = order
        return {
            "data": {
                "createOrder": {
                    "id": order.id,
                    "productId": order.product_id,
                    "quantity": order.quantity,
                    "totalPrice": order.total_price,
                    "status": order.status,
                }
            }
        }

    if "myOrders" in q:
        user = _try_optional_user(credentials)
        if user is None:
            return {
                "data": None,
                "errors": [
                    {
                        "message": "Authentication required",
                        "path": ["myOrders"],
                        "extensions": {"code": "UNAUTHENTICATED"},
                    }
                ],
            }
        requested_user_id = vars_map.get("user_id", vars_map.get("userId"))
        if requested_user_id is not None and (
            not isinstance(requested_user_id, int) or isinstance(requested_user_id, bool)
        ):
            return {
                "data": None,
                "errors": [
                    {
                        "message": "Variable user_id must be an integer",
                        "path": ["myOrders"],
                        "extensions": {"code": "BAD_USER_INPUT"},
                    }
                ],
            }
        with _store.lock:
            if (
                not _store.defects_enabled
                and requested_user_id is not None
                and requested_user_id != user.id
            ):
                return {
                    "data": None,
                    "errors": [
                        {
                            "message": "Forbidden: cannot view other users' orders",
                            "path": ["myOrders"],
                            "extensions": {"code": "FORBIDDEN"},
                        }
                    ],
                }
            target_user_id = (
                requested_user_id
                if _store.defects_enabled and requested_user_id is not None
                else user.id
            )
            rows = [
                {
                    "id": o.id,
                    "productId": o.product_id,
                    "quantity": o.quantity,
                    "totalPrice": o.total_price,
                    "status": o.status,
                }
                for o in _store.orders.values()
                if o.user_id == target_user_id
            ]
        return {"data": {"myOrders": rows}}

    if "products" in q:
        category = vars_map.get("category")
        with _store.lock:
            items = list(_store.products.values())
        if isinstance(category, str) and category:
            items = [p for p in items if p.category == category]
        return {
            "data": {
                "products": [
                    {
                        "id": p.id,
                        "name": p.name,
                        "category": p.category,
                        "price": p.price,
                        "stock": p.stock,
                    }
                    for p in items
                ]
            }
        }

    if "product" in q:
        raw_id = vars_map.get("id")
        try:
            pid_int = int(raw_id) if raw_id is not None and not isinstance(raw_id, bool) else -1
        except (TypeError, ValueError):
            return {
                "data": None,
                "errors": [
                    {
                        "message": "Invalid product id variable",
                        "path": ["product"],
                        "extensions": {"code": "BAD_USER_INPUT"},
                    }
                ],
            }
        with _store.lock:
            prod = _store.products.get(pid_int)
        if prod is None:
            return {
                "data": {"product": None},
                "errors": [
                    {
                        "message": f"Product {pid_int} not found",
                        "path": ["product"],
                        "extensions": {"code": "NOT_FOUND"},
                    }
                ],
            }
        return {
            "data": {
                "product": {
                    "id": prod.id,
                    "name": prod.name,
                    "category": prod.category,
                    "price": prod.price,
                    "stock": prod.stock,
                }
            }
        }

    return {
        "data": None,
        "errors": [
            {
                "message": "Unknown GraphQL operation",
                "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"},
            }
        ],
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("target_app.main:app", host="127.0.0.1", port=8001, reload=False)
