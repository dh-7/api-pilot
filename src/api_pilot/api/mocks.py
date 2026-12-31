"""项目级 Mock Stub CRUD 路由（/api/v1/projects/{pid}/mocks）与 HAR 转 Mock 导入路由。"""

from __future__ import annotations

from typing import Annotated, Any, cast

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from sqlalchemy.orm import Session

from api_pilot.api.deps import (
    get_current_principal,
    get_current_principal_detached,
    require_project_access,
)
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db, run_in_db_thread
from api_pilot.core.sec.redact import JsonDepthLimitError, bounded_json_loads
from api_pilot.core.security import read_upload_bytes_limited
from api_pilot.models import MockStub
from api_pilot.schemas import (
    DeleteResponse,
    HarToMocksResponse,
    MockStubCreate,
    MockStubRead,
    MockStubUpdate,
    MockTokenRead,
    MockTokenRotateResponse,
)
from api_pilot.schemas.test_case import MAX_DB_INT32_ID
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.mock_service import (
    create_mock_stub,
    delete_mock_stub,
    get_project_mock_token_status,
    import_har_to_mock_stubs,
    list_project_mock_stubs,
    revoke_project_mock_token,
    rotate_project_mock_token,
    update_mock_stub,
)
from api_pilot.specs import HarParseError

router = APIRouter(prefix="/projects/{pid}/mocks", tags=["mocks"])
import_router = APIRouter(prefix="/projects/{pid}/import", tags=["mocks"])
_MULTIPART_OVERHEAD_BYTES = 65_536


def _ensure_valid_db_id(value: int) -> None:
    """越界主键直接返回防枚举 404，杜绝超大整型进入 SQLite/PostgreSQL 绑定。"""
    if value < 1 or value > MAX_DB_INT32_ID:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Not found",
        )


def _build_replay_request(request: Request, body: bytes) -> Request:
    """用已预读请求体构造内部重放 Request，兼容 Starlette form() 解析。"""
    delivered = False

    async def _replay_receive() -> dict[str, Any]:
        nonlocal delivered
        if delivered:
            return {"type": "http.request", "body": b"", "more_body": False}
        delivered = True
        return {"type": "http.request", "body": body, "more_body": False}

    return Request(request.scope, receive=_replay_receive)


async def _read_request_bytes_limited(request: Request, *, max_bytes: int) -> bytes:
    """流式读取请求体并强制统一上传体积上限，防止大包 DoS。"""
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded HAR exceeds maximum allowed size of {max_bytes} bytes",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _check_content_length(request: Request, max_bytes: int) -> None:
    raw_length = request.headers.get("content-length")
    if not raw_length:
        return
    try:
        declared = int(raw_length)
    except ValueError:
        return
    if declared > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Uploaded HAR exceeds maximum allowed size of {max_bytes} bytes",
        )


async def _read_har_import_bytes(request: Request, *, max_bytes: int) -> bytes:
    """兼容 multipart UploadFile 上传与 JSON Body har_text 两种 HAR 导入载体。"""
    content_type = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()

    if content_type == "application/json":
        _check_content_length(request, max_bytes)
        raw_body = await _read_request_bytes_limited(request, max_bytes=max_bytes)
        try:
            payload = bounded_json_loads(
                raw_body.decode("utf-8-sig"),
                max_depth=64,
                max_bytes=max_bytes,
            )
        except (UnicodeDecodeError, JsonDepthLimitError, ValueError, RecursionError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="请求体必须为合法 JSON（包含 har_text 字段）",
            ) from exc
        har_text = payload.get("har_text") if isinstance(payload, dict) else None
        if not isinstance(har_text, str) or not har_text.strip():
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="JSON 请求体必须包含非空字符串字段 har_text",
            )
        har_bytes = har_text.encode("utf-8")
        if len(har_bytes) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"Uploaded HAR exceeds maximum allowed size of {max_bytes} bytes",
            )
        return har_bytes

    if content_type in {"multipart/form-data", "application/x-www-form-urlencoded"}:
        prefetch_limit = max_bytes + _MULTIPART_OVERHEAD_BYTES
        _check_content_length(request, prefetch_limit)
        prefetched_body = await _read_request_bytes_limited(
            request,
            max_bytes=prefetch_limit,
        )
        replay_request = _build_replay_request(request, prefetched_body)
        form = await replay_request.form()
        try:
            file_obj = form.get("file")
            if file_obj is not None and not isinstance(file_obj, str):
                return read_upload_bytes_limited(
                    cast(UploadFile, file_obj),
                    max_bytes=max_bytes,
                )
            har_text = form.get("har_text")
            if isinstance(har_text, str) and har_text.strip():
                har_bytes = har_text.encode("utf-8")
                if len(har_bytes) > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        detail=f"Uploaded HAR exceeds maximum allowed size of {max_bytes} bytes",
                    )
                return har_bytes
        finally:
            await form.close()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="必须提供 file 上传字段或 har_text 字段",
        )

    raise HTTPException(
        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        detail="仅支持 multipart/form-data 上传 file 或 application/json 传入 har_text",
    )


@import_router.post(
    "/har-to-mocks",
    response_model=HarToMocksResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_har_to_mocks_route(
    pid: int,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal_detached)],
) -> HarToMocksResponse:
    """将 HAR 1.2 录制流量转换为项目契约 Mock 桩（maintainer+，幂等 upsert）。"""
    # 三段式：先短连接校验项目权限并立即释放（防未认证大包 DoS）→ 无 DB 流式读体 → 短连接落库审计
    await run_in_db_thread(
        request,
        lambda db: require_project_access(db, principal, pid, min_role="maintainer"),
    )
    raw_bytes = await _read_har_import_bytes(request, max_bytes=settings.max_upload_bytes)

    def _persist_and_audit(db: Session) -> HarToMocksResponse:
        try:
            result = import_har_to_mock_stubs(db, pid, raw_bytes)
        except HarParseError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

        record_audit_log(
            db,
            action="mock_stub.import_har",
            resource_type="project",
            resource_id=pid,
            project_id=pid,
            principal=principal,
            detail={
                "created": result["created"],
                "updated": result["updated"],
                "skipped": result["skipped"],
            },
            request=request,
        )
        return HarToMocksResponse.model_validate(result)

    return await run_in_db_thread(request, _persist_and_audit)


@router.get("", response_model=list[MockStubRead])
def list_mock_stubs(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
    endpoint_id: Annotated[
        int | None,
        Query(ge=1, le=MAX_DB_INT32_ID, description="Filter by endpoint ID"),
    ] = None,
) -> list[MockStub]:
    """列出项目下所有契约与规则 Mock 桩（可按 endpoint_id 精确过滤）。"""
    require_project_access(db, principal, pid, min_role="viewer")
    stubs = list_project_mock_stubs(db, pid)
    if endpoint_id is not None:
        return [stub for stub in stubs if stub.endpoint_id == endpoint_id]
    return stubs


@router.post("", response_model=MockStubRead, status_code=status.HTTP_201_CREATED)
def create_mock_stub_route(
    pid: int,
    payload: MockStubCreate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> MockStub:
    """在项目下新增一条 Mock Stub 响应规则。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    stub = create_mock_stub(db, pid, payload)
    record_audit_log(
        db,
        action="mock_stub.create",
        resource_type="mock_stub",
        resource_id=stub.id,
        project_id=pid,
        principal=principal,
        detail={"method": stub.method, "path_pattern": stub.path_pattern},
        request=request,
    )
    return stub


@router.get("/token", response_model=MockTokenRead)
def get_project_mock_token(
    pid: int,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> MockTokenRead:
    """获取项目级 Mock 网关令牌脱敏状态（viewer+，不返回明文）。"""
    require_project_access(db, principal, pid, min_role="viewer")
    response.headers["Cache-Control"] = "no-store"
    active = get_project_mock_token_status(db, pid)
    return MockTokenRead(
        project_id=pid,
        has_active_token=active is not None,
        token_prefix=active.token_prefix if active is not None else None,
        created_at=active.created_at if active is not None else None,
        last_used_at=active.last_used_at if active is not None else None,
        header_name="X-ApiPilot-Mock-Token",
        anonymous_allowed=bool(
            not settings.auth_enabled or settings.mock_gateway_allow_anonymous
        ),
    )


@router.post("/token/rotate", response_model=MockTokenRotateResponse)
def rotate_project_mock_token_route(
    pid: int,
    request: Request,
    response: Response,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> MockTokenRotateResponse:
    """签发或轮转项目级持久化 Mock 网关令牌（maintainer+，仅本次返回明文）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    response.headers["Cache-Control"] = "no-store"
    row, raw_token = rotate_project_mock_token(
        db,
        pid,
        created_by=principal.user_id,
    )
    record_audit_log(
        db,
        action="mock_token.rotate",
        resource_type="mock_token",
        resource_id=row.id,
        project_id=pid,
        principal=principal,
        detail={"token_prefix": row.token_prefix},
        request=request,
    )
    return MockTokenRotateResponse(
        project_id=pid,
        mock_token=raw_token,
        token_prefix=row.token_prefix,
        created_at=row.created_at,
        header_name="X-ApiPilot-Mock-Token",
        anonymous_allowed=bool(
            not settings.auth_enabled or settings.mock_gateway_allow_anonymous
        ),
    )


@router.delete("/token", response_model=DeleteResponse)
def revoke_project_mock_token_route(
    pid: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """吊销项目当前有效的 Mock 网关访问令牌（maintainer+）。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    revoked_count = revoke_project_mock_token(db, pid)
    record_audit_log(
        db,
        action="mock_token.revoke",
        resource_type="mock_token",
        resource_id=pid,
        project_id=pid,
        principal=principal,
        detail={"revoked_count": revoked_count},
        request=request,
    )
    return DeleteResponse(deleted=revoked_count > 0, id=pid)


@router.put("/{stub_id}", response_model=MockStubRead)
def update_mock_stub_route(
    pid: int,
    stub_id: int,
    payload: MockStubUpdate,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> MockStub:
    """更新指定的项目 Mock Stub 规则。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    _ensure_valid_db_id(pid)
    _ensure_valid_db_id(stub_id)
    stub = update_mock_stub(db, pid, stub_id, payload)
    record_audit_log(
        db,
        action="mock_stub.update",
        resource_type="mock_stub",
        resource_id=stub.id,
        project_id=pid,
        principal=principal,
        detail={"method": stub.method, "path_pattern": stub.path_pattern},
        request=request,
    )
    return stub


@router.delete("/{stub_id}", response_model=DeleteResponse)
def delete_mock_stub_route(
    pid: int,
    stub_id: int,
    request: Request,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> DeleteResponse:
    """删除指定项目 Mock Stub 规则。"""
    require_project_access(db, principal, pid, min_role="maintainer")
    _ensure_valid_db_id(pid)
    _ensure_valid_db_id(stub_id)
    delete_mock_stub(db, pid, stub_id)
    record_audit_log(
        db,
        action="mock_stub.delete",
        resource_type="mock_stub",
        resource_id=stub_id,
        project_id=pid,
        principal=principal,
        request=request,
    )
    return DeleteResponse(deleted=True, id=stub_id)
