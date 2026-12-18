"""项目级 Mock Stub CRUD 路由（/api/v1/projects/{pid}/mocks）。"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from api_pilot.api.deps import get_current_principal, require_project_access
from api_pilot.core.config import Settings, get_settings
from api_pilot.core.db import get_db
from api_pilot.models import MockStub
from api_pilot.schemas import (
    DeleteResponse,
    MockStubCreate,
    MockStubRead,
    MockStubUpdate,
    MockTokenRead,
)
from api_pilot.services.auth_service import AuthPrincipal, record_audit_log
from api_pilot.services.mock_service import (
    create_mock_stub,
    delete_mock_stub,
    derive_project_mock_token,
    list_project_mock_stubs,
    update_mock_stub,
)

router = APIRouter(prefix="/projects/{pid}/mocks", tags=["mocks"])


@router.get("", response_model=list[MockStubRead])
def list_mock_stubs(
    pid: int,
    db: Annotated[Session, Depends(get_db)],
    principal: Annotated[AuthPrincipal, Depends(get_current_principal)],
) -> list[MockStub]:
    """列出项目下所有契约与规则 Mock 桩。"""
    require_project_access(db, principal, pid, min_role="viewer")
    return list_project_mock_stubs(db, pid)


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
    """获取项目级 Mock 网关访问令牌（viewer+），严禁浏览器与代理缓存。"""
    require_project_access(db, principal, pid, min_role="viewer")
    response.headers["Cache-Control"] = "no-store"
    return MockTokenRead(
        project_id=pid,
        mock_token=derive_project_mock_token(pid, settings=settings),
        header_name="X-ApiPilot-Mock-Token",
        anonymous_allowed=bool(
            not settings.auth_enabled or settings.mock_gateway_allow_anonymous
        ),
    )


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
