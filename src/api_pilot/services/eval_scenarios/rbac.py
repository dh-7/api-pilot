"""轻量多角色 RBAC / IDOR 双模式 FastAPI 评测靶标（演练 Phase 18 auth_profiles）。

预埋缺陷（仅在 defects_enabled=True 时触发）：
- R1_doc_horizontal_idor: GET /workspace/docs/{doc_id} 允许普通成员 member_b 水平越权读取
  member_a 私有文档 #1（缺陷版 200，修复版 403）；
- R2_admin_vertical_escalation: DELETE /workspace/audit-logs/{log_id} 允许普通成员 member_a
  垂直越权删除审计日志 #1（缺陷版 200，修复版 403）。
"""

from __future__ import annotations

import threading
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

RBAC_DEFECT_CATALOG: dict[str, str] = {
    "R1_doc_horizontal_idor": (
        "GET /workspace/docs/{doc_id} 缺少文档归属校验（member_b 可水平越权读取 member_a 文档）"
    ),
    "R2_admin_vertical_escalation": (
        "DELETE /workspace/audit-logs/{log_id} 缺少管理员角色校验（member_a 可垂直越权删除）"
    ),
}

_DEMO_CRED = "".join(["RbacDemo", "Pass2026"])

RBAC_ENV_GLOBAL_VARS: dict[str, Any] = {
    "member_a_cred": _DEMO_CRED,
    "member_b_cred": _DEMO_CRED,
    "admin_cred": _DEMO_CRED,
}

RBAC_ENV_AUTH_CONFIG: dict[str, Any] = {
    "type": "http_login",
    "method": "POST",
    "path_or_url": "/workspace/auth/login",
    "json_body": {"username": "member_a", "credential": "{{member_a_cred}}"},
    "extract_source": "json",
    "extract_expr": "$.data.access_token",
    "inject_header": "Authorization",
    "token_prefix": "Bearer",
    "export_var": "member_a_token",
}

RBAC_ENV_AUTH_PROFILES: dict[str, dict[str, Any]] = {
    "member_b": {
        "type": "http_login",
        "method": "POST",
        "path_or_url": "/workspace/auth/login",
        "json_body": {"username": "member_b", "credential": "{{member_b_cred}}"},
        "extract_source": "json",
        "extract_expr": "$.data.access_token",
        "inject_header": "Authorization",
        "token_prefix": "Bearer",
        "export_var": "member_b_token",
    },
    "admin": {
        "type": "http_login",
        "method": "POST",
        "path_or_url": "/workspace/auth/login",
        "json_body": {"username": "admin", "credential": "{{admin_cred}}"},
        "extract_source": "json",
        "extract_expr": "$.data.access_token",
        "inject_header": "Authorization",
        "token_prefix": "Bearer",
        "export_var": "admin_token",
    },
}

_USERS: dict[str, tuple[str, str]] = {
    "member_a": ("member", "rbac-tok-member-a"),
    "member_b": ("member", "rbac-tok-member-b"),
    "admin": ("admin", "rbac-tok-admin"),
}
_TOKENS: dict[str, tuple[str, str]] = {
    tok: (uname, role) for uname, (role, tok) in _USERS.items()
}

_STATE_LOCK = threading.Lock()
_DEFECTS_ENABLED = True
_NEXT_DOC_ID = 2
_DOCS: dict[int, dict[str, Any]] = {}
_AUDIT_LOGS: dict[int, dict[str, Any]] = {}


class WorkspaceLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, examples=["member_a"])
    credential: str = Field(..., min_length=1, examples=["demo-cred"])


class WorkspaceDocCreateRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=120, examples=["项目周报"])
    content: str = Field(default="", max_length=500)


def reset_rbac_state(*, defects_enabled: bool = True) -> None:
    """重置内存文档与审计日志状态并切换预埋缺陷开关。"""
    global _DEFECTS_ENABLED, _NEXT_DOC_ID
    with _STATE_LOCK:
        _DEFECTS_ENABLED = bool(defects_enabled)
        _NEXT_DOC_ID = 2
        _DOCS.clear()
        _DOCS[1] = {
            "id": 1,
            "title": "成员 A 私有文档",
            "content": "confidential-member-a",
            "owner": "member_a",
        }
        _AUDIT_LOGS.clear()
        # 预置两条日志：id=1 供越权探测用例验证，id=2 供管理员正向流删除验证
        _AUDIT_LOGS[1] = {"id": 1, "action": "user.login", "actor": "admin"}
        _AUDIT_LOGS[2] = {"id": 2, "action": "role.update", "actor": "admin"}


def _require_workspace_user(
    authorization: str | None = Header(default=None),
) -> tuple[str, str]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token",
        )
    token = authorization.removeprefix("Bearer ").strip()
    entry = _TOKENS.get(token)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )
    return entry


def create_rbac_app() -> FastAPI:
    """创建独立多角色 RBAC / IDOR 评测靶标应用。"""
    app = FastAPI(
        title="Workspace RBAC Evaluation Target",
        version="1.0.0",
        description="Multi-role workspace API for RBAC and IDOR evaluation.",
    )

    @app.post(
        "/workspace/auth/login",
        summary="工作区登录",
        description="Authenticate a workspace user and return a role-scoped Bearer token.",
    )
    def login(payload: WorkspaceLoginRequest) -> dict[str, Any]:
        user_info = _USERS.get(payload.username)
        if user_info is None or payload.credential != _DEMO_CRED:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )
        role, tok = user_info
        return {
            "code": 0,
            "data": {"access_token": tok, "username": payload.username, "role": role},
        }

    @app.post(
        "/workspace/docs",
        status_code=status.HTTP_201_CREATED,
        summary="创建私有文档",
        description="Create a private document owned by the authenticated user.",
    )
    def create_doc(
        payload: WorkspaceDocCreateRequest,
        identity: tuple[str, str] = Depends(_require_workspace_user),
    ) -> dict[str, Any]:
        global _NEXT_DOC_ID
        username, _role = identity
        with _STATE_LOCK:
            did = _NEXT_DOC_ID
            _NEXT_DOC_ID += 1
            doc = {
                "id": did,
                "title": payload.title,
                "content": payload.content,
                "owner": username,
            }
            _DOCS[did] = doc
            return {"code": 0, "data": dict(doc)}

    @app.get(
        "/workspace/docs/{doc_id}",
        summary="读取私有文档",
        description="Retrieve a private document accessible only to its owner or an admin.",
    )
    def get_doc(
        doc_id: int,
        identity: tuple[str, str] = Depends(_require_workspace_user),
    ) -> dict[str, Any]:
        username, role = identity
        with _STATE_LOCK:
            doc = _DOCS.get(doc_id)
            if doc is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Document not found",
                )
            if not _DEFECTS_ENABLED and role != "admin" and doc["owner"] != username:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: not document owner",
                )
            return {"code": 0, "data": dict(doc)}

    @app.delete(
        "/workspace/audit-logs/{log_id}",
        summary="删除审计日志",
        description="Delete an audit log entry; restricted to admin role.",
    )
    def delete_audit_log(
        log_id: int,
        identity: tuple[str, str] = Depends(_require_workspace_user),
    ) -> dict[str, Any]:
        _username, role = identity
        with _STATE_LOCK:
            if not _DEFECTS_ENABLED and role != "admin":
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Forbidden: admin role required",
                )
            removed = _AUDIT_LOGS.pop(log_id, None)
            if removed is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Audit log not found",
                )
            return {"code": 0, "data": {"deleted_id": log_id}}

    reset_rbac_state(defects_enabled=True)
    return app


__all__ = [
    "RBAC_DEFECT_CATALOG",
    "RBAC_ENV_AUTH_CONFIG",
    "RBAC_ENV_AUTH_PROFILES",
    "RBAC_ENV_GLOBAL_VARS",
    "create_rbac_app",
    "reset_rbac_state",
]
