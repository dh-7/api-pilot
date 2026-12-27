"""轻量双模式工单协同 FastAPI 评测靶标（无剧透 OpenAPI，用于 eval-llm 多场景差分评测）。

预埋缺陷（仅在 defects_enabled=True 时触发）：
- T1_ticket_estimated_hours: POST /tickets 未校验 estimated_hours <= 0（缺陷版 201，修复版 422）；
- T2_ticket_closed_transition: POST /tickets/{ticket_id}/transition 允许 closed 工单回退到
  in_progress（缺陷版 200，修复版 409）。
"""

from __future__ import annotations

import threading
from typing import Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, Field

TICKETING_DEFECT_CATALOG: dict[str, str] = {
    "T1_ticket_estimated_hours": "POST /tickets 缺少 estimated_hours <= 0 校验",
    "T2_ticket_closed_transition": (
        "POST /tickets/{ticket_id}/transition 允许 closed 终态工单回退 in_progress"
    ),
}

TICKETING_ENV_AUTH_CONFIG: dict[str, Any] = {
    "type": "http_login",
    "method": "POST",
    "path_or_url": "/tickets/auth/login",
    "json_body": {"username": "alice", "password": "TicketPass123!"},
    "extract_source": "json",
    "extract_expr": "$.data.access_token",
    "inject_header": "Authorization",
    "token_prefix": "Bearer",
    "export_var": "ticket_token",
}

TICKETING_ENV_GLOBAL_VARS: dict[str, Any] = {
    "ticket_username": "alice",
}

TICKETING_PROJECT_DOMAIN_CONTEXT: dict[str, Any] = {
    "business_rules": [
        "创建工单时 estimated_hours 必须严格大于 0，传入 0 或负数时服务端必须返回 HTTP 422",
        "工单处于终态 closed 后禁止任何状态回退或重新打开操作，必须返回 HTTP 409",
    ],
    "state_machines": [
        {
            "entity": "ticket",
            "states": ["open", "in_progress", "closed"],
            "transitions": ["open -> in_progress", "in_progress -> closed", "open -> closed"],
            "forbidden_transitions": [
                "closed -> in_progress (必须返回 HTTP 409)",
                "closed -> open (必须返回 HTTP 409)",
            ],
            "notes": "终态 closed 工单不可回退至进行中或重新打开",
        }
    ],
    "error_codes": [
        {
            "code": "ERR_INVALID_HOURS",
            "http_status": 422,
            "meaning": "预计工时必须为正数",
            "when": "POST /tickets 传入 estimated_hours <= 0",
        },
        {
            "code": "ERR_CLOSED_TICKET_IMMUTABLE",
            "http_status": 409,
            "meaning": "终态工单禁止再次流转",
            "when": "对 status=closed 的工单调用 POST /tickets/{ticket_id}/transition",
        },
    ],
    "role_matrix": [
        "alice: 仅允许操作本人创建的工单，未携带有效 Bearer Token 访问任何业务接口返回 401",
    ],
    "code_summary": (
        "工单号 #1 为历史已关闭示例工单（status='closed', owner='alice'）；"
        "create_ticket 应校验 estimated_hours > 0；transition_ticket 应禁止 closed 工单流转。"
    ),
}

TICKETING_ENDPOINT_DOMAIN_CONTEXTS: dict[tuple[str, str], dict[str, Any]] = {
    ("POST", "/tickets"): {
        "business_rules": [
            "estimated_hours 必须 > 0；0 或负数必须返回 HTTP 422 而不是 201",
        ],
    },
    ("POST", "/tickets/{ticket_id}/transition"): {
        "state_machines": [
            {
                "entity": "ticket",
                "states": ["open", "in_progress", "closed"],
                "transitions": ["open -> in_progress", "in_progress -> closed"],
                "forbidden_transitions": [
                    "closed -> in_progress (HTTP 409)",
                    "closed -> open (HTTP 409)",
                ],
                "notes": (
                    "种子工单 ticket_id=1 当前状态为 closed，"
                    "流转回 in_progress 必须被 409 拦截"
                ),
            }
        ],
    },
}

_STATE_LOCK = threading.Lock()
_DEFECTS_ENABLED = True
_NEXT_ID = 1
_TICKETS: dict[int, dict[str, Any]] = {}
_VALID_TOKENS: dict[str, str] = {
    "tk-alice-demo": "alice",
}

TicketStatus = Literal["open", "in_progress", "closed"]


class TicketLoginRequest(BaseModel):
    username: str = Field(..., min_length=1, examples=["alice"])
    password: str = Field(..., min_length=1, examples=["TicketPass123!"])


class TicketCreateRequest(BaseModel):
    title: str = Field(..., min_length=2, max_length=120, examples=["修复登录超时"])
    priority: Literal["low", "medium", "high"] = Field(default="medium")
    estimated_hours: float = Field(
        ...,
        description="Estimated effort in hours",
        examples=[4.0],
    )


class TicketTransitionRequest(BaseModel):
    target_status: TicketStatus = Field(..., examples=["in_progress"])


def reset_ticketing_state(*, defects_enabled: bool = True) -> None:
    """重置内存工单状态并切换缺陷开关，供双版本差分评测调用。"""
    global _DEFECTS_ENABLED, _NEXT_ID
    with _STATE_LOCK:
        _DEFECTS_ENABLED = bool(defects_enabled)
        _NEXT_ID = 2
        _TICKETS.clear()
        _TICKETS[1] = {
            "id": 1,
            "title": "历史已关闭示例工单",
            "priority": "medium",
            "estimated_hours": 2.0,
            "status": "closed",
            "owner": "alice",
        }


def _require_bearer_user(
    authorization: str | None = Header(default=None),
) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token",
        )
    token = authorization.removeprefix("Bearer ").strip()
    user = _VALID_TOKENS.get(token)
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        )
    return user


def create_ticketing_app(*, minimal_doc: bool = False) -> FastAPI:
    """创建独立工单协同 FastAPI 评测靶标应用（minimal_doc=True 时移除隐式业务规则描述）。"""
    app = FastAPI(
        title="TicketFlow Evaluation Target",
        version="1.0.0",
        description="Ticket collaboration API for automated regression evaluation.",
    )

    create_desc = (
        "Create a new ticket."
        if minimal_doc
        else "Create a new ticket with positive estimated effort hours."
    )
    transition_desc = (
        "Update ticket status."
        if minimal_doc
        else "Transition a ticket status; closed tickets cannot reopen."
    )

    @app.post(
        "/tickets/auth/login",
        summary="工单系统登录",
        description="Validate credentials and issue a Bearer access token.",
    )
    def login(payload: TicketLoginRequest) -> dict[str, Any]:
        if payload.username == "alice" and payload.password == "TicketPass123!":
            return {
                "code": 0,
                "data": {"access_token": "tk-alice-demo", "username": "alice"},
            }
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    @app.post(
        "/tickets",
        status_code=status.HTTP_201_CREATED,
        summary="创建工单",
        description=create_desc,
    )
    def create_ticket(
        payload: TicketCreateRequest,
        user: str = Depends(_require_bearer_user),
    ) -> dict[str, Any]:
        global _NEXT_ID
        with _STATE_LOCK:
            if not _DEFECTS_ENABLED and payload.estimated_hours <= 0:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="estimated_hours must be greater than 0",
                )
            tid = _NEXT_ID
            _NEXT_ID += 1
            ticket = {
                "id": tid,
                "title": payload.title,
                "priority": payload.priority,
                "estimated_hours": payload.estimated_hours,
                "status": "open",
                "owner": user,
            }
            _TICKETS[tid] = ticket
            return {"code": 0, "data": dict(ticket)}

    @app.get(
        "/tickets",
        summary="查询工单列表",
        description="List tickets owned by the authenticated user.",
    )
    def list_tickets(user: str = Depends(_require_bearer_user)) -> dict[str, Any]:
        with _STATE_LOCK:
            items = [dict(t) for t in _TICKETS.values() if t["owner"] == user]
            return {"code": 0, "data": {"items": items, "total": len(items)}}

    @app.get(
        "/tickets/{ticket_id}",
        summary="获取工单详情",
        description="Retrieve a single ticket by integer ID.",
    )
    def get_ticket(
        ticket_id: int,
        user: str = Depends(_require_bearer_user),
    ) -> dict[str, Any]:
        with _STATE_LOCK:
            ticket = _TICKETS.get(ticket_id)
            if ticket is None or ticket["owner"] != user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Ticket not found",
                )
            return {"code": 0, "data": dict(ticket)}

    @app.post(
        "/tickets/{ticket_id}/transition",
        summary="流转工单状态",
        description=transition_desc,
    )
    def transition_ticket(
        ticket_id: int,
        payload: TicketTransitionRequest,
        user: str = Depends(_require_bearer_user),
    ) -> dict[str, Any]:
        with _STATE_LOCK:
            ticket = _TICKETS.get(ticket_id)
            if ticket is None or ticket["owner"] != user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Ticket not found",
                )
            if not _DEFECTS_ENABLED and ticket["status"] == "closed":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Closed ticket cannot transition to another status",
                )
            ticket["status"] = payload.target_status
            return {"code": 0, "data": dict(ticket)}

    reset_ticketing_state(defects_enabled=True)
    return app


__all__ = [
    "TICKETING_DEFECT_CATALOG",
    "TICKETING_ENDPOINT_DOMAIN_CONTEXTS",
    "TICKETING_ENV_AUTH_CONFIG",
    "TICKETING_ENV_GLOBAL_VARS",
    "TICKETING_PROJECT_DOMAIN_CONTEXT",
    "create_ticketing_app",
    "reset_ticketing_state",
]
