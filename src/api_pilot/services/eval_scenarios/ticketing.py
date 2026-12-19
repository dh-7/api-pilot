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


def create_ticketing_app() -> FastAPI:
    """创建独立工单协同 FastAPI 评测靶标应用。"""
    app = FastAPI(
        title="TicketFlow Evaluation Target",
        version="1.0.0",
        description="Ticket collaboration API for automated regression evaluation.",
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
        description="Create a new ticket with positive estimated effort hours.",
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
        description="Transition a ticket status; closed tickets cannot reopen.",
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
    "TICKETING_ENV_AUTH_CONFIG",
    "TICKETING_ENV_GLOBAL_VARS",
    "create_ticketing_app",
    "reset_ticketing_state",
]
