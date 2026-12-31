"""R2-C2b 回归：通知响应严格校验、Flaky 分组与窗口化、锁续期瞬时异常重试。"""

from __future__ import annotations

import json
import threading
from typing import Any

import httpx
import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import Engine
from sqlalchemy.orm import Session, sessionmaker

from api_pilot.core.redis_coord import CoordinatorUnavailableError, RedisCoordinator
from api_pilot.core.sec.ssrf import post_json_with_safe_redirects
from api_pilot.models import CaseResult, Project, TestCase, TestRun, TestSuite
from api_pilot.services.analytics_service import get_project_flaky_cases
from api_pilot.services.notification_service import evaluate_provider_response
from api_pilot.services.scheduler_service import run_with_renewed_lock


@pytest.mark.asyncio
async def test_post_json_marks_truncated_response(monkeypatch: pytest.MonkeyPatch) -> None:
    """响应体达到上限时在 httpx.Response.extensions 与响应头标记截断，未截断时不标记。"""

    class _StreamTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/small":
                return httpx.Response(200, content=b'{"code": 0}')
            return httpx.Response(200, content=b"x" * (128 * 1024))

    monkeypatch.setattr(
        "api_pilot.core.security.create_ssrf_safe_async_httpx_client",
        lambda **kwargs: httpx.AsyncClient(
            transport=_StreamTransport(),
            follow_redirects=False,
        ),
    )

    resp = await post_json_with_safe_redirects(
        "http://127.0.0.1:8080/big",
        payload={"ok": True},
        allow_private_networks=True,
        max_redirects=0,
        max_response_bytes=64 * 1024,
    )
    assert len(resp.content) == 64 * 1024
    assert resp.extensions.get("apipilot_truncated") is True
    assert resp.headers.get("x-apipilot-truncated") == "1"

    small = await post_json_with_safe_redirects(
        "http://127.0.0.1:8080/small",
        payload={"ok": True},
        allow_private_networks=True,
        max_redirects=0,
        max_response_bytes=64 * 1024,
    )
    assert small.extensions.get("apipilot_truncated") is None
    assert "x-apipilot-truncated" not in small.headers


def test_evaluate_provider_response_rejects_redirect_truncated_and_malformed() -> None:
    """仅接受 2xx 且未截断响应；IM 通道必须为业务码 0 的 JSON 对象。"""
    for code in (301, 302, 303, 307, 308):
        ok, provider_code, err = evaluate_provider_response("generic", code, b"")
        assert ok is False
        assert provider_code == str(code)
        assert err
        assert evaluate_provider_response("feishu", code, b'{"code": 0}')[0] is False

    for code in (400, 404, 500, 503):
        assert evaluate_provider_response("generic", code, b"")[0] is False

    # 截断标记：显式参数、SSRF 响应 extensions/header 与 64 KiB 上限
    assert evaluate_provider_response("generic", 200, b"plain", truncated=True)[0] is False
    ext_truncated = httpx.Response(
        200,
        content=b'{"code": 0}',
        extensions={"apipilot_truncated": True},
    )
    assert evaluate_provider_response("feishu", 200, ext_truncated)[0] is False
    header_truncated = httpx.Response(
        200,
        content=b"ok",
        headers={"X-ApiPilot-Truncated": "1"},
    )
    assert evaluate_provider_response("generic", 200, header_truncated)[0] is False
    assert (
        evaluate_provider_response("generic", 200, b"x" * (64 * 1024))[0] is False
    )

    # 已知 IM 通道畸形/非对象/空响应一律失败
    assert evaluate_provider_response("feishu", 200, b"<html>not json</html>")[0] is False
    assert evaluate_provider_response("dingtalk", 200, b"[1, 2, 3]")[0] is False
    assert evaluate_provider_response("wecom", 200, b"")[0] is False

    # 正常 2xx 响应
    ok, code, err = evaluate_provider_response(
        "feishu", 200, json.dumps({"code": 0}).encode()
    )
    assert (ok, code, err) == (True, "0", None)
    assert evaluate_provider_response("dingtalk", 200, b'{"errcode": 0}')[0] is True
    assert evaluate_provider_response("wecom", 200, b'{"errcode": 0}')[0] is True
    assert evaluate_provider_response("generic", 200, b"plain text")[0] is True
    assert evaluate_provider_response("generic", 200, b"")[0] is True
    assert evaluate_provider_response("generic", 204, b"")[0] is True


def test_flaky_aggregates_renamed_case_and_windows_in_sql(
    db_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """同一 case_id 改名后合并为单条记录并展示最新名称，SQL 窗口仅加载每用例 N 条。"""
    factory = sessionmaker(
        bind=db_engine,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )
    with factory() as db:
        proj = Project(name="R2C2b Flaky")
        db.add(proj)
        db.flush()
        renamed_case = TestCase(project_id=proj.id, name="New Name")
        db.add(renamed_case)
        db.flush()
        suite = TestSuite(project_id=proj.id, name="suite", case_ids=[])
        db.add(suite)
        db.flush()
        run = TestRun(suite_id=suite.id, env_id=None, status="completed")
        db.add(run)
        db.flush()

        renamed_history = [
            ("Old Name", "passed", 1),
            ("Old Name", "failed", 1),
            ("New Name", "passed", 2),
            ("New Name", "failed", 1),
        ]
        for name, status, attempts in renamed_history:
            db.add(
                CaseResult(
                    run_id=run.id,
                    case_id=renamed_case.id,
                    case_name=name,
                    status=status,
                    attempts=attempts,
                )
            )

        windowed_case = TestCase(project_id=proj.id, name="Windowed Case")
        db.add(windowed_case)
        db.flush()
        window_statuses = ["passed" if i % 2 == 0 else "failed" for i in range(25)]
        for status in window_statuses:
            db.add(
                CaseResult(
                    run_id=run.id,
                    case_id=windowed_case.id,
                    case_name="Windowed Case",
                    status=status,
                    attempts=1,
                )
            )
        db.commit()

        loaded_row_counts: list[int] = []
        executed_sql: list[str] = []
        orig_execute = Session.execute

        class _RecordingResult:
            def __init__(self, result: Any) -> None:
                self._result = result

            def all(self) -> list[Any]:
                rows = list(self._result.all())
                loaded_row_counts.append(len(rows))
                return rows

            def __getattr__(self, name: str) -> Any:
                return getattr(self._result, name)

        def _recording_execute(self: Session, statement: Any, *args: Any, **kwargs: Any) -> Any:
            executed_sql.append(str(statement))
            return _RecordingResult(orig_execute(self, statement, *args, **kwargs))

        monkeypatch.setattr(Session, "execute", _recording_execute)

        report = get_project_flaky_cases(
            db, proj.id, min_runs=2, window_per_case=5
        )

        renamed = next(item for item in report.cases if item.case_id == renamed_case.id)
        assert renamed.case_name == "New Name"
        assert renamed.executions == 4
        assert renamed.transitions == 3
        assert renamed.stability == "flaky"

        windowed = next(item for item in report.cases if item.case_id == windowed_case.id)
        assert windowed.executions == 5
        assert windowed.recent_statuses == window_statuses[-5:]
        # 4 + 5 = 9 行（而非全量 29 行），证明窗口截取下推至 SQL
        assert loaded_row_counts and loaded_row_counts[0] == 9
        assert "row_number" in executed_sql[0].lower()


class _BrokenRedis:
    def eval(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RedisConnectionError("redis down")


def test_redis_renew_lock_distinguishes_outage_from_lock_loss() -> None:
    """默认返回 False 保持兼容；raise_on_error=True 暴露瞬时通信异常。"""
    coord = RedisCoordinator.__new__(RedisCoordinator)
    coord._redis_error_cls = RedisConnectionError
    coord._last_err_log_lock = threading.Lock()
    coord._last_err_log_at = {}
    coord._client = _BrokenRedis()

    assert coord.renew_lock("maint", "tok", ttl_seconds=10) is False
    with pytest.raises(CoordinatorUnavailableError):
        coord.renew_lock("maint", "tok", ttl_seconds=10, raise_on_error=True)


class _FlakyRenewCoordinator:
    """首轮续期抛瞬时 ConnectionError，次轮成功；不声明 raise_on_error 以覆盖兼容回退。"""

    mode = "in_memory"

    def __init__(self) -> None:
        self.renew_calls = 0
        self.renewed = threading.Event()
        self.released: list[tuple[str, str]] = []

    def acquire_lock(
        self,
        lock_key: str,
        *,
        ttl_seconds: int = 30,
        raise_on_error: bool = False,
    ) -> str | None:
        _ = (lock_key, ttl_seconds, raise_on_error)
        return "lock-token"

    def renew_lock(self, lock_key: str, token: str, *, ttl_seconds: int = 30) -> bool:
        _ = (lock_key, token, ttl_seconds)
        self.renew_calls += 1
        if self.renew_calls == 1:
            raise ConnectionError("transient redis blip")
        self.renewed.set()
        return True

    def release_lock(self, lock_key: str, token: str) -> None:
        self.released.append((lock_key, token))


def test_maintenance_renew_retries_transient_connection_error() -> None:
    """首次续期抛 ConnectionError 后必须退避重试成功，而非永久退出续期线程。"""
    coord = _FlakyRenewCoordinator()
    completed = threading.Event()

    def _long_task() -> None:
        assert coord.renewed.wait(timeout=3.0), "续期线程未在瞬时异常后重试成功"
        completed.set()

    acquired = run_with_renewed_lock(
        coord,
        "maintenance:test:exec",
        ttl_seconds=0.3,
        fn=_long_task,
    )
    assert acquired is True
    assert coord.renew_calls >= 2
    assert coord.renewed.is_set()
    assert completed.is_set()
    assert coord.released == [("maintenance:test:exec", "lock-token")]
