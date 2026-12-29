# Phase 13（ADR-025）：ApiPilot 生产级 P1 问题清零实施方案（v2 审查加固版）

> **文档定位**：本文件为跨会话执行的唯一批准技术蓝图，已整合对抗式源码审查检出的 **9 项 v2 防回归红线**。新会话 Agent 接手后无需重新发散设计，须在阅读 `AGENTS.md`、`docs/SPEC.md`、`docs/TASKS.md`、`docs/PROGRESS.md` 与本文档后，直接按序推进编码并通过 `scripts/verify.ps1` 全量门禁验收。

---

## 一、接力基线与前置约束（必读）

1. **当前工作区基线（严禁回退）**：
   - 工作区已完整实现并通过 **Phase 12（`ADR-024`，全部 15 项 P0 生产阻断项清零）**，当前处于未提交状态（`git status` 含 Phase 12 修改与新增文件）。**严禁执行 `git checkout`/`git reset` 回退已有 Phase 12 改动**。
   - Phase 12 验收基线：`scripts/verify.ps1` 退出码 `0`（`ruff` 0 告警、`mypy` 96 文件 0 报错、`pytest` **157 passed, 2 skipped**、前端 `eslint` + `vitest` **17 passed** + `vue-tsc`/`vite build` 通过）。
   - 以下 3 项已在 Phase 12 顺带完成，本阶段**无需重复改造**（仅做回归覆盖）：
     - `src/api_pilot/core/security.py:fetch_bytes_with_safe_redirects` 已改为 `client.stream("GET", ...)` 流式字节上限校验；
     - `src/api_pilot/services/maintenance_service.py:_build_pg_cli_args_and_env` 已通过 `URL.create(..., password=None)` 剥离密码并改用 `PGPASSWORD` 环境变量 + 600s 超时；
     - `frontend/src/views/LoginView.vue` 已拦截 `!redirect.startsWith('//')` 协议相对开放重定向。
2. **硬性边界与已批准决策（L2 / L3）**：
   - **零数据库版本升级、零新增第三方运行/开发依赖**：数据库 Schema 维持 `V010`；后端 `pyproject.toml` 与前端 `frontend/package.json` 不新增任何第三方包，确保全离线环境 `LLM_MODE=mock` 下 `scripts/verify.ps1` 100% 通过。
   - **已批准决策 1（Alembic `0001~0004` 一致性与离线 SQL）**：允许修订 `alembic/versions/0001~0004` 与 `src/api_pilot/core/migrations.py`，补齐 PG 幂等外键、按目标版本精确同步 `schema_migrations` 账本，并支持 `alembic upgrade head --sql` 离线模式。
   - **已批准决策 2（安全契约收紧）**：
     - `must_change_password=True` 的 JWT 用户在后端 `deps.py` 强制拦截（返回 `403`），仅放行 `/api/v1/auth/me`、`/api/v1/auth/change-password`、`/api/v1/auth/logout`、`/api/v1/auth/status`；
     - `POST /api/v1/auth/logout` 与 `POST /api/v1/auth/change-password` 强制要求 `principal.auth_method == "jwt"`；项目级 API Token（`token_project_id is not None`）禁止调用 `GET /api/v1/auth/me`（均返回 `403`）；
     - 新密码最低长度收紧为 `>= 8` 位且必须同时包含字母与数字（已核验兼容现有全部 157 条后端测试）；
     - 内联 `GET /api/v1/runs/{rid}/report/html`（`download=false`）响应注入沙箱 CSP（不含 `allow-same-origin`），隔离同源 `localStorage` JWT；
     - `APP_ENV=prod` 强校验非空 `APIPILOT_ENCRYPTION_KEY`（`>= 32` 字符）与 `CORS_ALLOWED_ORIGINS`（禁止含 `*`）。
   - **已批准决策 3（前端测试采用方案 A）**：不引入 `happy-dom` / `@vue/test-utils`，在现有 Vitest `node` 环境下配合工厂化可测性解耦，将前端单测从 3 文件 17 条扩充至 **6 文件 40+ 条**。

---

## 二、v2 审查防翻车红线（9 条铁律，编码前逐条对照）

1. **【红线 1 — 严禁跨线程共享 SQLAlchemy `Session`】**：
   - 严禁把 FastAPI `Depends(get_db)` 注入的请求级 `db: Session` 直接传入 `asyncio.to_thread(...)` 或多个并发协程（会触发 `IllegalStateChangeError`）。
   - 凡卸载至子线程或并发协程的 DB 操作，必须通过 `session_factory_from_db(db)`（绑定底层 `Engine`，即 `bind.engine if isinstance(bind, Connection) else bind`）在子线程内创建**独立短生命周期 `Session`**。
   - 长耗时 `await`（外部 HTTP / LLM / 轮询等待）前，先提取所需标量/DTO 并结束当前事务（只读后 `if db.in_transaction(): db.rollback()` 或写入后 `db.commit()`）归还连接池连接。
2. **【红线 2 — LLM 连接池缓存必须按 Event Loop 隔离】**：
   - `pyproject.toml` 配置了 `asyncio_default_fixture_loop_scope = "function"` 且 `filterwarnings = ["error::pytest.PytestUnraisableExceptionWarning"]`。
   - 复用 `AsyncOpenAI` / `httpx.AsyncClient` 时，严禁使用跨 Event Loop 的全局裸字典！必须使用 `WeakKeyDictionary[asyncio.AbstractEventLoop, dict[PoolKey, AsyncOpenAI]]` 绑定当前运行循环，并提供 `aclose_cached_llm_clients()` 在 `lifespan` 退出时优雅关闭。
3. **【红线 3 — 断路器阈值与测试隔离】**：
   - LLM 断路器默认阈值须设为连续 **5 次**可重试失败（`>= 5`），熔断冷却 `30s`（兼容 `tests/test_phase6_production_hardening.py:test_t29` 中前 2 次失败第 3 次成功的重试单测），并在 `tests/conftest.py` 的 `autouse` 夹具中调用 `reset_llm_circuit_breakers()` 清理跨测试状态。
4. **【红线 4 — CSP 必须兼容 Naive UI / CodeMirror 动态样式与离线报告脚本】**：
   - Naive UI（`css-render`）与 CodeMirror 6（`style-mod`）运行时动态注入 `<style>` 标签，全局 CSP 必须包含 `style-src 'self' 'unsafe-inline'`：
     ```text
     default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
     ```
   - 内联 HTML 报告（`runs.py:export_run_html_report_route`，`download=False`）含内联 `<style>` 与筛选 `<script>`，必须单独返回：
     ```text
     Content-Security-Policy: sandbox allow-scripts; default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:
     ```
     （**绝不加 `allow-same-origin`**，使其运行在独立不透明 `null` 源，无法读取 `localStorage`），且 `main.py` 中间件必须用 `response.headers.setdefault("Content-Security-Policy", ...)` 避免覆盖路由级 CSP。
5. **【红线 5 — 生产关闭 `/docs` 防落入 SPA 通配路由返回 200】**：
   - 容器内存在 `frontend/dist/index.html` 时，若仅置 `FastAPI(docs_url=None)`，访问 `/docs` 会落入 `main.py:serve_spa_frontend("/{full_path:path}")` 返回 `200`，直接导致 CI `docker-smoke` 断言 `/docs == 404` 失败！
   - 必须**同时保留** `observability_middleware` 中的 `_DOCS_PATHS` 404 拦截，并在 `serve_spa_frontend` 的保留路径黑名单中补齐 `docs`、`redoc`、`openapi.json`。
6. **【红线 6 — K8s `readOnlyRootFilesystem: true` 下 Pytest 缓存与 `$HOME` 可写性】**：
   - `src/api_pilot/services/runner_service.py` 启动 Pytest 子进程时必须追加 `"-p", "no:cacheprovider"`，禁止写 `/app/.pytest_cache`；
   - `Dockerfile` 必须设置 `ENV PATH="/app/.venv/bin:$PATH" HOME=/tmp XDG_CACHE_HOME=/tmp/.cache` 并直接调用 `uvicorn` / `api-pilot` / `alembic`（不再通过运行时 `uv run` 包装），K8s 清单统一挂载 `/tmp` `emptyDir`。
7. **【红线 7 — Compose Redis 认证探活禁传 `-a` 明文参数】**：
   - `docker-compose.yml` 为 Redis 开启 `--requirepass` 后，`healthcheck` 必须使用 `REDISCLI_AUTH="$$REDIS_PASSWORD" redis-cli ping` 环境变量方式，严禁使用 `redis-cli -a` 暴露命令行密码。
8. **【红线 8 — 前端方案 A 在 Node 环境下的 `router` 与 `window` 陷阱】**：
   - `frontend/src/router/index.ts` 顶层 `createWebHistory()` 与 `document.title` 在 Vitest `node` 环境导入即抛 `ReferenceError`。必须重构导出 `createAppRouter(history)` 工厂函数（无 `window` 时自动回退 `createMemoryHistory()`，无 `document` 时跳过 `document.title`）。
   - 测试 `client.ts` 401 拦截器与 `authStore` 时，必须 `vi.stubGlobal('window', ...)` 注入内存 `localStorage` 与事件派发器，禁止在 `window === undefined` 下跑出假阳性通过。
9. **【红线 9 — Windows 宿主环境规范】**：
   - 默认 Shell 为 Windows PowerShell 5.1，禁止 `&&` / `||` 及 POSIX 命令；所有 Python 工具一律通过 `uv run ...` 执行；SQLAlchemy 剥离 URL 密码必须用 `URL.create(..., password=None)`；跨平台信号/进程组操作使用 `getattr(os, "killpg", None)` 以通过 Windows `mypy`。

---

## 三、五大工作包实施清单（共 20 项原子改造）

```mermaid
flowchart LR
    WPA["工作包 A<br/>数据库/异步吞吐/连接池/调度<br/>(P1-A1 ~ P1-A6)"]
    WPB["工作包 B<br/>LLM 网关韧性 & 可观测性<br/>(P1-B1 ~ P1-B3)"]
    WPC["工作包 C<br/>纵深安全防线加固<br/>(P1-C1 ~ P1-C5)"]
    WPD["工作包 D<br/>前端 401 防风暴/错误边界/单测<br/>(P1-D1 ~ P1-D2)"]
    WPE["工作包 E<br/>容器/K8s/CI 供应链/故障注入测试<br/>(P1-E1 ~ P1-E4)"]

    WPA --> WPB
    WPA --> WPC
    WPC --> WPD
    WPB --> WPE
    WPC --> WPE
    WPD --> WPE
```

---

### 工作包 A：数据库、异步吞吐、连接池与集群调度治理（`P1-A1` ~ `P1-A6`）

#### P1-A1：双轨迁移契约对齐与 Alembic 离线 `--sql` 支持
- **涉及文件**：
  - `src/api_pilot/core/migrations.py`
  - `alembic/env.py`
  - `alembic/versions/0001_v007_baseline.py`
  - `alembic/versions/0002_v008_enterprise.py`
  - `alembic/versions/0003_v009_endpoint_description.py`
  - `alembic/versions/0004_v010_async_ai_jobs_and_llm_tuning.py`
- **具体改动**：
  1. `sync_schema_migrations_ledger(conn, *, up_to_version: str | None = None)` 增加 `up_to_version` 截止版本过滤（遇到匹配版本写入后 `break`）；`0002`/`0003`/`0004` 分别传入 `"V008"`/`"V009"`/`"V010"`，消除中间版本虚标 `V010`。
  2. 在 `0002_v008_enterprise.py` 新增 `_ensure_foreign_key(...)`：当方言为 `postgresql` 且非离线模式时，幂等检查并补齐 `fk_test_cases_reviewed_by_users`（`test_cases.reviewed_by -> users.id`, `ON DELETE SET NULL`）与 `fk_test_runs_parent_run_id`（`test_runs.parent_run_id -> test_runs.id`, `ON DELETE SET NULL`）。
  3. 离线 SQL 兼容：在 `0001~0004` 中判断 `context.is_offline_mode()`。离线模式下不调用 `inspect(bind)` 或 `conn.execute(...).fetchall()`，而是直接通过 `op.add_column` / `op.create_index` / 幂等 `INSERT ... ON CONFLICT (version) DO NOTHING`（PG）或 `INSERT OR IGNORE`（SQLite）输出纯 SQL，确保 `uv run alembic upgrade head --sql` 退出码为 `0`。

#### P1-A2：PostgreSQL `TIMESTAMPTZ` 时区查询对齐
- **涉及文件**：
  - `src/api_pilot/core/db.py`
  - `src/api_pilot/services/maintenance_service.py`
  - `src/api_pilot/services/llm_usage_service.py`
  - `src/api_pilot/core/llm_client.py`
- **具体改动**：
  1. 在 `src/api_pilot/core/db.py` 导出通用辅助函数 `db_utc_datetime(db: Session, dt: datetime) -> datetime`：将输入统一转为 UTC aware 后，仅当 `db.get_bind().dialect.name == "sqlite"` 时 `.replace(tzinfo=None)`，PostgreSQL 保留 UTC aware `datetime`。
  2. 将 `maintenance_service.py`（`AuditLog.created_at`、`LLMUsageLog.created_at`、`AiGenerationJob.finished_at` 清理截止时间）、`llm_usage_service.py`（`since` 与 `day_start`）、`llm_client.py`（`check_daily_token_quota` 与 `_abandon_stale_pending_quota_rows`）全部切换至 `db_utc_datetime`，消除非 UTC 会话时区下的 8 小时偏移。

#### P1-A3：消除长耗时 `IDLE IN TRANSACTION`、`sessionmaker` 绑定修复与集群连接池校准
- **涉及文件**：
  - `src/api_pilot/core/db.py`
  - `src/api_pilot/api/{webhooks,runs,repairs,endpoints,llm_configs,auth}.py`
  - `src/api_pilot/services/{runner_service,ai_job_service,ai_diagnoser}.py`
- **具体改动**：
  1. 在 `src/api_pilot/core/db.py` 新增 `session_factory_from_db(db: Session) -> sessionmaker[Session]`：取 `bind = db.get_bind()`，若 `isinstance(bind, Connection)` 则取 `bind.engine`，返回绑定 `Engine` 的 `sessionmaker(..., autocommit=False, autoflush=False, expire_on_commit=False)`。替换 `webhooks.py`、`runner_service.py`、`ai_job_service.py`、`ai_diagnoser.py` 中的 `sessionmaker(bind=db.get_bind())`。
  2. 在 `webhooks.py`（`wait=true` 进入 `wait_for_run_completion` 前）、`llm_configs.py`（`test_llm_config` 发起远端 ping 前）、`endpoints.py`（`import-url` / `diff-url` / `generate-cases` / `generate-flow` 发起远端拉取或 LLM 调用前）、`runs.py`（`diagnose` / `diagnose-failed`）、`repairs.py`（`create_repair_proposal` / `verify_repair_proposal_route`）、`auth.py`（`oidc_callback` 远端请求前）确保读取完标量参数后立即释放连接池事务（`if db.in_transaction(): db.commit()` 或只读 `db.rollback()`），严禁占着连接等网络 I/O。

#### P1-A4：消除 `async def` 热路径同步 I/O 阻塞事件循环
- **涉及文件**：
  - `src/api_pilot/api/deps.py`
  - `src/api_pilot/api/{ai_jobs,runs,suites,schedules,endpoints,repairs}.py`
  - `src/api_pilot/services/ai_generator.py`
- **具体改动**：
  1. 在 `deps.py` 新增 `async def enforce_llm_rate_limit_async(request, principal, settings)`（内部通过 `await asyncio.to_thread(enforce_llm_rate_limit, request, principal, settings)` 执行同步 Redis Lua 限流），在所有 `async def` AI 路由中改用异步限流。
  2. 在 `ai_generator.py` 的异步生成链路中，将同步 YAML 镜像写入与 `os.fsync` 操作通过 `await asyncio.to_thread(...)` 执行（注意**遵守红线 1**：不跨线程传 `db`，仅把纯磁盘文件写入卸载到线程，或在同一同步函数内用独立短 `Session` 完成落库+写盘）。
  3. 对 `ai_jobs.py`、`runs.py`、`suites.py`、`schedules.py` 中因 `embedded` 模式需 `loop.create_task` 而使用 `async def` 的路由，保持事件循环线程调度后台任务，将前置非 DB 文件读取/重型载荷构建做轻量异步卸载。

#### P1-A5：定时维护任务周期幂等防重入、分布式锁续期与批量留存清理防 OOM
- **涉及文件**：
  - `src/api_pilot/core/redis_coord.py`
  - `src/api_pilot/services/scheduler_service.py`
  - `src/api_pilot/services/maintenance_service.py`
- **具体改动**：
  1. `CoordinatorBackend`（`InMemoryCoordinator` + `RedisCoordinator`）新增原子锁续期方法 `renew_lock(name: str, token: str, *, ttl_seconds: int = 30) -> bool`（Redis 使用 Lua：`if redis.call('GET', KEYS[1]) == ARGV[1] then return redis.call('PEXPIRE', KEYS[1], ARGV[2]) else return 0 end`，捕获 `RedisError` 安全返回 `False`）。
  2. `MaintenanceTicker.tick`：
     - 引入基于计划触发时刻 `due_at`（精确到分钟 `due_at.strftime('%Y%m%d%H%M')`）的幂等槽位标记：使用 `coord.acquire_lock(f"maintenance:backup:slot:{slot_key}", ttl_seconds=3600)`（**不主动释放**该幂等槽位键，靠 TTL 自然过期），彻底阻断多 Worker 时钟相差几秒且任务快速完成时同一周期重复执行 N 遍！
     - 实际互斥执行锁 `maintenance:backup:exec` / `maintenance:retention:exec` 配合后台守护线程每 `ttl / 3` 秒调用 `coord.renew_lock(...)` 自动续期，直至任务结束在 `finally` 中停止续期并 `release_lock`。
  3. `cleanup_expired_runs`：
     - 改为仅投影查询 `db.execute(select(TestRun.id, TestRun.suite_id, TestRun.finished_at, TestRun.started_at).where(TestRun.status.in_(_TERMINAL_STATUSES)).order_by(TestRun.id.desc())).all()`，不再加载完整 `TestRun` ORM 实例进内存；
     - 对 `to_delete_ids` 按 `batch_size = 200` 分批执行 `delete(CaseResult).where(CaseResult.run_id.in_(batch))` + `delete(TestRun).where(TestRun.id.in_(batch))` 并分批提交；
     - 孤儿目录扫描改为按目录名分批校验，避免 `select(TestRun.id)` 全表一次性集合驻留。

#### P1-A6：CLI 远程触发终态完整判定与本地超时状态/`stdin` 对齐
- **涉及文件**：`src/api_pilot/cli.py`
- **具体改动**：
  1. `_cmd_trigger`（约 L782、L810）：轮询终态集合扩展为 `{"completed", "failed", "cancelled", "timed_out", "interrupted"}`；当 `detail["status"] in {"cancelled", "timed_out", "interrupted"}` 时统一返回 `EXIT_TIMEOUT_OR_CANCELLED`。
  2. `_cmd_run` 本地超时捕获 `RunTimeoutError` 时，汇总记录 `status="timed_out"`（原为 `"cancelled"`）。
  3. `_execute_run_with_timeout`（约 L96-L127）：不再把含明文环境密钥的 `payload` 写入临时目录 `input.json`，改为 `subprocess.run([sys.executable, "-m", "api_pilot.engine.test_executor", "-", str(out_path)], input=json.dumps(payload, ensure_ascii=False), ...)` 通过 `stdin` 内存管道传递。

---

### 工作包 B：LLM 网关韧性与可观测性升级（`P1-B1` ~ `P1-B3`）

#### P1-B1：LLM 网关断路器、重试总预算、`Retry-After`、Loop 隔离连接池复用与 `close_res` 修复
- **涉及文件**：
  - `src/api_pilot/core/config.py`
  - `src/api_pilot/core/llm_client.py`
  - `src/api_pilot/services/ai_generator.py`
  - `src/api_pilot/main.py`
  - `tests/conftest.py`
- **具体改动**：
  1. `Settings` 新增可选配置：`llm_circuit_breaker_threshold: int = 5`、`llm_circuit_breaker_cooldown_seconds: float = 30.0`。
  2. 在 `llm_client.py` 实现线程安全的滑动断路器（按 `(resolved.provider, resolved.base_url, resolved.model)` 键隔离）：
     - 连续可重试失败达 `threshold`（默认 5，设为 `<= 0` 时禁用）进入 `OPEN` 状态，冷却期内直接快速抛出 `LLMServiceUnavailableError (503)`；冷却期满放行半开探测，成功则清零恢复 `CLOSED`，失败则重新计时；
     - 导出 `reset_llm_circuit_breakers()` 并在 `tests/conftest.py` 的 `_default_offline_test_env` 夹具前后调用。
  3. 重试与退避升级：
     - 解析异常关联 `response.headers.get("Retry-After")`（支持整数秒与 HTTP-date，封顶 `min(retry_after, 30.0)`），否则使用 Full Jitter `random.uniform(0.5 * base_delay, 1.5 * base_delay)`；
     - `chat_completion` 与 `complete_with_config` 新增可选参数 `max_retries_override: int | None = None`；`ai_generator.py` 在第 2 轮及之后的 JSON 结构自修复重试中传入 `max_retries_override=1`，阻断 `3 × 3 = 9` 层叠放大。
  4. **遵守红线 2**：按 `WeakKeyDictionary[AbstractEventLoop, dict[PoolKey, AsyncOpenAI]]` 缓存默认创建的 `AsyncOpenAI` 客户端（上限 16 个，LRU 淘汰时异步关闭），导出 `await aclose_cached_llm_clients()` 接入 `main.py:lifespan` `finally` 块。当传入自定义 `_client_factory` 时保持原有生命周期不进全局池；同时将 `finally` 中的 `close_res` 修复为 `close_task = asyncio.ensure_future(close_res)` + `await asyncio.shield(close_task)`（取消时 `with suppress(BaseException): await close_task`，彻底消除协程二次 `await` RuntimeError）。

#### P1-B2：Prometheus 指标语义修正、Histogram 分桶、DB 聚合防击穿与集群活跃数
- **涉及文件**：
  - `src/api_pilot/core/observability.py`
  - `src/api_pilot/main.py`
- **具体改动**：
  1. `MetricsRegistry` 增加标准延迟分桶 `_LATENCY_BUCKETS = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)`，输出 `# TYPE apipilot_http_request_duration_seconds histogram` 及累积 `_bucket{le="..."}`（含 `+Inf`），同时保留原有 `_sum` 与 `_count` 行确保 100% 向后兼容！
  2. `_get_db_stats()` 增加独立 `self._db_query_lock = threading.Lock()` 单飞防击穿锁（抢锁后二次检查 TTL 缓存，避免并发抓取 `/metrics` 同时打爆 DB）。
  3. 修正可清理日志聚合指标类型：保留指标名 `apipilot_llm_calls_total` 与 `apipilot_llm_tokens_total`（兼容 `test_phase6_production_hardening.py:787` 断言），将其 `# TYPE` 修正为 `gauge`（因 `llm_usage_logs` 会被留存策略清理，避免违反 Prometheus Counter 单调不减约束导致 `rate()` 假峰值），同时新增进程内单调递增 `# TYPE apipilot_llm_requests_processed_total counter`（在 `llm_client.py` 完成调用时原子递增）。
  4. `apipilot_active_runs`：在 `render_prometheus` 中取 `max(int(active_runs), run_status_map.get("running", 0))`，使 `RUN_DISPATCH_MODE=worker` 下 API 节点也能准确反映集群当前活跃执行数。

#### P1-B3：`/health/ready` 零写 DDL + 生产异常脱敏 + Worker/Uvicorn JSON 日志闭环
- **涉及文件**：
  - `src/api_pilot/core/migrations.py`
  - `src/api_pilot/main.py`
  - `src/api_pilot/core/observability.py`
  - `src/api_pilot/cli.py`
- **具体改动**：
  1. `migrations.py:get_migration_status()`：**彻底移除 `_ensure_migrations_table(engine_obj)` 写 DDL 调用**！改用只读 `inspect(engine_obj).has_table("schema_migrations")`，若表不存在直接返回 `{"head_version": HEAD_MIGRATION_VERSION, "current_version": None, "up_to_date": False, "applied_count": 0, "applied": []}`，使每 10 秒一次的 `/health/ready` 100% 纯只读。
  2. `main.py:readiness_check()`：
     - 当 `settings.app_env.lower() in {"prod", "production"}` 时，不返回原始 `str(exc)` 和宿主机目录绝对路径 `path`，改为返回简短脱敏错误码（`"error": "database_check_failed"` / `"redis_check_failed"` / `"storage_unwritable"`）；非 prod 环境保持原有输出以便开发调试与既有测试兼容；
     - 当 `settings.run_dispatch_mode == "worker"` 时，在 `payload` 增补 `"online_workers"` 整数字段供监控观测。
  3. `observability.py:configure_logging()`：在 `prod/production` 下同步为 `uvicorn`、`uvicorn.error`、`uvicorn.access` 的 handlers 绑定 `JsonLogFormatter()`；并在 `cli.py:_cmd_worker()` 启动首行调用 `configure_logging(app_env=active_settings.app_env)`。

---

### 工作包 C：纵深安全防线加固（`P1-C1` ~ `P1-C5`）

#### P1-C1：多维度 DoS / OOM 攻击面封堵（ReDoS、模板膨胀、压测放大、YAML 别名炸弹）
- **涉及文件**：
  - `src/api_pilot/core/security.py`
  - `src/api_pilot/engine/extractor.py`
  - `src/api_pilot/engine/test_executor.py`
  - `src/api_pilot/services/{case_storage,portable_yaml,openapi_service}.py`
- **具体改动**：
  1. **YAML 别名炸弹防护**：在 `security.py` 实现 `safe_load_yaml_bounded(stream_or_text, *, max_aliases: int = 200, max_nodes: int = 50_000)` 与 `safe_load_all_yaml_bounded(...)`（继承 `yaml.SafeLoader`，重写 `compose_node` 统计总节点数与 `anchors` 复用次数，超限抛 `ValueError("YAML alias/node expansion limit exceeded")`），替换 `case_storage.py`、`portable_yaml.py`、`openapi_service.py` 中的 `yaml.safe_load` / `yaml.safe_load_all`。
  2. **ReDoS 与模板膨胀防护（`extractor.py`）**：
     - `_MAX_RENDERED_STRING_CHARS = 1_048_576`（1 MiB）：在 `_render_string` 的 8 轮展开中实时累计长度，超限立即停止展开并向 `render_errors` 记录超限错误；
     - `source == "regex"`：限制 `len(expression) <= 500`，对输入文本切片 `body_text[:65536]`（64 KiB），并通过静态正则检测拒绝危险嵌套量词（如含 `(\+|\*|\{[0-9,]+\})\s*\)(\+|\*|\?|\{)` 模式直接记入 `err_detail` 拒绝执行）。
  3. **执行器压测、DDT 与响应持久化限额（`test_executor.py`）**：
     - `_run_concurrent_load`：将 `render_request_spec` 与 `_prepare_request_kwargs` **移入 `async with semaphore:` 内部**，杜绝 5,000 请求在排队前一次性物化大体积请求载荷；
     - 限制单用例 DDT `dataset_rows` 最大 `1000` 行；若用例启用了 `load_profile`（`total_requests > 1`）且同时挂载了超过 `5` 行 DDT，截断或报错拒绝组合放大；并根据套件 `parallelism` 动态约束单用例压测并发 `effective_concurrency = max(1, min(concurrency, max_load_concurrency_limit // max(1, parallelism)))`；
     - `_build_multipart_payload`：限制单文件 `content_base64` 原始长度 `<= 14_000_000`（约 10 MiB），捕获 `(binascii.Error, ValueError)` 抛出清晰 `ValueError`（由上层转为用例 `error` 而非子进程崩溃）；
     - 持久化 `actual_response["json"]` 序列化长度超过 `512 KiB` 时自动降级为 `{"_truncated": True, "preview": resp_text_full[:4096]}`，`repeat_responses_json` 最多保留前 `20` 份以控制内存与 DB JSON 体积。

#### P1-C2：登录三层防爆破、计时侧信道消除、密码复杂度与 `must_change_password` 后端强制拦截
- **涉及文件**：
  - `src/api_pilot/api/auth.py`
  - `src/api_pilot/services/auth_service.py`
  - `src/api_pilot/api/deps.py`
  - `src/api_pilot/schemas/auth.py`
- **具体改动**：
  1. **三层登录限流（`auth.py:login`）**：
     - 第 1 层（纯 IP 防密码喷洒）：`coord.check_rate_limit("login_ip", client_ip, limit_per_minute=max(settings.rate_limit_login_per_minute * 3, 60))`；
     - 第 2 层（`IP:username` 组合限流）：保持现有 `coord.check_rate_limit("login", f"{client_ip}:{norm_user}", limit_per_minute=settings.rate_limit_login_per_minute)`；
     - 第 3 层（纯账号失败防分布式爆破）：先检查 `login_user_lock` / 或在 `authenticate_user` 返回 `None` 时调用 `coord.check_rate_limit("login_user_fail", norm_user, limit_per_minute=max(settings.rate_limit_login_per_minute, 5))`（注意：保持 `rate_limit_login_per_minute=2` 时前 2 次失败仍返回 `401`、第 3 次返回 `429`，100% 兼容 `test_phase6_production_hardening.py:486-498` 与 `test_phase7_production_readiness.py:386-400`！即：认证**前**用只读计数或把 `check_rate_limit("login_user_fail", ...)` 放在请求入口但仅对单账号限额设为 `settings.rate_limit_login_per_minute`，登录成功则不影响正常用户）。
  2. **常量级防枚举哑哈希（`auth_service.py:authenticate_user`）**：模块初始化时预计算一个合法的 `_DUMMY_PASSWORD_HASH = hash_password("ApiPilotDummyTimingGuard123!")`；当 `user is None or not user.is_active` 时先执行 `verify_password(password, _DUMMY_PASSWORD_HASH)` 再 `return None`。
  3. **`must_change_password` 后端强拦截**：
     - `AuthPrincipal` 新增字段 `must_change_password: bool = False`（在 `resolve_bearer_principal` 解析 JWT 时赋值为 `bool(getattr(user, "must_change_password", False))`）；
     - `deps.py:get_current_principal` 增加 `request: Request` 参数，当 `principal.auth_method == "jwt" and principal.must_change_password` 且 `request.url.path` 不在 `{"/api/v1/auth/me", "/api/v1/auth/change-password", "/api/v1/auth/logout", "/api/v1/auth/status"}` 时，抛出 `HTTPException(403, detail="Password change required before accessing platform APIs")`。
  4. **密码强度校验（`schemas/auth.py`）**：`ChangePasswordRequest.new_password`、`UserCreate.password`、`UserUpdate.password`（非 `None` 时）最低长度提升至 `min_length=8`，并增加 `@field_validator` 强制同时包含至少 1 个字母与 1 个数字。

#### P1-C3：项目级 API Token 个人接口隔离、LLM 双维度限流与 Trusted Proxy 边界修复
- **涉及文件**：
  - `src/api_pilot/api/auth.py`
  - `src/api_pilot/api/deps.py`
  - `src/api_pilot/services/auth_service.py`
- **具体改动**：
  1. `auth.py`：`POST /auth/logout` 与 `POST /auth/change-password` 强制校验 `if principal.auth_method != "jwt": raise HTTPException(403, ...)`；`GET /auth/me` 校验 `if principal.auth_method == "api_token" and principal.token_project_id is not None: raise HTTPException(403, ...)`。
  2. `deps.py:enforce_llm_rate_limit`：同时检查主体维度 `f"actor:{principal.user_id or principal.username}"` 与 IP 维度 `f"ip:{client_ip}"`（上限设为 `max(limit * 2, limit)`），阻断同一登录用户切换出口 IP 成倍放大配额调用。
  3. `auth_service.py`：
     - `_ip_matches_trusted_proxies`：若 `isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None`，同时用 `peer_ip` 与 `peer_ip.ipv4_mapped` 匹配白名单网段；
     - `get_client_ip`：解析 `X-Forwarded-For` 时仅采信可通过 `ipaddress.ip_address(...)` 校验的合法 IP（解包 `ipv4_mapped` 规范化输出），非法伪造字符串直接丢弃回退至 `peer_host`。

#### P1-C4：生产加密密钥基线强校验 + LLM 上游异常密钥脱敏
- **涉及文件**：
  - `src/api_pilot/main.py`
  - `src/api_pilot/core/llm_client.py`
  - `src/api_pilot/api/llm_configs.py`
- **具体改动**：
  1. `main.py:validate_production_baseline`：
     - 当 `settings.apipilot_encryption_key.strip()` 非空时，校验长度 `>= 32` 且不等于默认占位符（如 `CHANGE_ME` 前缀或 `_DEFAULT_DEV_SECRET`），否则抛 `RuntimeError` 阻断启动；
     - 校验 `parse_csv_list(settings.cors_allowed_origins)` 中不得包含 `"*"`，否则抛 `RuntimeError` 阻断启动。
  2. 在 `llm_client.py` 新增 `sanitize_llm_error_message(raw_error: object, api_key: str | None = None) -> str`：擦除传入 `api_key` 明文（含 URL 编码形式）及正则匹配 `sk-[A-Za-z0-9_-]{8,}` / `Bearer\s+[A-Za-z0-9._-]+`，应用于 `llm_client.py` 抛出的 `LLMInvocationError`、`llm_usage_logs.error_msg` 落库及 `llm_configs.py:test_llm_config` 的 `502` 响应。

#### P1-C5：Web 安全边界加固（CORS、CSP/HSTS/`no-store`、HTML 报告沙箱头、双保险禁文档）
- **涉及文件**：
  - `src/api_pilot/main.py`
  - `src/api_pilot/api/runs.py`
- **具体改动**：
  1. `main.py`：
     - CORS 注册时过滤掉 `"*"`（防止非 prod 误配 `*` + `allow_credentials=True` 反射任意 Origin），将 `allow_methods` 收紧为 `["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]`，`allow_headers` 收紧为 `["Authorization", "Content-Type", "Accept", "X-Request-ID", "X-Webhook-Token"]`；
     - **遵守红线 4 & 红线 5**：`FastAPI(...)` 初始化根据初始配置条件关闭 `docs_url`/`redoc_url`/`openapi_url`，同时保留 `observability_middleware` `_DOCS_PATHS` 404 拦截并在 `serve_spa_frontend` 黑名单中补齐 `docs`/`redoc`/`openapi.json`；
     - 在 `observability_middleware`（当 `active_settings.enable_security_headers` 为真时）通过 `setdefault` 注入红线 4 规定的 `Content-Security-Policy`；在 `prod/production` 下注入 `Strict-Transport-Security: max-age=31536000; includeSubDomains`；对 `request.url.path.startswith("/api/v1/auth/")` 统一设置 `Cache-Control: no-store`。
  2. `runs.py:export_run_html_report_route`：当 `not download` 时，响应头显式设置红线 4 规定的 `Content-Security-Policy` 沙箱头 + `X-Content-Type-Options: nosniff`。

---

### 工作包 D：前端稳健性与测试覆盖升级（方案 A，`P1-D1` ~ `P1-D2`）

#### P1-D1：并发 401 防风暴、消除冗余 `/logout` 请求与全局可恢复错误边界
- **涉及文件**：
  - `frontend/src/api/client.ts`
  - `frontend/src/stores/auth.ts`
  - `frontend/src/router/index.ts`
  - `frontend/src/composables/useGlobalErrorBoundary.ts`（新增）
  - `frontend/src/main.ts`
  - `frontend/src/App.vue`
- **具体改动**：
  1. `client.ts`：
     - 新增模块级并发 401 节流阀 `unauthorizedHandling = false`，导出 `resetUnauthorizedGuard()` 与 `isUnauthorizedGuardLocked()`；
     - 请求拦截器注入有效 Bearer Token 时自动重置，响应拦截器遇到非 `/auth/login`、`/auth/status`、`/auth/logout` 的 `401` 时：仅当 `!unauthorizedHandling` 时置锁、清除 `localStorage` Token 并派发 **1 次** `apipilot:unauthorized` 事件（并发 `Promise.all` 其余 401 不再重复派发风暴）。
  2. `stores/auth.ts` & `App.vue`：
     - 新增 `clearLocalSession()`：供 `App.vue` 监听 `apipilot:unauthorized` 被动过期时调用，仅清空内存 `token`/`authenticated`/`user` 状态，**绝不调用 `logoutSession()` 发送注定 401 的无头 `POST /api/v1/auth/logout`**；
     - 保留 `logout()` 供用户点击「退出登录」主动调用：在清空 `localStorage` **之前**携带当前有效 Token 调用 `logoutSession()` 吊销服务端 `token_version`，再调用 `clearLocalSession()`；
     - `login()` 与 `setToken(nonEmpty)` 成功时调用 `resetUnauthorizedGuard()` 解锁。
  3. **遵守红线 8**：重构 `router/index.ts`，导出 `createAppRouter(history?: RouterHistory)` 工厂函数（默认有 `window` 用 `createWebHistory()`，Node 环境回退 `createMemoryHistory()`），`afterEach` 访问 `document.title` 前加 `typeof document !== 'undefined'` 判断；默认导出 `export const router = createAppRouter()` 保持业务零侵入。
  4. 全局错误边界：
     - 新增 `frontend/src/composables/useGlobalErrorBoundary.ts`：管理响应式 `fatalError`、捕获计数、`captureGlobalError(err, source)` 与 `clearGlobalError()`；
     - `main.ts` 注册 `app.config.errorHandler` 与 `window.addEventListener('unhandledrejection', ...)`（忽略已由业务局部处理的 `ApiClientError` 或取消错误，仅对未捕获渲染/运行时致命异常触发边界）；
     - `App.vue` 使用 `onErrorCaptured` 接入错误边界，当 `fatalError` 非空时渲染可恢复错误兜底卡片（展示脱敏错误摘要，提供「重试恢复」与「返回项目广场」按钮），彻底消除整页白屏。

#### P1-D2：前端 Vitest 单测扩容（方案 A：零新增依赖扩至 6 文件 40+ 条）
- **涉及文件**：
  - `frontend/src/__tests__/authSecurity.test.ts`（扩充）
  - `frontend/src/__tests__/aiJobsStore.test.ts`（扩充）
  - `frontend/src/__tests__/frontendUtils.test.ts`（保持/补充）
  - `frontend/src/__tests__/apiClientResilience.test.ts`（新增：注入 `window` 桩，验证 5 并发 401 仅派发 1 次事件、被动过期 0 次 `/logout`、主动登出携带 Bearer 吊销后清理、重登重置节流阀、`extractApiErrorMessage` 多形态解析）
  - `frontend/src/__tests__/routerGuard.test.ts`（新增：基于 `createAppRouter(createMemoryHistory())` 真实测试未登录拦截携 `redirect`、`/auth/status` 失败 Fail-Closed 阻断、已登录访问 `/login` 自动跳 `/projects`、普通用户访问 `/admin` 被 `requiresSuperadmin` 拦截、进入 `/projects/:pid/*` 自动同步 `projectStore.activeProjectId`）
  - `frontend/src/__tests__/errorBoundaryAndStores.test.ts`（新增：测试 `useGlobalErrorBoundary` 捕获/过滤/恢复闭环、`useAppStore` 主题切换与持久化、`useProjectStore` 项目切换状态机）

---

### 工作包 E：容器化、K8s 生产完备性、CI/CD 供应链安全与故障注入/性能测试（`P1-E1` ~ `P1-E4`）

#### P1-E1：K8s 生产完备性清单补齐 + Worker 真实健康探针 CLI
- **涉及文件**：
  - `src/api_pilot/services/worker_service.py`
  - `src/api_pilot/services/runner_service.py`
  - `src/api_pilot/cli.py`
  - `deploy/k8s/{api-deployment,worker-deployment,migrate-job,configmap-secret.example}.yaml`
  - 新增 `deploy/k8s/{serviceaccount,pdb,networkpolicy,servicemonitor.example}.yaml`
- **具体改动**：
  1. Worker 健康心跳与探针 CLI：
     - `config.py` 新增 `worker_health_file: str = ""`（未配置时默认取 `Path(tempfile.gettempdir()) / "apipilot-worker-health.json"`）；`worker_service.py:run_worker_loop` 在启动及每轮心跳时原子更新该文件（记录 `worker_id`、`pid`、`updated_at` epoch 秒），退出时清理；
     - `cli.py` 新增子命令 `api-pilot worker-health [--max-age-seconds 60] [--skip-heartbeat-file]`：校验本地心跳文件新鲜度 + DB `SELECT 1` +（当配置 `REDIS_URL` 时）`coordinator.ping()`，正常退出码 `0`，异常输出 JSON 原因并返回 `1`。
  2. **遵守红线 6**：`runner_service.py` 启动 Pytest 子进程参数列表追加 `"-p", "no:cacheprovider"`。
  3. K8s 清单全面升级：
     - 新增 `serviceaccount.yaml`（`apipilot-sa`，`automountServiceAccountToken: false`）、`pdb.yaml`（API 与 Worker `minAvailable: 1`）、`networkpolicy.yaml`（限制 API/Worker 入出站）、`servicemonitor.example.yaml`；
     - `api-deployment.yaml`、`worker-deployment.yaml`、`migrate-job.yaml`：统一使用 `image: ghcr.io/your-org/api-pilot:0.2.0` + `imagePullPolicy: IfNotPresent`（移除 `:latest`），直接运行 `/app/.venv/bin/uvicorn`（API `--workers 1` 靠 HPA 扩缩）、`/app/.venv/bin/api-pilot`、`/app/.venv/bin/alembic`；补齐容器级 `securityContext`（`allowPrivilegeEscalation: false`、`capabilities: { drop: ["ALL"] }`、`seccompProfile: { type: RuntimeDefault }`、`readOnlyRootFilesystem: true`）并挂载 `/tmp` `emptyDir`；
     - `api-deployment.yaml` 增加 `startupProbe`、`terminationGracePeriodSeconds: 60`、`lifecycle.preStop`（`sleep 5`）与 `topologySpreadConstraints`；
     - `worker-deployment.yaml` 增加 `livenessProbe` 与 `readinessProbe`（执行 `api-pilot worker-health --max-age-seconds 60`）；
     - `configmap-secret.example.yaml` 增补 `DB_POOL_SIZE: "4"`、`DB_MAX_OVERFLOW: "4"`（K8s 满载 20 Pod × 8 = 160 连接，附 PG `max_connections >= 200` 注释说明）。

#### P1-E2：Dockerfile、Docker Compose 与反代配置修复
- **涉及文件**：
  - `Dockerfile`
  - `docker-compose.yml`
  - `.env.production.example`
  - `deploy/Caddyfile.example`
  - `deploy/nginx.conf.example`
- **具体改动**：
  1. `Dockerfile`：锁定 `node:20.18-alpine` 与 `python:3.12-slim-bookworm`，锁定 `pip install --no-cache-dir "uv==0.11.19"`；`uv sync --frozen --no-dev` 后清理 `/root/.cache` 与 `/app/.cache`；设置 `ENV PATH="/app/.venv/bin:$PATH" HOME=/tmp XDG_CACHE_HOME=/tmp/.cache`；`CMD` 直接使用 `["uvicorn", "api_pilot.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]`。
  2. `docker-compose.yml` & `.env.production.example`：
     - **遵守红线 7**：Redis 注入 `REDIS_PASSWORD: ${REDIS_PASSWORD:-CHANGE_ME_REDIS_PASSWORD}`，启动启用 `--appendonly yes --maxmemory 256mb --maxmemory-policy allkeys-lru --requirepass`，`healthcheck` 使用 `REDISCLI_AUTH` 环境变量 `ping`；同步更新各服务默认 `REDIS_URL` 为 `redis://:${REDIS_PASSWORD:-CHANGE_ME_REDIS_PASSWORD}@redis:6379/0`；
     - 为 `postgres` 与 `redis` 补充 `mem_limit` / `cpus`；校准 `DB_POOL_SIZE: "5"`、`DB_MAX_OVERFLOW: "5"`；
     - `api` 移除硬编码 `container_name: apipilot-api`（支持 `--scale api=2`），端口改为 `${APIPILOT_BIND_HOST:-127.0.0.1}:${APIPILOT_PORT:-8000}:8000`，命令改为直接调用 `uvicorn`；
     - `worker` 与 `migrate` 改为直接调用 `api-pilot` / `alembic`，并为 `worker` 增加 `healthcheck`（`api-pilot worker-health --max-age-seconds 60`）。
  3. `deploy/Caddyfile.example`：上游 `apipilot:8000` 修正为 `api:8000`，取消 `/metrics` 内网段访问限制的注释使其默认生效。
  4. `deploy/nginx.conf.example`：将 Nginx 1.25+ 废弃的 `listen 443 ssl http2;` 更新为 `listen 443 ssl;` + `http2 on;`。

#### P1-E3：CI/CD 供应链安全扫描、版本号对齐与发布流水线
- **涉及文件**：
  - `.github/workflows/ci.yml`
  - `.github/workflows/release.yml`（新增）
  - `pyproject.toml`
  - `frontend/package.json`
  - `src/api_pilot/main.py`
  - `frontend/src/components/layout/AppShell.vue`
- **具体改动**：
  1. 全仓版本号统一对齐为 `0.2.0`：`pyproject.toml`（`version = "0.2.0"`）、`frontend/package.json`（`"version": "0.2.0"`）、`main.py`（`0.2.0`）、`AppShell.vue`（侧栏徽标 `v0.2.0`）。
  2. `.github/workflows/ci.yml`：
     - 顶层增加 `permissions: { contents: read }` 与 `concurrency`（同分支新提交自动取消旧流水线）；
     - 新增 `security-and-manifests` Job：运行 `uvx pip-audit`、`npm audit --omit=dev --audit-level=high`，并用 Python `yaml.safe_load_all` 静态校验 `deploy/k8s/*.yaml` 与 `docker-compose.yml` 语法及非 `:latest` 镜像规范；
     - 强化 `docker-smoke`：集成 `aquasecurity/trivy-action` 扫描 `apipilot:ci` CRITICAL/HIGH 漏洞（`ignore-unfixed: true`），断言容器 `docker exec apipilot-smoke id -u` 为 `1000`，断言首页 `GET /` 返回 `200`，断言 `docker exec apipilot-smoke api-pilot worker-health --skip-heartbeat-file` 退出码 `0`。
  3. 新增 `.github/workflows/release.yml`：支持 `v*` Tag 推送触发多阶段测试后自动构建并推送多架构（`linux/amd64,linux/arm64`）镜像至 GHCR（`ghcr.io/${{ github.repository }}`）。

#### P1-E4：专项回归测试、基础设施故障注入测试、性能基准测试与文档闭环
- **涉及文件**：
  - `tests/test_phase13_p1_hardening.py`（新增）
  - `tests/test_phase13_fault_injection_and_perf.py`（新增）
  - `docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`
- **具体改动**：
  1. `tests/test_phase13_p1_hardening.py`：逐项验证 Alembic 离线 `--sql` 与版本账本、`TIMESTAMPTZ` 时区对齐、`MaintenanceTicker` 多 Worker 同周期幂等不重入与 `renew_lock`、批量分块留存清理、CLI `trigger` 5 终态与 `--timeout` `stdin` 传参、Prometheus Histogram 分桶与 `gauge` 语义、`/health/ready` 零写 DDL 与生产脱敏、Worker `worker-health` CLI、ReDoS/模板膨胀/YAML 别名炸弹/压测放大拦截、三层登录限流与哑哈希、`must_change_password` 403 拦截、项目 Token 禁调 `/auth/logout` & `/auth/me`、生产 `APIPILOT_ENCRYPTION_KEY`/CORS `*` 阻断、LLM 报错 API Key 脱敏、HTML 报告 `sandbox` CSP 头。
  2. `tests/test_phase13_fault_injection_and_perf.py`：
     - **故障注入测试**：模拟 Redis 运行期抛 `RedisError` / 连接超时（验证限流器、Worker 心跳、锁续期、取消探测均优雅降级不崩溃）、模拟 LLM 连续 503 触发断路器快失败 `503` 与冷却半开恢复、模拟 `429 Retry-After` 退避与自修复重试预算上限；
     - **性能与并发基准测试**（纯离线确定性快跑，单测耗时控制在 5s 内）：验证 1,000+ 条用例库下 SQL 分页查询延迟与批量留存分块清理内存稳定性、多 Worker 并发抢占任务零重复消费。
  3. 同步更新 `docs/DECISIONS.md`（登记 `ADR-025`）、`docs/SPEC.md`、`docs/TASKS.md`（新增 Phase 13 任务项并在 `verify.ps1` 全绿后勾选 `[x]`）与 `docs/PROGRESS.md`。

---

## 四、推荐执行顺序与唯一验收门禁

1. **Step 1**：实施工作包 A（`P1-A1` ~ `P1-A6`），局部跑 `uv run ruff check` + `uv run mypy src alembic` + 相关单测；
2. **Step 2**：实施工作包 B（`P1-B1` ~ `P1-B3`），验证指标、健康检查与断路器；
3. **Step 3**：实施工作包 C（`P1-C1` ~ `P1-C5`），验证全部安全防线与既有 157 条后端测试零回归；
4. **Step 4**：实施工作包 D（`P1-D1` ~ `P1-D2`），在 `frontend/` 运行 `npm run lint`、`npm run test`（40+ 条通过）、`npm run build`；
5. **Step 5**：实施工作包 E（`P1-E1` ~ `P1-E4`），补齐 K8s/Docker/CI、新增两套后端测试并更新 `docs/*`；
6. **Step 6（唯一交付门禁）**：执行
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
   ```
   确认退出码为 `0`（`All checks passed!`），清理任何工作区临时残留文件后勾选 `docs/TASKS.md` 并交付。若同一报错连续修改 3 次仍未过门禁，立即触发 `AGENTS.md` 熔断协议记录至 `docs/PROGRESS.md` `Blocked` 区块。
