# DECISIONS.md — 架构决策记录（ADR）与避坑日志

## ADR-001：采用标准化 JSON 用例中间层 + Pytest 通用引擎（拒绝 `exec()` 执行生成代码）
- **背景**：部分开源项目（如 TestPilotAI）直接让 LLM 生成 Python 测试文件执行，存在代码注入风险、难以在线编辑、失败后难持久化结构化断言详情。
- **决策**：定义统一的 `TestCaseSpec` JSON Schema，作为 AI 生成、数据库存储、前端编辑与 Pytest 引擎执行的唯一中间协议。
- **收益**：Pydantic v2 可直接校验并触发自修复重试；后续接 Vue 前端可视化编辑无缝兼容。

## ADR-002：通过独立子进程隔离运行 Pytest
- **背景**：在 FastAPI Uvicorn 主进程中直接调用 `pytest.main()` 会污染全局日志/标准输出、引发事件循环冲突且并发执行上下文易串味。
- **决策**：`runner_service` 将待运行数据写入独立任务 JSON，通过 `asyncio.create_subprocess_exec` 启动 `pytest` 运行 `test_executor.py` 并将结果写入输出 JSON 后入库。

## ADR-003：借鉴 Schemathesis 拆分 `specs/` 规范解析层
- **背景**：OpenAPI 3.x 文档普遍存在大量 `$ref` 引用嵌套，直接把原始 JSON 丢给 LLM 极易超出上下文或丢失字段约束。
- **决策**：在 `src/api_pilot/specs/openapi_parser.py` 专职处理规范解析与 `$ref` 展开，向上游提供干净的标准化端点定义。

## ADR-004：内置 `LLM_MODE=mock` 与动态 `llm_configs` 表
- **背景**：用户后续计划接入 DeepSeek 或其他第三方云端 API，且未来需要在前端自由配置 API Key/BaseURL/Model；同时 Codex 与 CI 需要零费用、离线跑通自动化验收。
- **决策**：`llm_client` 支持 `mock`（离线确定性响应）和 `openai_compatible` 双模式，并设计 `llm_configs` 表实现“请求指定配置 → 默认 DB 配置 → `.env` 配置”三级解析优先级。

## ADR-005：Windows 开发期采用 `uv` + Python 3.12 + SQLite
- **决策**：使用本地已安装的 Python 3.12 与 `uv` 统一管理虚拟环境与依赖；MVP 阶段用 SQLite 零配置启动，避免 Celery 等在 Windows 下的兼容问题。

## ADR-006：同步 SQLAlchemy + SQLite WAL 模式配合异步后台任务
- **背景**：项目未引入 `aiosqlite` 异步驱动，但 FastAPI 路由包含 `async def` 异步子进程调度（`/suites/{sid}/run`）与后台状态回写，直接跨线程复用请求级 `Session` 或默认 SQLite 锁策略易触发 `sqlite3.ProgrammingError` 或 `database is locked`。
- **决策**：
  1. SQLite Engine 启用 `check_same_thread=False`、`timeout=30`，并在连接初始化时执行 `PRAGMA journal_mode=WAL;` 与 `PRAGMA foreign_keys=ON;`。
  2. 普通 CRUD 路由使用同步 `def` 路由函数（由 FastAPI 线程池隔离执行）；后台异步运行任务通过 `asyncio.create_task` 管理，并在等待 `asyncio.create_subprocess_exec` 结束后使用 `asyncio.to_thread` 打开独立的 `SessionLocal()` 回写 `test_runs` 与 `case_results`。

## ADR-007：子进程执行器测试采用真实本地随机端口承载 `target_app`
- **背景**：`runner_service` 通过 OS 级子进程运行 `pytest`，子进程无法访问测试主进程内存中的 `httpx.ASGITransport(app=target_app)`。
- **决策**：`T04` 与 `T07` 的集成测试通过 pytest fixture 在后台线程启动绑定 `127.0.0.1:0`（或空闲端口）的真实 `uvicorn` 服务承载 `target_app`，将真实 URL 写入测试环境的 `base_url`；同时将 `RUNS_DIR` 重定向至 `tmp_path` 以避免污染工作区。

## ADR-008：LLM 结构化输出包装与 `mock` 模式确定性策略
- **背景**：部分 OpenAI 兼容模型（含 DeepSeek）在 JSON 模式下倾向输出 JSON 对象而非裸数组，且输出偶尔带有 Markdown 代码块围栏。
- **决策**：
  1. 用例生成 Prompt 约定返回 `{"cases": [<TestCaseSpec>, ...]}`（解析层同时容错剥离 ```` ```json ```` 围栏并兼容裸数组 `[...]`）。
  2. `LLM_MODE=mock` 下基于接口 `method` + `path` + `request_schema` 确定性生成覆盖 `positive`/`boundary`/`negative`/`security` 的合法 `TestCaseSpec`，并对 `target_app` 预埋缺陷接口产出能触发真实失败与 AI 诊断的结果。

## ADR-009：Phase 1.5 实用性增强（PyYAML 支持、多接口串联生成与重启状态兜底）
- **背景**：真实联调中存在三项工程短板：① 常见 OpenAPI 文档为 YAML 格式；② 单接口独立生成用例缺少跨步骤变量对齐能力；③ 服务在执行中途重启会遗留僵尸 `pending`/`running` 状态 `TestRun`。
- **决策**：
  1. 在 `pyproject.toml` 显式声明 `pyyaml>=6.0`（已在虚拟环境中存在），在 `openapi_parser` 保持 JSON 严格报错兼容的前提下支持 YAML OpenAPI 3.x 解析及非字符串状态码键归一化。
  2. 新增 `POST /api/v1/projects/{pid}/generate-flow` 与单接口可选 `available_vars` 提示，沿用 `TestCaseSpec` 校验与自修复重试闭环生成有序串联用例并可选自动创建 `TestSuite`。
  3. 在 FastAPI `lifespan` 启动阶段调用 `runner_service.recover_interrupted_runs()`，将异常中断残留的 `pending`/`running` 批次统一标记为 `failed`。

## ADR-010：测试用例“八大要素”扩展与 YAML 文件主存储 + SQLite 索引模式
- **背景**：原有 `TestCaseSpec` 仅含可执行字段（`request`/`extract`/`assertions`），缺少 QA 评审所需的完整八大要素（用例编号、模块、标题、优先级、前置条件、步骤、测试数据、预期结果），且完全存放在 SQLite JSON 列中不便于手工浏览、Git 版本控制与直接编辑。
- **决策**：
  1. 在 `TestCaseSpec` 中保留可执行块（`request`/`extract`/`assertions`）并补齐八大要素（`case_code`、`module`、`name`、`priority`、`preconditions`、`steps`、`test_data`、`expected_result`）；AI 生成环节强制校验全部八大要素（缺失触发自修复重试），手工创建接口对缺省要素提供智能推导默认值以兼容既有调用。
  2. 采用 **“YAML 文件主存储 + SQLite `test_cases` 轻量索引”**：每条用例持久化为 `{CASES_DIR}/project_{pid}/{case_code}_{id}.yaml`，SQLite 保留主键与外键关联（支撑 `test_suites.case_ids`、`case_results.case_id` 及项目级联删除）；读取、编辑与测试集运行优先同步/读取磁盘 YAML，使手工修改 YAML 后直接生效。

## ADR-011：YAML 数据驱动（DDT）与环境/测试集可移植 YAML 管理
- **背景**：单用例多组边界/等价类数据若拆成多条用例会导致资产膨胀；同时跨环境迁移项目时，`test_suites` 依赖数据库自增 `case_ids`，无法直接导出导入。
- **决策**：
  1. 在 `TestCaseSpec` 中新增可选 `parameters`（内联参数行）与 `data_file`（严格沙箱限定于 `{CASES_DIR}/project_{pid}/data/` 内的 YAML 数据文件，禁止路径穿越），由 `runner_service` 展开写入 `input.json` 的 `dataset_rows`，在 `test_executor` 中以 `row_vars > context_vars > global_vars` 优先级逐行渲染请求与断言 `target`/`expected`。
  2. 为环境与测试集增加项目目录 YAML 快照同步（`environments.yaml`、`suites.yaml`）以及可移植导入导出接口；测试集导出时自动将 `case_ids` 转为业务编码 `case_codes`，导入时在目标项目按 `case_code` 重新映射回数据库 `case_ids`，并提供整项目 `export-bundle` / `import-bundle` 与可选 `mask_secrets` 脱敏保护。

## ADR-012：Phase 2 前端工程架构（Vue 3 + Naive UI + FastAPI SPA 静态托管）
- **背景**：后端 MVP 及 YAML/DDT 能力完成后，需要引入可视化前端工作台；用户确认采用 Naive UI 与 FastAPI 单进程静态文件托管，并授权按前端需要补充缺失的只读/更新路由。
- **决策**：
  1. 在仓库根目录 `frontend/` 建立独立的 Vue 3 + TypeScript + Vite + Naive UI + Pinia + Vue Query 前端工程；开发期通过 Vite `server.proxy` 转发 `/api` 与 `/health` 至 `http://127.0.0.1:8000`。
  2. 在 `src/api_pilot/main.py` 中增加 `serve_spa_frontend` 兜底路由，托管 `frontend/dist` 静态资源与 SPA 客户端路由回退，同时显式隔离 `/api/*` 与 `/health` 确保未匹配 API 仍返回 JSON 404。
  3. 补充 `PUT /api/v1/projects/{pid}`、`GET /api/v1/cases/{cid}` 与 `GET /api/v1/suites/{sid}` 三个前端详情/编辑接口。

## ADR-013：执行引擎扩展（form/multipart、timeout_ms、json_schema/header/数值断言、运行中止与批量诊断）
- **背景**：平台需要支持非 JSON 表单/文件上传接口、慢接口单用例超时隔离、基于 OpenAPI `response_schema` 的自动契约校验、响应头与数值区间断言，以及运行期中止和一键批量诊断。
- **决策**：
  1. 在 `pyproject.toml` 新增轻量依赖 `jsonschema>=4.23.0`（L2），在 `extractor.py` 中对 OpenAPI 3.0 `nullable: true` 进行标准 JSON Schema 兼容归一化；当 `json_schema` 断言未显式传 `expected` 时，由 `runner_service` 自动注入关联 `api_endpoints.response_schema`。
  2. `RequestSpec` 新增互斥可选体 `form_body` / `multipart_body` 与 `timeout_ms`（100~300000ms），`multipart_body` 采用纯声明式内联结构（含 `filename`、`content` / `content_base64`、`content_type`）以确保 YAML 与 CI 沙箱可移植安全。
  3. `runner_service` 维护活动任务句柄 `_active_runs` 并将 Windows `SelectorEventLoop` 回退升级为可中断 `subprocess.Popen`，使 `POST /api/v1/runs/{rid}/cancel` 可即时终止子进程并防止后台任务回写覆盖 `cancelled` 状态。
  4. `POST /api/v1/runs/{rid}/diagnose-failed` 在主线程预先解析配置并组装上下文后，使用 `asyncio.Semaphore(3)` 并发调用 `LLMClient.complete_with_config`，最后在单 Session 内统一回写数据库，避免跨协程共享 SQLAlchemy Session。

## ADR-014：多源接口导入（URL/Swagger 2.0/cURL/Postman）与差量更新同步
- **背景**：手工上传 OpenAPI 3.x 文件无法覆盖在线 Swagger/OpenAPI 链接同步、团队存量 cURL/Postman 资产迁移以及接口迭代后的变更/废弃识别。
- **决策**：
  1. 保持既有 `parse_openapi_*` 与 `POST /openapi/import` 对 OpenAPI 3.x 的严格校验不变，新增 `parse_swagger_or_openapi_bytes` 在 URL 导入及差量预览场景自动将 Swagger 2.0（`basePath`、`definitions`、`in: body/formData`）转换为 OpenAPI 3.0 后统一解析。
  2. 在 `api_endpoints` 新增 `is_deprecated`（由 `core/db.py` 自动迁移补列），提供 `/openapi/diff` 与 `/openapi/diff-url` 识别新增/变更（精确至 `summary`/`tags`/`request_schema`/`response_schema`）/废弃（含关联用例计数）接口，支持显式 `sync_deprecated` 或 `remove_deprecated` 同步策略。
  3. 在 `specs/` 层新增零外部依赖的 `curl_parser.py`（基于 `shlex`）与 `postman_parser.py`（支持 Collection v2.0/v2.1 嵌套目录、`:param` 路径参数归一化、`auth` 与多类 Body），导入后直接生成标准 8 要素用例及可选端点/测试集。

## ADR-015：CI/CD 无头 CLI、Webhook 触发与 JUnit XML / 独立 HTML 报告
- **背景**：团队需要将接口自动化回归接入 GitHub Actions / GitLab CI，并在无外部 CDN 的环境下保留可离线浏览、可被 CI 平台原生解析的测试报告。
- **决策**：
  1. 新增 `report_exporter.py`，基于 Python 标准库 `xml.etree.ElementTree` 生成 JUnit XML，并生成零外部 CDN 依赖、严格 `html.escape` 转义的单文件交互式 HTML 报告，同时提供 `GET /api/v1/runs/{rid}/report/junit` 与 `/report/html` 接口及前端下载按钮。
  2. 新增 `POST /api/v1/webhooks/trigger`（支持可选 `WEBHOOK_SECRET` 常量时间校验、`wait` 同步等待及异步 `callback_url` 结果推送）。
  3. 在 `pyproject.toml` 启用 `[tool.uv] package = true` 并注册 `api-pilot` CLI 入口（`src/api_pilot/cli.py`），同时提供 `run`（本地 DB）、`run-yaml`（零数据库 GitOps 读取 `cases/project_{pid}`）与 `trigger`（远程服务触发与轮询）三种无头模式。


## ADR-016：覆盖率全维度增强（非 2xx 错误码解析、确定性测试点矩阵 + DDT 收敛、多角色安全流与轻量并发压测）
- **背景**：此前 `openapi_parser` 在存在 2xx 响应时会丢弃 4xx/5xx 错误响应定义；单接口 AI 生成缺乏逐字段参数/边界覆盖检查点；串联流缺少跨账号越权（IDOR）与 `teardown` 清理保障；执行引擎纯串行且无法探测并发竞态与分位延迟。
- **决策**：
  1. 在 `openapi_parser.py` 保留主 `2xx` `responses` 向后兼容的同时，新增 `error_responses` 与 `error_codes` 完整保留非 2xx 错误码与 Schema。
  2. 新增零外部依赖的确定性覆盖率规划器 `coverage_planner.py`，基于 JSON Schema 约束与错误码自动推导测试点矩阵；在 `coverage_level="exhaustive"` 下将矩阵注入 Prompt 并可选自动收拢生成 DDT `data/*.yaml` 参数文件，避免用例库爆炸。
  3. 扩展 `generate-flow` 支持 `flow_mode`（`functional | security_idor | resilience`）与 `auto_order` 接口依赖推荐排序；在 `TestCaseSpec` 新增 `phase`（`setup | main | teardown`）、`RequestSpec.repeat` / `delay_before_ms`。
  4. 在隔离的 `test_executor.py` 子进程内支持可选 `load_profile`（基于 `asyncio` + `httpx.AsyncClient` 轻量并发压测）及 `p95_latency_lt`、`p99_latency_lt`、`error_rate_lt`、`rps_gt`、`success_count_lte` 统计断言，无需引入 Celery/Redis 等重型中间件。

## ADR-017：Phase 5 全面质量与能力升级架构决策（T10 ~ T26，经人类 L3 审批）
- **背景**：系统进入全面质量升级阶段，需解决深层 Schema 覆盖、覆盖率可信追溯、执行引擎动态函数与多源提取、控制原语（Fail-Fast/安全重试/异步轮询）、Bundle v2.0 契约自包含、AI 诊断分级与受控自愈、单机轻量定时回归及工程安全隐患（SSRF、上传限流、敏感头脱敏、并发限流），同时坚持不引入 Redis/Celery/MySQL 等重型中间件。
- **决策**：
  1. **敏感头脱敏方案 A**：默认开启 `MASK_REQUEST_HEADERS=true`，对 `actual_request` 敏感头与 `Set-Cookie` 执行掩码脱敏，严格保证在 `find_unresolved_placeholders()` 之后执行、绝不脱敏未解析 `{{var}}` 与普通响应 JSON 正文，并同步更新 `test_e2e_pipeline.py` 3 处 `Authorization` 快照断言。
  2. **协议与四态口径向后兼容扩展**：`TestCaseSpec` 扩展多源 `ExtractRule`、`cookies`/`retry`（非幂等 `POST`/`PATCH` 默认禁止重试）/`poll_until`/`depends_on`/`coverage_points`/`contract_key`；引入 `skipped` 四态并全链路统一 `total == passed + failed + skipped`；`coverage_rate` 保持映射 `design_coverage_rate` 并新增 `verified_pass_rate`。
  3. **零重型中间件数据库演进**：SQLite 自动迁移补列并新增 `case_revisions`、`case_repair_proposals`、`regression_schedules` 三张轻量表，全部外键显式定义 `ON DELETE CASCADE` / `SET NULL`；定时调度使用纯 Python 5 段 Cron + `lifespan` 受控协程 + SQLite 条件更新防重入。
  4. **受控 AI 自愈红线**：7 类诊断归因枚举（旧无 `category` 输出自动降级为 `indeterminate`），`real_bug`/`env_issue`/`network_error` 强制禁止自动修改用例；修复提案必须通过隔离前置回放回归验证并写入 `case_revisions` 后方可应用，支持一键回滚。

## ADR-018：Phase 6 轻量单机生产级演进决策（T27 ~ T32，经人类 L3 审批）
- **背景**：将平台从个人自托管原型升级为团队内部可投产的生产级平台，需补齐多用户与项目级 RBAC、敏感凭据静态加密、LLM 稳定性与 Token 配额计量、数据库版本化迁移与历史产物生命周期清理、SQLite 在线热备份、可观测性与子进程优雅停机、以及单实例容器化交付，同时继续遵守零重型外部中间件（不引入 Redis/Celery/PostgreSQL）原则。
- **决策**：
  1. **多用户 + 项目级 RBAC + CI API Token 双模式鉴权（`T27`）**：新增 `users`、`project_members`（`admin | maintainer | viewer`）、`api_tokens`（SHA-256 哈希落库，明文仅创建时返回一次）与 `audit_logs` 表。支持 `AUTH_ENABLED=true|false`：当 `AUTH_ENABLED=true` 时全局强制鉴权；当 `AUTH_ENABLED=false` 时对未带 Token 请求回退至内置系统超管（确保既有 94 项离线测试 100% 兼容），但对显式携带 `Authorization: Bearer` 的请求始终执行真实身份解析与 RBAC 校验。
  2. **零外部编译依赖的静态认证加密（`T28`）**：基于 `APIPILOT_SECRET_KEY` 实现 `enc:v1:<nonce+ciphertext+hmac_sha256>` 信封加密；`llm_configs.api_key` 与 `environments.secret_vars` 落库前强制加密，仅在调用/运行期内存解密；磁盘 `environments.yaml` 对 `secret_vars` 写出掩码占位符，执行完毕后立即擦除 `runs/{rid}/input.json` 中的敏感值。
  3. **LLM 指数退避重试与 Token 账单配额（`T29`）**：新增 `llm_usage_logs` 表，记录每次生成/串联/诊断/自愈的 `prompt_tokens`、`completion_tokens`、`total_tokens` 与 `latency_ms`；支持 `LLM_DAILY_TOKEN_QUOTA` 每日配额门禁（超限返回 HTTP `429`）与上游调用指数退避重试。
  4. **版本化 Schema 迁移、生命周期清理与 SQLite 在线热备份（`T30`）**：引入 `schema_migrations` 版本化迁移引擎管理 `V001`~`V006`；基于 `RETENTION_MAX_DAYS` 与 `RETENTION_MAX_RUNS_PER_SUITE` 定期清理过期 `TestRun` 与 `runs/{rid}` 目录；利用 `sqlite3.Connection.backup()` 实现零停机在线热备份并连同 `cases/` 打包为 `.tar.gz` 快照。
  5. **可观测性、优雅停机与单 Worker 容器化（`T31`~`T32`）**：新增 `X-Request-ID` 追踪、`GET /health/ready` 深度探针、`GET /metrics` Prometheus 指标与进程内滑动窗口限流；`lifespan` 退出时优雅回收在途 Pytest 子进程；前端补齐登录态、成员/Token/审计/备份管理；提供多阶段 `Dockerfile`（固定 `--workers 1` 保障进程内句柄与调度器一致性）、`docker-compose.yml` 与 GitHub Actions CI。

## ADR-019：Phase 7 生产级安全红线与长期运维闭环（T33 ~ T38，经人类 L2/L3 审批）
- **背景**：完成 Phase 6 后，系统已具备 RBAC、静态加密与容器化基础，但源码审计暴露出执行器/LLM 探测 SSRF 缺口、子进程全量环境变量继承、生产弱配置仅 warning 不阻断、JWT 无吊销与 `X-Forwarded-For` 伪造绕过限流、`/metrics` 无鉴权与高基数、以及缺少备份恢复闭环与列表分页等生产风险。
- **决策**：
  1. **全链路 SSRF 防护与子进程最小环境（`T33`）**：在 `test_executor.py` 同步/并发执行器及 `llm_configs` 接入逐跳 SSRF 校验与响应体流式体积上限（`MAX_EXECUTOR_RESPONSE_BYTES`），新增 `ALLOWED_TARGET_HOSTS` 白名单放行合法测试靶机同时永久硬拦截云元数据（`169.254.169.254`）；`Environment.base_url` 保存期强制校验 HTTP(S) 与元数据拦截、运行时执行期按白名单策略拦截私网；`_build_subprocess_env` 仅透传最小白名单系统变量，启动 `recover_interrupted_runs` 自动擦除崩溃残留 `runs/*/input.json` 明文凭据。
  2. **生产 Fail-Fast、JWT 即时吊销与可信代理限流（`T34`）**：新增 `V007` 迁移为 `users` 追加 `token_version` 与 `must_change_password`；`APP_ENV=prod` 下默认密钥/短密钥、`AUTH_ENABLED=false` 或默认超管密码首次启动直接阻断；改密/停用/降权与 `POST /api/v1/auth/logout` 均递增 `token_version` 立即吊销存量 JWT；仅当直连对端命中 `TRUSTED_PROXY_IPS` 时解析 `X-Forwarded-For`；限流器引入过期回收与容量上限；默认启用安全响应头与生产态隐藏 `/docs`。
  3. **AES-256-GCM 静态加密升级、密钥分离与 `/metrics` 治理（`T35`）**：引入 `cryptography>=43.0.0`（L2）升级静态加密为标准 AES-256-GCM（`enc:v2:`）并兼容解密历史 `enc:v1:`；拆分独立静态加密主密钥 `APIPILOT_ENCRYPTION_KEY` 并提供 `api-pilot rotate-key` 单事务轮转重加密 CLI；`/metrics` 改用路由模板标签（消除高基数）与 5 秒 DB 统计缓存，并在 `AUTH_ENABLED=true` 时校验 `METRICS_AUTH_TOKEN` 或平台超管凭据。
  4. **备份校验恢复闭环、自动定时维护、列表分页与 LLM 容错（`T36`~`T38`）**：备份清单写入 `db_sha256` 并提供 `verify_backup_archive`、`restore_from_backup`（含 `.pre-restore` 自动回滚点）与 `api-pilot restore-backup` CLI；支持审计/LLM 日志保留清理及 `AUTO_BACKUP_CRON`/`AUTO_RETENTION_CRON` 定时自动执行；`cases`/`runs`/`endpoints`/`suites`/`users` 补齐向后兼容的 `limit`/`offset` 与 `X-Total-Count`；`V007` 增加 3 个高频复合索引；LLM 客户端区分 4xx 永久错误不再无效重试并加并发配额互斥锁；补齐 Caddy/Nginx TLS 反代模板与 CI 容器运行态冒烟检查。

## ADR-020：全维度测试用例生成、执行原语扩展与覆盖率去水分（经人类 L3 审批）
- **背景**：平台执行引擎虽已具备 `load_profile`、`repeat`、`poll_until` 等高级能力，但 AI Prompt 与确定性规划器未充分将其纳入自动生成；同时存在单接口生成缺少性能压测/幂等重放/协议级畸形报文/On-Point 边界值/内联安全矩阵、以及 `performance:load` 与项目级 `flow` 覆盖率统计虚高的问题。
- **决策**：
  1. **协议与断言扩展（L3）**：`CaseType` 扩展为 6 类（新增 `performance`、`idempotency`）；`RequestSpec` 新增互斥字段 `raw_body`；`AssertionType` 扩展至 21 种，新增 `body_not_contains`、`header_exists`、`header_contains`、`repeat_statuses_eq`、`repeat_consistent_jsonpath`。
  2. **自动触发与零冲突矩阵分层**：未显式指定 `strategies` 时，`standard` 默认 4 类兼容既有调用，`exhaustive` 自动启用全部 6 类；安全 DDT 矩阵采用内联 `parameters` 承载（不额外生成第 3 个落盘 `data/*.yaml` 文件），在完整覆盖鉴权篡改/多类注入/Mass Assignment/防堆栈泄露的同时保持对 `data_files_created` 契约的 100% 向下兼容；动态唯一模板（`{{$random_str}}`/`{{$random_email}}`）同步适配 `minLength`/`maxLength` 避免唯一键碰撞。
  3. **覆盖率口径去水分与请求级业务上下文**：拆细 `performance:latency` 与 `performance:load`（单靠 `response_time_lt` 不再虚计并发压测），新增独立 `idempotency`（`replay`/`concurrent_race`）与协议异常点位，`evaluate_project_coverage` 按多端点资源域聚合 `flow` 覆盖率；在 `GenerateCasesRequest` / `GenerateFlowRequest` 增加可选 `business_rules` 与 `role_matrix`（零 DB 迁移），未传入时维持 `advisory` 人工提示。

## ADR-021：企业级分布式架构、双方言底座与安全质量门禁升级（M1~M6）
- **状态**：Accepted（2026-12-08）
- **背景**：单机版本（`v0.8.0-single-node`）依赖 SQLite + 单容器 `--workers 1` + 磁盘 YAML 主存储 + 进程内信号量/限流器，无法高可用或水平扩展；同时存在长耗时批次回传丢失结果、AI 断言幻觉无审核拦截、开发态认证/内网策略默认放宽等问题。
- **决策**：
  1. **双方言数据库与 Alembic 迁移**：引入 `psycopg[binary]>=3.2.0` 与 `alembic>=1.14.0`，使用 `JsonVariant`（PostgreSQL 原生 `JSONB` + SQLite `JSON`）；生产推荐使用 PostgreSQL 16，同时完整保留 SQLite 离线单测能力，并通过 `alembic` 接管 `V007 -> V008` 演进。
  2. **数据库唯一事实源**：新增 `project_data_files` 表存储 DDT 数据集，用例与数据文件一律以数据库为唯一真理源（取消隐式读取磁盘 YAML 覆盖 DB）；YAML 保留为导入/导出交换格式及 `run-yaml`/`run-bundle` 无头 GitOps 模式，并提供 `api-pilot import-legacy-cases` 迁移存量目录。
  3. **Redis 协同与 PostgreSQL `SKIP LOCKED` 执行队列**：引入 `redis>=5.2.0` 与 `CoordinatorBackend`（未配置 `REDIS_URL` 时自动回退内存实现），使用 PostgreSQL 行锁队列 + 独立 `api-pilot worker` 进程池 + 租约心跳回收 + NDJSON 逐条流式落库 + `stdin` 凭据注入，消除节点崩溃丢结果与明文落盘风险。
  4. **AI 审核门禁、反幻觉与企业安全基线**：AI 用例默认 `draft` 状态（定时/Webhook/CI 仅执行 `approved`）；新增未声明 4xx 错误体断言反幻觉清洗与 `api-pilot eval-llm` 评测套件；代码默认收紧 `AUTH_ENABLED=true` 与 `ALLOW_PRIVATE_NETWORK_URLS=false`（测试夹具与开发模板显式放宽），并新增标准 OIDC/OAuth2 + PKCE 单点登录。

## ADR-022：Phase 10 生成质量收敛、隔离响应探测与双版本差分评测（Q0 ~ Q5，经人类 L3 审批）
- **背景**：项目功能覆盖广度已达企业级雏形，但在真实靶场验证与评审中暴露出以下质量瓶颈：Windows 下流式超时测试偶发失败、本地库停留在旧迁移版本、接口 `description` 缺失导致业务约束丢弃、单条校验失败整批作废、`test_data` 冗余易漂移、模型臆测 2xx 响应字段、反向用例多变量耦合与字面量冲突、诊断将契约未变更的失败误判为 `contract_change`、自愈沙箱验证遗漏 SSRF/密钥与环境变量白名单隔离，以及旧版评测将误报混入缺陷检出率。
- **决策**：
  1. **新增 `api_endpoints.description` 列与 `V009` 迁移（L3）**：独立存储接口完整说明但不纳入 `contract_hash` 计算；配套 `api-pilot migrate` 命令行（默认迁移前自动在线热备）。
  2. **统一隔离执行底座与只读优先探测**：抽离 `services/isolated_executor.py` 强制所有沙箱验证与响应探测通过 `stdin` 密文注入 + 白名单环境变量子进程执行，一并修复 `ai_repairer.py` 安全缺口；`response_probe.py` 默认仅探测只读方法，写操作须显式勾选并告警。
  3. **局部定向修复、自动派生 `test_data` 与 H1~H4 卫生规则**：单接口生成保留合格用例、仅局部重修失败条目；系统自动派生并同步 `test_data`；通过零新增依赖的确定性卫生检查（H1~H4）和诊断契约未变更护栏收紧误报。
  4. **双版本差分评测口径替代旧启发式口径**：`target_app` 移除 OpenAPI 泄题描述并支持有缺陷/已修复模式切换；`eval-llm` 以“已修复版判误报、有缺陷版判真实检出、双向评估诊断”建立客观实验指标，并支持 `--report-md` 输出中文 Markdown 报告。
  5. **推迟 Q6 超大模块机械拆分**：优先收口主链路质量与可量化指标，待本阶段稳定后再另行拆分 `coverage_planner.py` 与 `mock_llm.py`；外部靶场（VAmPI/Petstore）留作真实 LLM 手工对比验证而非强绑定离线 CI。
  6. **附带根因修复**：将 `runner_service.py` 中流式入库后台监控协程的取消机制改为事件优雅退出 + `asyncio.shield` + `asyncio.Lock`，根治子进程退出与流式刷库并发造成的偶发重复落库问题。

## ADR-023：Phase 11 持久化异步 AI 生成引擎、控量提速与模型治理（V010，经人类 L3 审批）
- **背景**：真实大模型深度推理场景下，单接口生成常耗时 `52s~155s` 易触发反代网关 `504` 超时与刷新丢失；默认 `standard` 档位产出 `15~23` 条冗长用例缺乏快速控量与批量并发能力；全局单一超时参数无法按模型精细治理。
- **决策**：
  1. **持久化双模式异步任务（`V010` + Alembic `0004`）**：新增 `ai_generation_jobs` 表与 6 个 REST 端点，完全复用 `TestRun` 已验证的 `embedded`/`worker` 双模式架构（PostgreSQL `SKIP LOCKED` / SQLite 条件原子 `UPDATE`、`CoordinatorBackend` 跨节点取消广播与租约心跳回收）；`recover_interrupted_ai_jobs` 严格限定仅在 `embedded` 启动时执行，避免 API 重启误杀集群队列。
  2. **同步 Session 并发隔离与即时取消配额回滚**：后台协程与并发子接口严格使用独立短事务 `Session`，长耗时 `await` 前提前提交释放连接池，仅在毫秒级落库阶段获取按项目隔离的 `asyncio.Lock` 杜绝同项目 `case_code` 重名冲突；取消时直接对执行子任务调用 `.cancel()` 即时掐断在途网络连接，并在 `LLMClient.chat_completion` 捕获 `asyncio.CancelledError` 将预占配额日志标记为 `cancelled` 归零释放额度。
  3. **控量提速（`fast` + `max_cases`）与模型级参数自动降级**：扩展 `CoverageLevel="fast"` 与可选 `max_cases`，并在后置增加确定性预算裁剪（串联流强制保护 `setup`/`teardown` 及含下游引用 `extract` 变量的步骤）；`llm_configs` 新增 4 个可空治理列，携带 `reasoning_effort` 遇上游 `400`/`422`/`TypeError` 时自动剥离（或兼容处理 `temperature` 冲突）原地重试一次。

## ADR-024：Phase 12 生产级 P0 阻断项清零（集群可靠性、安全红线、灾备与全链路验收）
- **状态**：Accepted（2026-12-16）
- **背景**：对项目全量源码的深度审计发现，虽然单机内网功能与测试完备，但在多副本集群部署（PG16 + Redis7 + Worker + K8s）、公网/多租户安全防线及前端大规模数据分页方面存在 15 项 P0 级别阻断缺口。
- **决策**：
  1. **集群与并发可靠性止血（无 Schema 变更）**：`recover_interrupted_runs()` 与 `recover_interrupted_ai_jobs()` 严格限定仅 `embedded` 模式清理 DB 状态；新增 `AUTO_MIGRATE_ON_STARTUP`（多副本容器/K8s 默认 `false`，迁移交由独立 `migrate` Job）与 PostgreSQL `pg_advisory_lock` + 可重入本地锁序列化并发 DDL；租约回收加分布式锁与原子条件 `UPDATE`，终态写回校验 `worker_id` 防止脑裂；Worker 模式跳过进程内重复 Semaphore 排队；`RedisCoordinator` 全面捕获 `RedisError` 优雅降级并异步调度热路径；优雅停机按进程组彻底清理 Pytest/隔离执行器子进程并将系统停机标记为 `interrupted`；LLM 每日配额锁改为异步非阻塞 + 抢锁失败 Fail-Closed `503` + 自动清理过期 `pending` 预占行，批量诊断接入统一配额闭环。
  2. **核心安全红线加固**：SSRF 永久封禁 CGNAT/阿里云元数据 `100.100.100.200`/AWS IPv6 IMDS 及 IPv6 嵌入地址，非私网模式改为 `not ip.is_global`，`socket.gaierror` 改为 Fail-Closed，基于 `httpcore` 定制建连期 IP Pinning 网络后端消除 DNS Rebinding；项目级 API Token 实时复核 `ProjectMember` 并在移出/降权时同事务吊销或降级；执行器响应/断言/报错与外部 LLM 诊断/自愈上下文全链路脱敏且跨源 3xx 重定向剥离敏感认证头；OIDC 强制非对称算法白名单 + JWK `use`/`kty` 校验、禁止覆盖 `redirect_uri`、`HttpOnly` Cookie 绑定防 Login CSRF，回调改用 30s 一次性 `oidc_code` + `POST /api/v1/auth/oidc/exchange` 消除 URL JWT 泄露。
  3. **PG 灾备、前端安全分页与 K8s/CI 对齐**：`pg_dump`/`pg_restore` 改用 `PGPASSWORD` + 600s 超时；逻辑快照开启 PG `REPEATABLE READ READ ONLY` 并流式写入，恢复分两阶段处理自引用外键（`parent_run_id`）及原子切换 `cases/`；前端 `/auth/status` 异常改为 Fail-Closed；`CORS` 暴露 `X-Total-Count`/`X-Request-ID`，`/endpoints` 下推 SQL 分页，4 大核心视图全面接入服务端分页；固定容器 UID/GID `1000:1000` 并补齐 K8s Namespace/PVC/Migrate Job 与真实 PG16 + Redis7 CI 集成测试套件。

## ADR-025：Phase 13 生产级 P1 问题清零（数据一致性、容错可观测、安全纵深、前端韧性与部署供应链）
- **状态**：Accepted（2026-12-16）
- **背景**：在 Phase 12（ADR-024）清零全部 15 项 P0 阻断项后，生产前工程评审仍暴露出 20 项 P1 级隐患：Alembic `0001~0004` 缺乏离线 `--sql` 分支且 `sync_schema_migrations_ledger` 在 `MockConnection` 下易生成 `VALUES (NULL)` 与版本虚标、异步请求热路径混入同步 Redis/磁盘 I/O 与裸 `sessionmaker(bind=db.get_bind())`、周期维护任务缺分布式槽位幂等与锁续期、`LLMClient` 无断路器与按进程跨 Event Loop 复用风险、`/health/ready` 会向只读库建表且 Prometheus 缺失延迟 Histogram、YAML/ReDoS/模板膨胀/DDT 放大/大响应落库缺边界、认证限流与 `must_change_password` 及安全响应头（CSP/HSTS/`no-store`/HTML 沙箱）不够纵深、前端 401 竞态风暴与测试规模偏薄、以及只读容器 `pytest` 缓存/Worker 健康探针/K8s PDB-NetworkPolicy/CI 供应链扫码与版本漂移问题。
- **决策**：
  1. **零新增依赖与零 Schema 破坏性变更**：保持数据库基线为 `V010`（Alembic 修订维持 `0001~0004`），前端 Vitest 采纳**方案 A**（不额外引入 `@vue/test-utils` 与 `happy-dom` 等依赖，通过工程化 `createAppRouter` 工厂、`localStorage` 宿主守卫、Vue 组件/全局异常边界直测与浏览器窗口/存储桩将测试从 19 条扩容至 6 文件 48 条）。
  2. **双库与 Alembic 契约收紧**：`db_utc_datetime` 统一 SQLite 朴素 UTC 与 PostgreSQL `UTC` aware，`session_factory_from_db` 安全剥离 `Connection` 获取 `Engine`；`sync_schema_migrations_ledger(..., up_to_version, offline)` 在 `MockConnection` 离线模式使用 `.bindparams(...)` 生成静态字面量 SQL 消除 `NULL` 绑定与版本虚标，迁移 `0001~0004` 全数补齐 `context.is_offline_mode()` 与 PG 外键幂等校验。
  3. **异步热路径非阻塞与 CLI 语义对齐**：提取纯内存准备函数并用 `asyncio.to_thread` 下沉 `atomic_write_text`/`os.fsync`、压缩解析与同步 Redis 调用，长耗时 `await` 前显式提交释放事务；调度器新增 `CoordinatorBackend.renew_lock`（Lua CAS）与分钟槽位锁（`ttl=3600s`），清理使用游标投影与分批（200 条）联删孤儿目录；CLI `_execute_run_with_timeout` 改用 `stdin` 传参，终端同步识别 `timed_out`/`interrupted`（退出码 `3`）。
  4. **LLM 韧性与只读可观测闭环**：新增跨请求断路器（默认阈值 `5`、冷却 `30s`，支持半开探测）、`Retry-After` 解析 + Full Jitter 退避、自修复重试预算压减至 `1`，并将 `AsyncOpenAI` 连接池改为 `WeakKeyDictionary[AbstractEventLoop, OrderedDict]` 隔离复用且随 `lifespan` 优雅关闭；`/metrics` 新增 `apipilot_http_request_duration_seconds` Histogram、`gauge`/`counter` 正确标注、`apipilot_active_runs` 合算 DB 与进程计数，Uvicorn/Worker 日志统一 JSON 化；`get_migration_status` 完全只读，`/health/ready` 在 `prod` 脱敏异常与路径并在 `worker` 模式返回 `online_workers`。
  5. **纵深防 DoS、认证收敛与安全响应头**：上线 `_BoundedSafeLoader`（节点 `50_000` + 别名权重防指数放大）、提取正则 500 字符与嵌套量词/重叠分支拒识、模板 1MiB 上限、`load_profile`×DDT 限制、512 KiB 落库截断；启用登录三层限流、不存在用户哑哈希防时序枚举、`must_change_password` 仅放行 4 个认证白名单、8 位字母+数字复杂度与 JWT/ProjectToken 接口隔离、IPv4-mapped 代理校验；补齐 `prod` 密钥与 CORS 基线、LLM 异常脱敏、全局 CSP/HSTS/`no-store`、`/docs` 与 SPA 黑名单、`sandbox allow-scripts` 隔离测试报告，以及前端 401 互斥锁、全局错误边界、只读容器 `-p no:cacheprovider`、`api-pilot worker-health` 文件心跳探针、K8s `ServiceAccount`/`PDB`/`NetworkPolicy`/`ServiceMonitor`、Trivy/CI 并发取消/Release 工作流与前后端 `0.2.0` 版本对齐。
  6. **反「假修复」审计复核与全链路闭环补强**：经对比基线（`HEAD` `209a770`）黑盒复现与全量 `diff` 只读审计，进一步根治 10 项局部绕过与隐患：`ci.yml` 改由 `uv export` 导出依赖再执行 `pip-audit -r`；登录 `login_user_fail` 在认证前增设只读 `ensure_not_rate_limited` 阻断分布式撞库；`redact_sensitive_payload` 支持内联 Bearer/`sk-`/键值对字符串与敏感列表元素脱敏并覆盖 `ai_diagnoser` 历史与 Teardown 异常；配额预占改用 `session_factory_from_db` 在子线程开独立短 Session；断路器半开态增加单探针互斥，客户端池引入 `in_flight` 引用计数延迟退休关闭；`execute_run` 修复省略 `total_requests` 绕过 DDT 放大保护与 `case_id` 缺失；`extractor` 增加线性括号-分支-量词扫描；`/webhooks/trigger` 与 `/metrics` 同步拦截 `must_change_password`；`validate_production_baseline` 校验占位超管密码与 `METRICS_AUTH_TOKEN`；消除 `docker-compose.yml` 对 `.env.production` 的环境变量覆盖，并顺带修补 `get_auth_status` 拒绝 `api_token`、XFF 多头合并、跨域重定向清理 `params`、`ALLOWED_TARGET_HOSTS` 透传、Worker 后台异常日志、`/tokens` `no-store` 与前端 OIDC `exchange` 401 豁免。

## ADR-026: 标准 REST/HTTP+JSON 95%~100% 接口完备覆盖与轻量契约 Mock 网关（Phase 14）
- **状态**: 已采纳（2026-12-17）
- **背景与决策**:
  1. **严格守住 HTTP/REST 边界，以内置契约 Mock 替代直接连接基础设施**: 拒绝引入直接连接 MySQL/PostgreSQL/Redis/MQ 做测试断言，通过内置项目级无状态契约 Mock 网关（`/mock/{pid}/...`）解决被测服务对第三方 HTTP Webhook/下游服务的隔离替身需求；为避免密钥外泄与存储型 XSS，Mock 网关完全不加载 `Environment.secret_vars` 并将任何 HTML/SVG `Content-Type` 降级为 `text/plain` 同时强制下发 `Content-Security-Policy: sandbox`。
  2. **`for_each` 循环收敛于单条 `CaseResult` 维护四态流式不变量**: 为避免与既有 `TestRun.total == len(stream_lines)` 实时进度与中断续跑判定冲突，`for_each` 在单条用例执行器内完成有界循环并将每次迭代明细归入 `actual_response["for_each_iterations"]`，既支持批量明细排障又保持全系统唯一四态计数口径。
  3. **多文件 OpenAPI ZIP 解压防爆与纯 AST 表达式沙箱**: ZIP 解析严禁信任压缩头 `file_size`，强制流式按块计数实际解压字节（上限 20MB、200 条目）并拒绝符号链接与 `..` 路径穿越；`$calc` 严格基于 `ast.parse(..., mode="eval")` 与受限运算符/深度白名单求值，绝不回退 `eval()`/`exec()`。
  4. **单飞 401 鉴权刷新与免刷新豁免**: `_EnvAuthManager` 在并发模式下使用锁+令牌代次（`token_epoch`）实现单一刷新飞行，同时显式豁免期望 `401` 的安全用例与手动覆写静态鉴权头的用例，避免误刷新掩盖真实的权限缺陷。
  5. **双轨迁移（`V011`）与单 Worker 指标对齐**: 全量增量 DDL 通过 Alembic `0005` 与内置 `migrations.py`（含 `server_default`）双轨交付并兼容 `--sql` 离线导出；`docker-compose.yml` 将 API 进程 `--workers` 收敛为 `1` 以使进程内 `metrics_registry` 与 `/metrics` 指标口径严格一致。

## ADR-027: 零表结构与零依赖变更构建 Phase 15 极致测试 UX 工作台（交互试跑 + 响应点选 + 可视化表单）
- **状态**: 已采纳（2026-12-18）
- **背景与决策**:
  1. **严守隔离子进程，坚决不另起“直连 HTTP 快捷通道”**: 即便单用例即时调试与环境登录测试追求毫秒级响应体验，仍 100% 复用 `services/isolated_executor.py` 通过 `stdin` 注入密钥、白名单 env 与 `WeakKeyDictionary` 事件循环并发信号量在隔离 `pytest/httpx` 子进程内发包；宁可前端适配 65s 超时也不牺牲 SSRF、防密钥泄露与零 `exec`/`eval` 底线。
  2. **零 DB 表结构变更与零新第三方依赖**: 利用现有 `V011` 表模型完成 `cases/debug`、`environments/test-auth`、`cases/{cid}/clone` 与 `cases/modules` SQL 聚合；前端完全基于既有 Vue 3 + Naive UI + CodeMirror 6 手工实现轻量递归 `JsonTreePicker`、`AuthConfigEditor`、`MultipartBodyEditor`、`CaseAdvancedPanel` 与 21 动态函数助手，保持极低维护体积。
  3. **双向无损与调试防放大护栏**: 对前置与目标用例在调试期统一剥离 `load_profile`、封顶 `repeat <= 5`、`retry <= 2`、`for_each <= 10` 并默认截断 DDT 为单行；`caseFormHelpers.ts` 通过 `TYPED_VALUE_ASSERTION_TYPES` 精准隔离“类型敏感 JSONPath 断言”与“纯字符串字面量断言”，确保点选生成的数字字符串断言不误转为 `Number` 也不篡改原有 `body_contains` 等用例。

## ADR-028: 阶段 3A 零迁移 IM 机器人通知、Playwright 安全网与实战缺陷快修（配额零虚耗 + H5）
- **状态**: 已采纳（2026-12-19）
- **背景与决策**:
  1. **引入 `@playwright/test`（`devDependencies`）作为 CI 级跨平台黄金路径安全网**: 严格控制仅 4 条核心冒烟路径（登录引导、导入试跑、多级树/套件运行、诊断/飞书渠道识别），采用 `npm run build` 后由 `api_pilot` 直托管 SPA 与 `scripts/e2e_server_runner.py` 跨平台临时隔离双服务拉起，不阻塞本地秒级离线 `verify.ps1`。
  2. **零数据库迁移（保持 `V011`）实现飞书/钉钉/企业微信机器人卡片通知**: 采用「官方域名自动识别 + 白名单 URL Fragment（`#format=feishu|dingtalk|wecom|generic&on=all|fail`，发包前剥离）」方案；钉钉卡片标题固定含 `ApiPilot`（兼容自定义关键词模式，暂不存储加签密钥）；`post_json_with_safe_redirects` 升级流式响应 64 KiB 硬截断与 `max_redirects=0`；`evaluate_provider_response` 识别 HTTP 200 业务错误码；`GET /schedules` 对 `viewer` 脱敏凭证尾段并保留无密钥 fragment；`POST /schedules/test-notify` 使用独立 `10 次/分` 限流与跨项目 `404` 防 IDOR。
  3. **并入阶段二实战定位的两项高痛点修复**: ① `LLMClient.complete` 遇 SSRF 拦截或断路器熔断（未真正发出请求）时记 `prompt_tokens=0` 不虚耗每日配额；② `case_hygiene.py` 新增 **H5** 规则，对未携带凭据安全用例显式补 `headers[inject_header] = ""`，防止环境自动鉴权覆盖掩盖真实鉴权漏洞并降低健康版误报率。

## ADR-029: 阶段四 `eval-llm` 多场景扩容、实战驱动调优与后端巨型文件首批绞杀者拆包（L2）
- **背景**: 阶段二真实多域实战报告（`docs/archive/DOGFOODING_REPORT.md`）暴露了 `repair` 单次输出冗长（平均 120.2s / 9,360 tokens）、HAR 导入覆盖已有 OpenAPI 描述/标签/Schema、未约束路径 ID 猜测 `[200, 422]` 引发误报，以及既有 `eval-llm` 仅覆盖单一电商场景。同时 `test_executor.py`（3027 行）与 `coverage_planner.py`（3375 行）体量过大，需以低风险「绞杀者模式」增量拆包。
- **决策**:
  1. **零迁移保持 `V011`**: 全程不触碰数据库 Schema。
  2. **实战驱动 Prompt、`repair` 控量与 HAR 元数据保护**: 在 `ai_generator._SYSTEM_PROMPT` 增补未授权用例显式置空注入头与无约束路径 ID 兼容状态码规则；`ai_repairer` 限制 `max_tokens=4096` 并要求简洁 JSON；`upsert_parsed_endpoints` 新增 `preserve_existing_metadata=False`，`import_har_to_project` 显式传 `True` 防止流量录制覆盖权威 OpenAPI 契约。
  3. **只读容器字节码加固与首批绞杀者拆包**: `runner_service._SUBPROCESS_ENV_ALLOWLIST` 增加 `PYTHONDONTWRITEBYTECODE` 且两处子进程启动命令显式加 `-B`；从 `test_executor.py` 抽离 `engine/load_runner.py`（通过参数动态注入客户端工厂，保障 `monkeypatch` 穿透有效）；从 `coverage_planner.py` 抽离 `services/coverage/{models,evaluator}.py`（通过参数注入规划函数维持无环 DAG 与零相对导入，原入口保留全部 Facade 重导出与 `_build_baseline_request` 别名）。
  4. **`eval-llm` 多场景黄金评测集**: 新增 `services/eval_scenarios/ticketing.py`（工单状态机与工时校验双模式靶标），`eval-llm` 新增可选 `--scenario ecommerce|ticketing|all`（默认 `ecommerce` 100% 向后兼容），同步在 `core/mock_llm.py` 补齐离线确定性响应。

## ADR-030: 第二批后端绞杀者拆包与 `ticketing` 评测自动鉴权接线（L2）
- **背景**: 阶段四真实 LLM `ticketing` 评测暴露未注入默认 `auth_config` 导致 `login` 失败波及 33 条用例缺 token；同时 `test_executor.py`（2947 行）与 `coverage_planner.py`（2752 行）仍可继续按低耦合边界瘦身。
- **决策**:
  1. **`ticketing` 场景接入标准 `http_login` 自动鉴权**: 在 `eval_scenarios/ticketing.py` 导出 `TICKETING_ENV_AUTH_CONFIG` 与 `TICKETING_ENV_GLOBAL_VARS`，由 `llm_eval_service.py` 写入隔离评测 `Environment` 并透传至 `execute_run`（`ecommerce` 场景保持不变），真实检验环境自动鉴权 + H5 未授权置空头闭环。
  2. **第二批绞杀者拆包（保持零 DB 迁移、零相对导入、Facade 全重导出）**:
     - 从 `test_executor.py` 拆离 `engine/http_transport.py`（Cookie 策略、BorrowedTransport、URL/Multipart/Header 组装、有界请求与安全重试）与 `engine/env_auth.py`（`_EnvAuthManager`）；传输层不硬绑定 `create_ssrf_safe_*` 客户端工厂，保障 `monkeypatch` 穿透；
     - 从 `coverage_planner.py` 拆离 `services/coverage/point_planner.py`（嵌套路径操作、基线请求构造、检查点规划、fast 筛选与 Prompt 格式化），原入口保留全部重导出与 `_build_baseline_request` 别名。

## ADR-031: 纯 Alembic 单轨迁移、流式字节偏移读与持久化项目 Mock Token（L2）
- **决策**：
  1. 自 `V008+` 起彻底收敛为纯 Alembic 单轨托管（`migrations.py` 仅保留版本元数据目录），消除手写 DDL 双轨漂移。
  2. 执行流式回传改为 `"rb"` + `seek()` + `readline()` 字节偏移增量读，拆分 `stream_byte_offset` 与 `ingested_count`，彻底根除 O(N²) 重读与损坏行死循环。
  3. 新增 `project_mock_tokens` 表（`V012`）实现可独立轮转/吊销的持久化 Mock 令牌，`/mock/{pid}/...` 移除 `?mock_token=` Query 明文接收并采用 60s 节流 + 条件原子更新 `last_used_at`。
  4. `/metrics` 拆分为 `scope=process|cluster|all`，`scope=process` 零 DB/Redis 依赖；批量失败诊断复用 `ai_generation_jobs` 异步化并防重 `409`；`APP_ENV=prod` + `RUN_DISPATCH_MODE=worker` 禁止 SQLite。

## ADR-032: 引入 `openpyxl>=3.1.5` 支持 Excel `.xlsx` DDT 与防注入独立 Pytest 导出（L2）
- **决策**：
  1. 新增运行依赖 `openpyxl>=3.1.5` 至 `pyproject.toml`（仅用于 `.xlsx` 表格化 DDT 读写）。
  2. 导入侧强制 `read_only=True` 与 `<= 2000` 行 / `<= 100` 列上限防 Zip Bomb；导出侧对以 `= + - @ \t \r` 开头的字符串单元格自动前置 `'` 防公式注入。
  3. 同步交付纯数据驱动、经 `ast.parse` 语法门禁的独立 `pytest + httpx` ZIP 代码包导出（`services/pytest_exporter.py`），解除专业 QA 对平台的锁定顾虑。

## ADR-033: Prompt Schema 智能裁剪器、剩余巨石文件绞杀者拆包与死代码清零（L2）
- **决策**：
  1. 在 `specs/schema_utils.py` 新增 `prune_schema_for_prompt` 与 `serialize_bounded_json`，保留 `required` 与业务约束字段并注入 `__pruned_optional_fields__`/`__pruned_depth__` 标记，仅作用于 Prompt 文本序列化，严禁篡改 `mock_context` 或 ORM 原始 Schema。
  2. 完成剩余 4 个后端巨石文件（`core/security.py` → 137 行、`engine/extractor.py` → 67 行、`services/ai_generator.py` → 85 行、`services/runner_service.py` → 464 行）与 2 个前端视图（`EndpointsView.vue` → 544 行、`CasesView.vue` 模块树与弹窗组件化）的绞杀者拆包，保留完整 Facade 重导出与 `monkeypatch` 穿透。
  3. 彻底清零 `SlidingWindowRateLimiter`/`rate_limiter` 死代码（测试统一迁移至 `reset_coordinator()`）与 `hydrate_case_from_yaml` 空壳（`GET /projects/{pid}/cases` 仍宽容忽略旧客户端 `hydrate_yaml` 查询参数）。

## ADR-034: Phase 20 生成卫生规则 H7~H10、三态鉴权姿态与 `jsonpath_in` 断言扩枚举（L2/L3）
- **背景**: Mealie v3.33.0（288 端点、6,856 用例、10,274 次执行）超大规模实测暴露 6 类生成侧短板（单接口误标 `setup` 导致 1,130 条用例被跳过、性能断言缺 `load_profile`、公开接口机械断言 401/403、负向用例误带成功体断言、布尔/枚举字段 `jsonpath_eq` 传候选列表、74KB 巨型 Schema 超时/空响应），以及错误体 Schema 包裹结构与读取方扁平结构错位的潜伏缺陷。
- **决策**:
  1. **三态鉴权姿态 (`services/ai_gen/auth_posture.py`)**: 叶子模块隔离防循环导入；采用 `protected | public | unknown` 三态（整份规范未声明 security 时判 `unknown` 不改写），`project_declares_security` 使用 `ApiEndpoint.request_schema["security"].as_string().is_not(None)`（已在 SQLite 实测避开裸 `.is_not(None)` 恒真陷阱，并核对 PG 编译 SQL）。
  2. **前置卫生管线顺序 (`apply_pre_grounding_hygiene`)**: 按 `H7 → H9 → H10 → H8` 先于两个接地清洗器执行，且仅作用于非参数化 LLM 用例（避免改写 DDT `{{expected_status}}` 模板）；所有 `model_copy` 改写后统一执行 `TestCaseSpec.model_validate` 复核，失败则回滚告警。
  3. **L3 断言扩枚举（用户已批准）**: `AssertionType` 由 32 类扩至 **33 类**，新增 `jsonpath_in`（非空列表候选集语义，布尔/数值严格区分，前后端与 `pytest_exporter` 全量对齐）。
  4. **L2 兼容签名扩展（均向后兼容）**:
     - `sanitize_ungrounded_error_assertions(..., warnings_out=None)`；
     - `enforce_single_endpoint_case_budget(..., protect_producers=True)`（生产者-消费者依赖闭包）；
     - `build_generation_messages(..., auth_posture="unknown", giant_schema_mode=False)`；
     - `format_baseline_request_for_prompt(..., required_only_keys=None)`；
     - `prune_schema_for_prompt(..., aggressive=False, compact=False, drop_read_only=False)`；
     - `format_coverage_plan_for_prompt(..., max_points=None)`；
     - 新增共享辅助 `extract_error_response_schema`（兼容包裹结构与扁平结构）、`resolve_schema_jsonpath_types`、`default_load_profile_for_method`、`measure_schema_weight`。
  5. **巨型 Schema 隐式预算与范围取舍**: 默认阈值 `AI_GIANT_SCHEMA_CHARS=24000`、`AI_GIANT_SCHEMA_MAX_CASES=12`（standard 取 `min(10, 上限)`），仅裁剪 LLM 产出且保留确定性补充用例。Suite 级 `setup_failure_policy`（需 DB 迁移）与 OpenAPI 可选鉴权 `[{}, {bearer}]` 解析留作后续独立任务，不纳入本轮。

## ADR-035: Phase 21 重放断言对齐（H11）、DDT 环境鉴权继承（H12）与无消息体保护（H3/H13）（L2）
- **背景**: Phase 20 完成后的 Vikunja `v2.9.1`（OpenAPI 3.1.0，226 端点、4,825 用例、6,909 次执行）全量复测证实 6 项历史短板全部清零，同时新暴露 3 项确定性工程短板：`repeat_statuses_eq` 与 `request.repeat` 长度/语义错配（48 条）、DDT 矩阵与合成用例硬编码 `Authorization: Bearer {{auth_token}}`（1,139 次误失败）、以及 `304`/`204`/`HEAD` 无消息体响应被 H3 强加 `json_schema` 或重放未兼容 `304`（4 条必炸 + 4 条 `PATCH` 重放误报）。
- **决策**:
  1. **零 L3 变更**: 不涉及 DB 迁移、不改动 `AssertionType`（保持 33 类）、零新增依赖、零前端改动。
  2. **L2 向后兼容签名扩展**:
     - `services/ai_gen/auth_posture.py` 新增 `resolve_env_managed_auth_headers`、`resolve_primary_auth_header`、`strip_managed_auth_placeholders`（仅覆盖 `auth_config` 与非空 `default_headers`，不包含命名 `auth_profiles`）；
     - `synthesize_ddt_matrices(..., env_managed_auth_headers=None)`、`synthesize_protocol_and_non_functional_cases(..., env_managed_auth_headers=None)`；
     - `apply_case_hygiene(..., managed_auth_headers=None, extracted_vars=None)`。
  3. **严格断言语义边界**: 绝不在执行器 `assertions.py` 中对 `json_schema`/JSONPath 静默跳过 `304` 空体（防掩盖真实缺陷），无体保护严格在生成与卫生阶段（Prompt + H3 + H13 + `PW_DDT`）落地；仅在 `repeat_consistent_jsonpath` 非 `strict` 模式（且首次 2xx 提取成功）认可 `304` 为合法幂等无变更响应，并在 `IDEM_REPLAY` 为 `PUT`/`PATCH` 增加 `304`。
  4. **卫生管线扩展**: 前置 `H7 → H9 → H10 → H8 → H11 → H13`（`idempotency` 含 `repeat_*` 时 H8 让位 H11），后置 `H2 → H1 → H3 → H4 → H6 → H12 → H5`（`SEC_DDT` 缺失凭据行显式置空安全头而不误清普通业务头；`flow` 逐步累积 `upstream_extracted_vars` 防误删）。

## ADR-036: Phase 22 `exists` 空值语义统一（H14）、非空路径采样、`body_not_contains` 冲突豁免（H15）与模板函数前缀修复（H16）（L2）
- **背景**: Grocy `v4.7.1`（PHP `8.5` + `GROCY-API-KEY` + `34.5%` `204` 无体端点）全量复测验证 Phase 20 + Phase 21 共 9 项历史短板全部清零，同时新暴露 4 项 ApiPilot 自身缺陷：`jsonpath_exists`/`header_exists` 的 `expected: ""` 被按 `bool("") == False` 误判（6 次）；`sample_valid_value` 选中 `enum[0] == ""` 且未绑定可用变量/多路径参数导致 `/objects/` 与 `/objects//1` 空段；`body_not_contains: "sqlite3"` 误杀合法响应字段 `time_local_sqlite3`；以及 LLM 漏写 `$` 前缀生成 `{{random_str(6)}}`（1 次 `unresolved_var`）。
- **决策**:
  1. **零 L3 变更**: 零 DB 迁移、零断言枚举变更（保持 33 类）、零新增依赖、零前端改动。
  2. **四端统一 `exists` 空值语义 + H14**: 新增 `_parse_exists_expected`（`None`/`""`/`"true"`/`"1"`/`"yes"` → `True`，`"false"`/`"0"`/`"no"`/`False` → `False`），对齐 `assertions.py`、`pytest_exporter.py`（含 `header_exists` 大小写无关与 `False` 语义）、`build_default_expected_result` 及前置规则 **H14**（跳过 DDT `{{...}}` 占位符）。
  3. **非空枚举采样与安全路径渲染**: `sample_valid_value` 优先选取首个非空非纯空白枚举项；`build_baseline_request`/`synthesize_ddt_matrices`/`synthesize_protocol_and_non_functional_cases` 新增向后兼容可选参数 `available_vars`，并通过 `_sample_non_empty_path_segment` 与 `_render_path_with_override` 消除空路径段与裸单花括号残留；Prompt 增补多态路径与 `oneOf` 请求体一致性及 `$` 前缀规范。
  4. **H15 字段冲突豁免（仅 2xx 用例）与 H16 白名单前缀修复**: H15 仅在预期允许 2xx 时移除/裁剪与 2xx Schema/探测合法属性名子串冲突的 `body_not_contains`（长度 ≥ 3，绝不削弱纯 4xx/5xx 负向防泄露断言）；H16 仅对带括号调用形态且命中 `KNOWN_DYNAMIC_FUNCTION_NAMES` 的占位符补齐 `$` 前缀，未知函数发非自动修复告警，无括号变量名（如 `{{uuid}}`）保持原样。

## ADR-037: Phase 23 多角色自动绑定、高危写操作防护（HTTP 409）与套件容错隔离（`V014`）（L3）
- **背景**: 真实多模块业务系统全量 `exhaustive` 实测（46 端点、1,035 用例）暴露 ApiPilot 自身 3 个短板：确定性 DDT/合成用例与探测未按角色绑定环境命名 `auth_profiles`（导致 `/api/admin/**` 被网关 `403` 拦截）；缺少高危破坏性写操作识别与审批防线（改密/删种子直接通过审批并污染测试库）；默认 `auth_config` 握手失败全局连坐跳过公开/命名槽位用例，且 `test_suites` 缺少 `setup_failure_policy`。
- **决策**:
  1. **L3 数据库迁移（`V014`）**: 通过纯 Alembic 单轨迁移 `0008_v014_suite_setup_failure_policy.py` 为 `test_suites` 新增一列 `setup_failure_policy VARCHAR(32) NOT NULL DEFAULT 'fail_fast'`（ORM 同时配置 `default` 与 `server_default` 兼容历史快照恢复），零新增第三方依赖。
  2. **多角色自动推断与全链路绑定**: 在 `services/ai_gen/auth_posture.py` 新增 `infer_endpoint_auth_profile`、`resolve_profile_inject_header`、`resolve_profile_managed_auth_headers` 与 `validate_explicit_auth_profile`；硬排除登录/注册/令牌生命周期端点及 `env.auth_config`/`env.auth_profiles` 自身 URL；L3 仅匹配排他语境（含中文 `仅`/`仅限`/`管理员`）且排除联合放行（`owner or admin`）与禁止/403 语境，绝不覆写 LLM 生成的 `security` 用例；`should_refresh_for_case` 改用渲染后 `status_code` 预期值与渲染后请求头判定 401 续期；`case_hygiene.py` H12 通过独立可选参数 `profile_managed_headers` 保持 Phase 21 向后兼容。
  3. **高危写操作防护 SSOT 与 `409` 审批门禁**: 新建叶子模块 `services/case_risk.py`（R1 改密/凭据轮转、R2 删改账号/权限/启停、R3 无前置删种子/批量清空，双层识别 `{{req_path}}`、`data_file`、`endpoint.path`、`rows_json`，仅沿显式 `depends_on` 收集上游 `POST` 提取变量）；`case_hygiene.py` 仅留薄胶水 H17（仅告警）；`TestCaseRead` 纯内存派生 `risk_level`/`risk_reasons`；`batch-review` 与 `PUT /cases/{cid}`（仅状态跃迁至 `approved` 时）在未传 `acknowledge_high_risk=True` 时返回 HTTP `409 Conflict`（`detail.code = "HIGH_RISK_CASES_REQUIRE_ACK"`）；`auto_approve_on_trial_pass` 跳过高危草稿；前端 `ApiClientError` 新增 `data` 保留原始 `detail` 对象并弹出二次确认弹窗。
  4. **槽位故障隔离与 `dependents_only` 精准依赖闭包**: `_EnvAuthManager` 锁内缓存 `_init_error` 防重复打登录端点，`_MultiProfileAuthRegistry` 提供 `uses_default_profile` 并跳过 `pre_skip_reason`；`test_executor.py` 覆盖 `setup`/`main`/`teardown` 隔离默认槽位失败、排除并发批次冲突并在命名槽位 DDT 首行失败后折叠后续行为 `skipped`；编写精准 `_extract_referenced_vars` 替代 `var in blob` 子串匹配，杜绝短变量名误杀；全链路透传至 API/Runner/IsolatedExecutor/AIRepairer/PortableYAML/CLI/PytestExporter/SuitesView。

## ADR-038: Phase 24 零迁移生产稳定性与安全收尾（WP1~WP8）（L2/L3）
- **背景**: 全面生产就绪审查定位出单机 Docker Compose 与多副本 K8s 共有的 8 类高危稳定性、并发、灾备、事件循环阻塞与剩余安全 P1 隐患，须在不变更数据库 Schema（保持 `V014`）、不新增 Python 运行时依赖的前提下收敛闭环。
- **决策**:
  1. **Worker 独立心跳、单飞维护与探针生存停机序（WP1）**: 启动前同步落盘首次心跳与健康文件，随后拆离独立 `_heartbeat_loop`、`_reaper_loop` 与 `_schedule_loop`（维护任务单飞异步执行）；停机严格按「取消派发/巡检 → 保活心跳并排干在途任务 → 维护短超时收尾 → 取消心跳并删健康文件」执行；`MaintenanceTicker.tick` 显式保存 `slot_token` 并在 `not ran[...]`（异常或 `exec` 互斥）时释放槽位锁；K8s 模板对齐 `GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS: "45"`。
  2. **压测防 OOM 与无死锁 POSIX `RLIMIT`（WP2）**: `run_concurrent_load` 显式传 `httpx.Limits`（签名兼容 monkeypatch）、固定工作协程池、聚合 Top-5 `error_breakdown`，并经 `_async_send_bounded_request(should_retain_body=...)` 在拿到状态码后首胜抢占（最多缓存 1 ok + 1 err，其余流式丢弃）；弃用存在 `fork()` 死锁与 `EPERM` 风险的 `preexec_fn`，改由白名单环境变量在子进程入口 `test_executor.py` 安全调用 `resource.setrlimit`；CLI `_run_project_yaml_dir` 透传压测上限。
  3. **并发状态机 CAS 与优雅停机语义对齐（WP3）**: `_mark_run_cancelled` 与 `cancel_suite_run` 改用条件 `UPDATE`（后者先 CAS 提交成功再广播取消信号）；`_ingest_stream_items` 强校验 `run.status == "running"` 与 `worker_id` 归属权（失配返 `-1` 并中止孤儿进程）；AI 任务与嵌入式 Run 停机统一调用 `request_shutdown()`（落盘 `interrupted` 而非 `cancelled`）。
  4. **灾备原子化与续期互斥锁（WP4）**: `pg_dump`/`pg_restore` 双端补 `--no-comments`（防非 superuser 因 `COMMENT ON SCHEMA public` 整事务回滚），`pg_restore` 补 `--single-transaction --exit-on-error`；SQLite `cases/` 仅在非挂载点且父目录可写时生成外部副本，统一委托 `_replace_directory_atomically`；手工备份复用 `run_with_renewed_lock`（互斥返 `409`）。
  5. **全链路异步 DNS 与安全 P1 收口（WP5/WP6）**: 新增 `validate_outbound_url_async` 与 `parse_and_validate_webhook_url_async` 卸载全库 `async def` 路径（`oidc_service` 保留模块符号 `validate_outbound_url` 经 `to_thread` 兼容 monkeypatch）；AI 自愈三阶段统一锁定高敏字段/方法并阻断未确认高危升级、非匿名态强制主体审计人；SSRF  clients 默认 `trust_env=False`、剥离代理环境变量、禁普通/泛域名豁免回环 IP（含 `::ffff:127.0.0.1`）、`diff-url` 升至 `maintainer`；扩展 `_SECRET_KEY_RE` 与 `_mask_dsn_userinfo`（覆盖 `redis://:pwd@host`），前后端导出默认 `mask_secrets=true` 且 `viewer` 强制脱敏，`pytest_exporter` 脱敏 `auth_config`/`auth_profiles` 与用例敏感体；`forbid_api_token` 禁调 tokens/members/`PUT`/`DELETE` project，生产禁永不过期/超 365 天令牌，成员更新同步降级关联令牌；`validate_production_baseline` 补齐 4 项 Fail-Fast。
  6. **Alembic 前向护栏与前端生产收尾（WP7/WP8）**: `alembic/env.py` 启 `transaction_per_migration=True` 与 PG 咨询锁/会话级 `lock_timeout`（`finally` 先 `rollback()` 再 `RESET`），`migrations.py` 拆分 `stamp`/`upgrade` 连接，`0006` 使用 `CONCURRENTLY` 并临时放宽 `lock_timeout`，`0001~0008` `downgrade()` 统一抛 `NotImplementedError`，`get_migration_status` 双账本只读校验；前端补全登出/401/跨 Tab 全量清场、`quickDebugStorage` 混合占位符分级脱敏、`useAiJobsStore` 链式 `setTimeout` + 防重入 + `ApiClientError` 停表退避熔断，并显式声明同步锁定 `@codemirror/commands`。

## ADR-039: Phase 25 零迁移修复 Gotify v3.2.0 实战暴露的 4 项平台短板与修复根因透传（L2/L3）
- **背景**: 在本机生产全栈（PG16 + Redis7 + API + Worker + 真实云端 LLM）对开源项目 `gotify/server v3.2.0`（43 端点 / 8 大模块）开展全量实战测试后，暴露出 4 项平台短板及 1 项修复摘要误归因隐患：
  1. `POST /api/v1/projects/{pid}/openapi/import` 直传单文件 Swagger 2.0 JSON/YAML 调用了仅支持 3.x 的 `parse_openapi_bytes` 返回 `400`，与 ZIP/URL/Diff 路径割裂；
  2. AI 诊断对主键路径 `id <= 0` 返回 `200`（`GET /user/0` Go 零值逃逸、`DELETE /user/0` 空响应）过于保守判为 `outdated_case`，可能诱导自动放宽边界断言；
  3. AI 后置卫生漏网两类缺陷：`body_not_contains` 错位 `target` 且 `expected=null`（`crid=262`），以及 LLM 输出环境未声明的 `auth_profile: "admin"`（`crid=266`）；
  4. `response_probe` 与 `single_endpoint` 基线仅在命名槽位分支剥离合成鉴权占位符，导致默认 `auth_config` 使用自定义头（`X-Gotify-Key`）时误报 `环境缺少必要变量: api_key` 跳过只读探测；
  5. `ai_repairer` 未将脱敏后的 `ai_diagnosis.root_cause` 传入修复 Prompt，导致提案摘要误归因（`crid=253/259`）。
- **决策**:
  1. **Swagger 2.0 单文件导入统一（L3 测试断言已获人工批准）**: `import_openapi_for_project` 非 ZIP 分支统一切换至 `parse_swagger_or_openapi_bytes`；底层 `parse_openapi_bytes`/`parse_openapi_json` 严格保持仅认 OpenAPI 3.x，历史路由测试 `test_t03_openapi_import.py` 将 `400` 负向断言迁移至非法版本（`1.0.0`/`1.2`）并新增 Swagger 2.0 单文件成功断言。
  2. **非正主键边界诊断确定性护栏 + 修复根因透传**: 在 `ai_diagnoser.py` 增强 Prompt 并新增 `_detect_non_positive_id_2xx_anomaly`（无未解析占位符 + 主键路径段 `<= 0` + 期望全 `4xx` + 实得 `2xx`）：命中零值对象逃逸（`id == 0` 或 `0001-01-01` 时间）强制改判 `real_bug`（禁自修），契约含 `404` 且未声明幂等删除返 `200` 空体时将 `outdated_case` 改判 `indeterminate`（禁放宽）；在 `ai_repairer.py` 透传脱敏限长的 `diagnosis_root_cause`/`diagnosis_suggestion` 作为只读背景，继续严格锁定 `auth_profile` 等安全不变量。
  3. **前置卫生规则 H18 / H19**: 在 `case_hygiene.py` 新增 **H18**（修复 `body_not_contains`/`body_contains` 错位 `target`、过滤空列表项、移除双空无效断言）与 **H19**（对照环境槽位归一化 `'default' -> None`、`'NONE' -> 'none'`、大小写唯一对齐及未知槽位安全回退留痕），并在 `single_endpoint.py` 与 `flow.py` 双链路透传。
  4. **基线托管鉴权占位符统一剥离**: 在 `auth_posture.py` 新增 `resolve_baseline_strip_auth_headers`，于 `response_probe.py` 与 `single_endpoint.py` 统一调用，覆盖默认 `auth_config` 自定义头与多备选 Swagger 2.0 `securityDefinitions`，同时保持 `resolve_profile_managed_auth_headers` 原语义与无鉴权环境报缺行为不变。

## ADR-040: Phase 26 核心巨石文件绞杀者拆包、声明式卫生管线与开源社区化完备包（L2）
- **状态**: Accepted（2026-12-27）
- **背景**: 经过 Phase 20~25 快速演进后，`case_hygiene.py`（2274 行，19 条 H1~H19 规则耦合）、`test_executor.py`（2283 行）、`cli.py`（1450 行）与 `AppShell.vue`（1181 行）成为主要代码债集中点；同时仓库缺少开源社区发布所需的 `LICENSE`、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`、`docs/ARCHITECTURE.md` 及英文 `README_EN.md`。
- **决策**:
  1. **零 DB Schema 变更、零新增第三方依赖**: 数据库保持纯 Alembic 单轨 `V014`。
  2. **声明式卫生规则管线（`services/hygiene/`）**: 将 `case_hygiene.py` 拆分为 `helpers.py`、`auth_rules.py`（H5/H9/H12/H19）、`assertion_rules.py`（H3/H4/H10/H11/H13/H14/H15/H18）、`payload_rules.py`（H1/H2/H6/H16）、`structure_rules.py`（H7/H8/H17）与 `pipeline.py`（显式声明 `HYGIENE_RULES` 的 `id`/`stage`/`order`/`scope`/`requires_endpoint`/`modes`，连续 `case` 段按外层用例遍历确保与原告警顺序 100% 等价）；原 `case_hygiene.py` 保留薄 Facade 重导出全部既有公开/私有符号。
  3. **执行器与 CLI 扁平拆包 + `monkeypatch` 穿透**: 沿用 ADR-029/030 扁平无相对导入规范，将 `test_executor.py` 拆离 `engine/case_runner.py` 与 `engine/suite_runner.py`（主入口瘦身至 266 行，动态注入客户端工厂/单用例入口保障 `monkeypatch` 穿透与只读 `-B` 双入口兼容）；将 `cli.py` 替换为 `cli/{common,run_cmd,yaml_cmd,ops_cmd,__init__,__main__}.py` 包（薄包装透传 `_execute_run_with_timeout` 并保持 `python -m api_pilot.cli`）；将 `AppShell.vue` 拆出 `AppEnvSwitcher.vue`、`AppUserMenu.vue`、`AppSidebar.vue` 三个高内聚子组件。
  4. **开源社区化最小完备包**: 补齐 Apache-2.0 `LICENSE`、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`（覆盖 `v0.8.0-single-node` 至 `v1.0.0` 与当前里程碑）、含 3 张 Mermaid 图的 `docs/ARCHITECTURE.md` 以及中英双语 `README.md` / `README_EN.md`（突出 4 大核心差异、竞品对比、3 分钟 `target_app` 体验与 UI 截图位）。

## ADR-041: 引入官方 `mcp` v2 SDK 构建薄层原生 MCP Server 与零新依赖回环 HTTP 录制代理（Phase 27，L2/L3）
- **状态**: Accepted（2026-12-27）
- **背景**: 为修复「缺少 AI Coding 生态入口（MCP Server）与无侵入流量获取」短板，需让 Cursor / Claude Code / Antigravity 直接通过标准协议驱动 ApiPilot，同时提供务实、无内核态/特权容器依赖的 HTTP 流量采集路径。
- **决策**:
  1. **轻量官方 SDK 与零 DB 变更（L2）**: 在 `pyproject.toml` 新增官方纯 Python SDK `mcp>=2.0.0,<3.0.0`（实装 `mcp==2.4.1` `MCPServer` API，不安装 `[cli]` extras，仅增量引入 4 个轻量包）；阶段 B 录制代理与访问日志解析坚持**零新增依赖**（复用 `starlette` + `uvicorn` + `httpx`）；数据库维持纯 Alembic 单轨 `V014` 不变。
  2. **MCP Server 严格 Thin HTTP Wrapper 边界**: 新建独立子包 `src/api_pilot/mcp_server/`，禁止导入 `sqlalchemy`、`api_pilot.core.db`、`api_pilot.models`、`api_pilot.services`；强制经由 `--server` / `APIPILOT_SERVER_URL` 与项目级 `ap_live_` API Token（默认 Fail-Fast，仅 `--allow-anonymous` 允许本地开发豁免）调用 `/api/v1/*`，全链路复用平台 RBAC、审计日志、限流、IP Pinning SSRF 与隔离子进程执行。
  3. **最小权限暴露与纵深安全防线**: 首批暴露 8 个工具（`list_project_resources`、`list_project_endpoints`、`import_or_diff_openapi`、`debug_case`、`run_suite`、`get_run_summary`、`diagnose_case_result`、`propose_and_verify_repair`）；刻意不暴露任何删除操作、`remove_deprecated`、服务端本地文件路径（防远程 LFI）以及 `/repair-proposals/{pid}/apply`；`propose_and_verify_repair` 实施客户端 + 服务端双重 `real_bug` 禁修拦截并始终返回 `unified_diff` 与 `applied: false` 供人工审阅；HTTP 客户端强制 `follow_redirects=False` + `trust_env=False` + 全量输出/异常脱敏（仅类型安全保留 `persist_cookies` 布尔值与合法标识符 `secret_keys`）；`stdio` 日志强制走 `stderr`，可选 `streamable-http` 默认仅绑定 `127.0.0.1` 并启用 `TransportSecuritySettings` DNS Rebinding 防护。
  4. **纯用户态回环录制代理与权威契约保护**: 新增 `src/api_pilot/recorder/` 与 `api-pilot record`，严格限定回环地址监听并封禁云元数据与转发自环；透传时不破坏业务请求，录制时复用 `har_parser` 与 `redact` 执行静态资源过滤、危险头剥离、双端凭据脱敏、路径参数归一化（`{id}`/`{uuid}`）与 `2xx JSON` 优先择优去重；支持原子 `0o600` 导出 HAR 1.2、可选 `--from-access-log`（Nginx Combined / JSON Lines 线性无回溯解析），以及复用 `POST /api/v1/projects/{pid}/import/har`（`preserve_existing_metadata=True`）确保绝不覆盖既有权威 OpenAPI 元数据与契约。

## ADR-042: 持久化领域业务上下文、任务级模型分层路由、异步受控自愈与安全草稿试跑分流（Phase 28，`V015`，L3）
- **状态**: Accepted（2026-12-27）
- **背景**: 实战复盘（`docs/archive/DOGFOODING_REPORT.md`）集中暴露出三大工程短板：（1）纯黑盒 OpenAPI 契约缺失业务状态机、错误码与隐含权限约束，导致 AI 漏测终态流转并在根因诊断中产生 F3 类误判（把终态越权返 200 误判为 `invalid_test_data`）；（2）单模型一刀切且自愈提案接口同步卡等 1~2 分钟，造成前端体验阻塞与高延迟成本；（3）AI 批量生成草稿后缺乏安全的自动化试跑分流能力，人工逐条核查耗时高。
- **决策**:
  1. **纯 Alembic 单轨增量迁移 `V015`（零新依赖，双库兼容）**: 新增迁移 `0009_v015_domain_context_and_llm_task_routes.py`（`down_revision="V014"`，前向不可假回滚），向 `projects` 与 `api_endpoints` 新增非空 `domain_context`（PG `JSONB` / SQLite `JSON`，`server_default='{}'`），新建 `llm_task_routes` 表（`task_type` 唯一、`llm_config_id` 外键 `ON DELETE SET NULL`）；同步在 `0001_v007_baseline.py` 剥离 V015 后置对象，确保 SQLite 与 PostgreSQL 全链离线 `alembic upgrade head --sql` 零报错且无 `VALUES (NULL`。
  2. **结构化领域上下文存储、Token 预算裁剪与三环节注入**: `DomainContextSpec` 严格限定字段边界与 16,000 字符硬上限（`code_summary <= 4,000`），保存与注入前经 `redact_text` 自动脱敏且永不修改 `api_endpoints.contract_hash`；`services/domain_context.py` 按「请求级临时参数 > 端点级 > 项目级」去重合并，按环节字符预算（生成 4,500 / 诊断 3,500 / 自愈 2,500）确定性优先级裁剪（`forbidden_transitions` / 状态机最高优先），统一注入 AI 用例生成（单接口/串联流，截断留痕 `D1_domain_context_truncated`）、AI 根因诊断（并内置确定性 F3 终态越权 2xx 护栏强制改判 `real_bug` 禁自修）与受控自愈；Portable YAML Bundle v2.0 与 `contracts.yaml` 全链路保真兼容。
  3. **5 槽位任务级 LLM 分层路由与异步自愈任务中心化**: `resolve_llm_config` 升级为 4 级解析（`explicit llm_config_id > llm_task_routes[task_type] > db_default > .env`），提供 `generate_fast`、`generate_standard`（`exhaustive` 默认复用）、`generate_flow`、`diagnose`、`repair` 5 个标准槽位（支持每槽位独立 `max_tokens`/`reasoning_effort`/`temperature`/`timeout_seconds`）；复用 `ai_generation_jobs` 新增 `job_type="repair_proposal"` 与 `POST /api/v1/case-results/{crid}/repair-proposals/async`（`202 Accepted`，按活跃 `crid` 去重返 `409`，保留原同步端点向后兼容）。
  4. **安全草稿试跑分流（Triage）与 R1~R3 零发包红线**: 新增 `POST /api/v1/projects/{pid}/cases/triage-trial`（`maintainer+`、`Cache-Control: no-store`、调试限流），先经 `services/case_risk.py` 识别高危写操作——**R1~R3 默认严格跳过、零出站发包**并直接归入 `high_risk_manual`（继续强制 `409 HIGH_RISK_CASES_REQUIRE_ACK` 逐条人工确认）；其余安全用例经 `isolated_executor.py` 隔离子进程试跑并结合只读 `services/hygiene/` 复检，分流输出 `ready_to_approve`（支持前端一键筛选批量批准）与 `needs_review`（高亮断言/告警/差异）。
  5. **离线可回归评测闭环**: 扩展 `api-pilot eval-llm`（`--domain-context-mode none|persisted|compare`）在极简契约 `ticketing` 场景对比验证持久化领域规则注入前后，缺陷召回率与 F3 终态诊断准确率显著提升，且 `LLM_MODE=mock` 全链路离线通过。

## ADR-043: 声明式变量预处理管道（`pre_vars`）、受控外部 HTTP Helper Hook 与独立导出代码逃生舱（Phase 29，`V016`，L3）
- **状态**: Accepted（2026-12-28）
- **背景**: 平台坚持「零 `eval()` / `exec()` 与零服务端 RCE 攻击面」绝对安全红线，但在复杂企业网关签名（如规范查询串 + 时间戳 + `nonce` + 多段拼接 + HMAC/SM3/RSA-PSS + Base64）、私有加密算法或内部造数微服务接入场景下，单行多层嵌套模板难以维护，且缺乏标准化的受控外部预处理扩展点与本地自定义代码逃生舱。
- **决策**:
  1. **纯 Alembic 单轨增量迁移 `V016`（零新增依赖，双库离线清洁）**: 新增迁移 `0010_v016_pre_vars_and_helper_hooks.py`（`down_revision="V015"`，前向不可假回滚），向 `environments` 新增 `pre_var_presets` 与 `helper_hooks`（PG `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='{}'`），向 `test_cases` 新增 `pre_vars`（PG `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='[]'`）；同步在 `0001_v007_baseline.py` 的 `_POST_V007_COLUMNS` 裁剪后置列，确保 SQLite 与 PostgreSQL 离线 `alembic upgrade head --sql` 零错误且无 `VALUES (NULL`。
  2. **声明式有序变量预处理管道（`pre_vars` / `pre_var_presets`）**: 统一定义 `PreVarStep` 三态判别联合（`expr` 表达式步骤，默认可省略 `kind` 兼容 `[{name, expr, sensitive?}]`；`preset` 引用环境命名预设，环境预设支持 `auto_apply` 且严禁嵌套 `preset`；`helper` 引用环境注册的受控外部 HTTP Helper 并提取变量）。运行期在请求渲染前按序求值并注入当次请求上下文（自动提供 `_req_method` / `_req_path` 元变量，401 续期与 `repeat_rerender` 自动重算），在 `functions.py` 审慎补齐 6 个零代码执行纯函数（`$json_get`、`$join`、`$lower`、`$upper`、`$substr`、`$hex_to_base64`，白名单总计 37 项），并新增模板嵌套深度（`<= 6`）、展开轮数（`<= 8`）、容器递归（`<= 16`）、展开总步数（`<= 40`）与单用例 Helper 次数（`<= 5`）防 DoS 护栏。对 `sensitive=True` 步骤及敏感变量强制全链路脱敏（请求、响应、调试预览与失败异常零明文回显）。
  3. **受控外部 HTTP Helper Hook 与强安全边界**: 将外部端点地址、静态 `headers` 与 AES-256-GCM 静态加密 `secret_headers`（支持 `PUT` 掩码保留原密文、`viewer` 读脱敏与 `rotate_encrypted_secrets` 密钥轮转）集中治理在 `Environment.helper_hooks`，禁止用例直接指定绝对 URL 或在 `headers` 写敏感头；超时硬上限 `<= 10.0s`、响应体流式硬上限 `<= 256 KiB`；运行期 100% 复用 `core/sec/ssrf.py` 逐跳 SSRF + IP Pinning + `ALLOWED_TARGET_HOSTS` + 跨源剥头，永久封禁云元数据与未放行内网；新增 `POST /api/v1/projects/{pid}/environments/test-helper`（`maintainer+`）通过隔离子进程做连通性自检；含 Helper 步骤的用例在套件调度器中保守串行防并发副作用。
  4. **AI 自愈三阶段强制锁定**: 在 `ai_repairer.py` 的系统 Prompt、生成、验证与应用三阶段均强制锁定 `TestCase.pre_vars`（与 `auth_profile`、`data_checks` 等高敏字段同级），彻底阻断提示词注入诱导 AI 篡改外部 Helper 调用目标或外带密钥。
  5. **全入口透传、可视化编排与 `hooks.py` 代码逃生舱**: 将 `pre_vars` / `pre_var_presets` / `helper_hooks` 全链路透传至 REST API（含克隆与快速调试）、Runner、`debug_service`、`isolated_executor`、`portable_yaml`（严格脱敏、导入保原密文与 SSRF 校验）、无头 CLI（`run` / `run-yaml` / `run-bundle`）与 `pytest_exporter`；独立导出 ZIP 保持纯数据驱动（`ast.parse` 静态门禁、`.env.example` 仅写环境变量占位符），并预留标准本地 `hooks.py` 扩展钩子（`register_custom_functions` / `before_case` / `before_request` / `after_response`）作为零服务端风险的代码逃生舱；前端在环境管理（4 分区 Tab + 连通性自检）、用例编辑器/只读详情抽屉及快速调试台（`sessionStorage` 脱敏持久化）提供完整可视化编排。

## ADR-044: 协议边界克制扩展——原生 SSE 流式 HTTP 与轻量 GraphQL 契约/执行支持（Phase 30，零迁移，L3）
- **状态**: Accepted（2026-12-28）
- **背景**: 平台原协议边界集中在标准 REST/JSON 与 Multipart/Binary 同步 HTTP 请求；在 AI 应用流式输出（Server-Sent Events / `text/event-stream`）与现代 GraphQL API 测试场景下，既有同步缓冲读与 REST 契约模型无法准确测量首字节/首事件耗时（TTFB）、消费 `[DONE]` 哨兵流或执行字段级 GraphQL Introspection/SDL 契约 Diff 与 `$.errors` 护栏。同时必须保持架构克制，避免引入重型依赖或偏离 HTTP 底座的异构协议。
- **决策**:
  1. **零 DB Schema 迁移、零新增第三方依赖**: 全部扩展复用既有 `TestCase.request_data` / `ApiEndpoint.request_schema` / `CaseResult.actual_response` JSON 列，数据库维持纯 Alembic 单轨 `V016`；不引入 `graphql-core`、`grpcio` 等外部包。明确将 **gRPC / Dubbo / Kafka / WebSocket / GraphQL Subscriptions / 分布式压测** 保留为 Non-Goal。
  2. **阶段 A — SSE 流式 HTTP 原生支持与 38 类断言**:
     - `RequestSpec` 新增可选流式配置 `stream_mode: "sse"`、`max_events`（1~1000，默认 100）、`stream_timeout_ms`（100~300000，默认 30000）与 `stop_on_data`（如 `[DONE]`），未设 `stream_mode="sse"` 禁止单独配置子参数；在 `RequestSpec`、`TestCaseSpec` 与 `CaseDebugDraft` 统一强校验与 `load_profile` / `for_each` / `poll_until` / `repeat > 1` 互斥。
     - `engine/http_transport.py` 基于 `httpx.stream()` 实现符合 WHATWG 规范的增量 UTF-8 按行状态机 `_SseFrameDecoder`，100% 复用逐跳 SSRF IP Pinning、跨源剥头与 `max_response_bytes` 字节上限；支持哨兵提前终止（哨兵帧不计入 `event_count`/`concat_text`/`last_event_json`）、`stream_timeout_ms` 超时优雅截断与 401 刷新重连；断言评估与 `source="text", expression="sse_concat"` / 末帧 `json` 提取均基于内存完整流数据，落库 `actual_response["sse"]` 严格截断（前 50 帧、单帧 `<= 2048` 字符、聚合 `<= 16384` 字符）并对内嵌 JSON 字符串帧、聚合文本与 `text` 预览执行全链路敏感脱敏。
     - `AssertionType` 从 33 类平滑扩展至 **38 类**（原有 33 类零改动），新增 `ttfb_lt`、`sse_event_count_gte`、`sse_any_data_contains`、`sse_concat_contains`、`sse_last_jsonpath_eq`；同步打通 `debug_service`（调试封顶 `max_events <= 50`、`stream_timeout_ms <= 15s` 与 `curl -N`）、`pytest_exporter` 独立可运行 ZIP、`ai_repairer`（权重登记 + 锁定 `request.stream_mode`）及 `H3`/`H8` 自动跳过 SSE；在 `target_app` 新增 `include_in_schema=False` 离线演示端点 `/events/stream` 与 `/events/secure-stream`（保持既有 OpenAPI 7 路径 8 操作零回归）。
  3. **阶段 B — GraphQL 零依赖契约解析、声明式执行与 `H20` 卫生规则**:
     - 新增零依赖 `specs/graphql_parser.py`（支持标准 Introspection JSON 与常见 SDL，含 `extend type`/`input`/`enum`/`@deprecated`/循环类型与深度上限防 DoS、明确忽略 Subscription），将每个 Query/Mutation 映射为独立 `ApiEndpoint`（`method="POST"`、`path="<endpoint_path>#<query|mutation>.<field_name>"`），无缝复用唯一约束、`contract_hash` 与字段级 Diff 影响分析（`contract_impact.py` 扩展扫描 `request.graphql.variables`）。
     - 新增 `POST /api/v1/projects/{pid}/graphql/{import,import-text,import-url,diff,diff-text}` 五个契约入口（`import-url` 走逐跳 SSRF IP Pinning 与体积上限）；`RequestSpec` 新增声明式 `graphql: {query, variables, operation_name}`（强制 `POST` 且与其它 4 种请求体互斥），运行期支持模板变量渲染并复用 `POST` + JSON 执行底座（`_build_target_url` 自动剥离 `#fragment` 防误填），`portable_yaml` 与 `pytest_exporter` 对敏感 `graphql.variables` 强制脱敏。
     - 卫生管线 `HYGIENE_RULES` 正式扩展至 **20 条**（原有 `H1~H19` 顺序与行为严格不变），在 `post` 阶段末尾（`order=95`）登记 **`H20_graphql_errors_guard`**（GraphQL 正向用例自动补齐 `jsonpath_exists($.errors, false)`，负向/边界/安全允许 HTTP 200 用例缺失 `$.errors` 校验时发出告警）；`sanitizer.py` 同步放行 `jsonpath_exists(..., false)` 与 GraphQL 标准 `$.errors` 路径防误清洗，`mock_llm.py` 支持离线生成 4 策略 GraphQL 用例；在 `target_app` 新增 `include_in_schema=False` 的 `/graphql` 演示端点，并同步完成前端 GraphQL 导入/Diff Tab、请求编辑、`SseTimelineViewer`（调试台 + 运行报告抽屉）与 `sessionStorage` 脱敏。

## ADR-045: Phase 31 核心千行巨石文件二次绞杀者拆包（零迁移 / 零新依赖）
- **状态**: Accepted（2026-12-28）
- **背景**: 经过多轮功能演进，`services/ai_job_service.py`、`engine/case_runner.py` 与 `services/pytest_exporter.py` 再次膨胀为千行级巨石，测试补丁、局部维护与静态审查成本持续上升；需要在零契约破坏前提下完成第三批低风险绞杀者拆包并建立防回潮门禁。
- **决策**:
  1. **零 DB 迁移、零新增第三方依赖、零外部符号破坏**: 数据库维持纯 Alembic 单轨既有版本不引入本轮变更；所有拆分模块采用扁平绝对导入（严禁相对导入），保留原文件为薄 Facade 并重导出全部既有公开/私有符号。
  2. **三大巨石按职责边界拆包**:
     - `services/ai_job_service.py` 拆为 `services/ai_jobs/{__init__,exceptions,locks,lifecycle,submitters,executors}.py`（原门面瘦身至约 111 行）；
     - `engine/case_runner.py` 抽离 `engine/case_helpers.py`（响应/断言/脱敏辅助）与 `engine/case_loops.py`（DDT/`for_each`/`repeat`/`poll_until` 循环编排，主文件约 736 行）；
     - `services/pytest_exporter.py` 拆为 `services/pytest_export/{__init__,templates,sanitizer,packager}.py`（原文件保持薄门面，内嵌模板经 `ast.parse` 静态校验）。
  3. **契约回归与防回潮行数门禁**: 新增 `tests/test_phase31_strangler_contracts.py`，校验门面导出对象身份（`is`）、引擎模块零相对导入、内嵌模板源码合法，并设置行数预算硬门禁：`ai_job_service.py < 250`、`case_runner.py < 800`、`pytest_exporter.py < 120`，防止巨石回潮。

## ADR-046: Phase 32 协议边界扩展——原生 WebSocket 与可选依赖组 `api-pilot[grpc]` Unary 适配器（零迁移）
- **状态**: Accepted（2026-12-28）
- **背景**: REST/SSE/GraphQL 之外，实时协作与内部 RPC 场景需要原生 WebSocket 会话测试能力与轻量 gRPC Unary 适配；同时必须延续「零 `eval/exec`、IP Pinning SSRF、无重型默认依赖」的边界，避免为低频协议绑架全部部署体积。
- **决策**:
  1. **原生 WebSocket 全链路（零 DB 迁移）**: `RequestSpec` 新增 `websocket: WebSocketSpec`（强制 `GET`，与 4 种请求体、`stream_mode`、`poll_until`、`repeat > 1` 严格互斥），支持多步 `send_text`/`send_json`/`recv`/`wait_ms`、子协议、连接/接收超时、`max_messages <= 200`、`max_message_bytes <= 1 MiB`、步骤数 `<= 50` 与消息长度上限。
  2. **WebSocket 传输安全与断言扩展**: `engine/ws_transport.py` 基于 `websockets 17.4` 同步客户端，复用 `core/sec/ssrf.py` 逐跳 SSRF 校验与建连期 IP Pinning，强制 `proxy=None`、禁止跟随重定向（3xx 握手直接作为拒绝结果返回，不泄露凭据）；新增 4 类 WebSocket 断言（`ws_message_count_gte`、`ws_any_message_contains`、`ws_last_jsonpath_eq`、`ws_close_code_eq`），断言总数由 38 扩展至 **42 类**；同步打通调试、独立导出、自愈高敏字段锁定、`H3`/`H8` 卫生跳过与前端时间线查看器。
  3. **可选依赖组与 Unary 适配器**: 在 `pyproject.toml` 新增可选依赖组 `grpc = ["grpcio>=1.68.0", "grpcio-reflection>=1.68.0", "protobuf>=5.28.0"]`（默认安装不引入）；新增 `specs/grpc_reflection.py` 支持 Proto Descriptor JSON 静态解析与可选 Server Reflection 拉取，明确仅映射 Unary 方法并忽略客户端/服务端/双向流；`engine/grpc_transport.py` 提供 Unary 调用适配器、目标地址 SSRF 校验、元数据脱敏、结构化错误返回与可选依赖缺失时的清晰安装提示（`GRPC_OPTIONAL_DEPENDENCY_MISSING`），不更改 `RequestSpec` 主协议与数据库 Schema。

## ADR-047: Phase 33 无侵入流量录制增强与 MCP 协同闭环（零迁移 / 零新依赖）
- **状态**: Accepted（2026-12-28）
- **背景**: 阶段 27 的回环反向代理仅支持单一 `--target` 且只能产出 HAR，缺少多目标正向代理、录制流量自动串联成用例、进程内 ASGI 旁路录制与一键转 Mock 能力，MCP 也尚不能直接消费录制产物。
- **决策**:
  1. **正向多目标 HTTP 代理与安全边界**: `recorder/proxy.py` 新增 `--mode forward`，监听地址仍强制本机回环，只接受明文 HTTP 绝对请求 URI；目标主机默认仅放行回环，其他主机须显式 `--allow-host`（支持 host / `host:port` / 通配域名 / CIDR），永久封禁云元数据与转发自环；`CONNECT` 方法统一返回 `501`（不生成也不劫持自签 CA 证书，HTTPS 场景引导使用 ASGI 中间件或 TLS 终止反代）；反向代理模式保持原行为。
  2. **跨请求流自动串联**: 新增 `recorder/flow_synthesizer.py`，基于前序 `2xx JSON` 响应识别动态令牌/主键并生成带 `ExtractRule` 与 `depends_on` 的依赖链 `TestCaseSpec` 列表，CLI 通过 `--synthesize-flow [output.json]` 输出；敏感字段复用统一脱敏。
  3. **零依赖轻量 ASGI 录制中间件**: 新增 `recorder/asgi_middleware.py` 的 `ApiPilotRecorderMiddleware`，支持 `sample_rate`、`exclude_paths`、`max_body_bytes`、`har_out` 原子导出与共享 `TrafficRecorderStore`，可直接挂载到 FastAPI/Starlette 应用旁路录制，不依赖内核态或特权容器。
  4. **HAR 一键转契约 Mock 与 MCP 第 9 工具**: 新增 `POST /api/v1/projects/{pid}/import/har-to-mocks`（`201 Created`、`maintainer+`，支持 `multipart/form-data file` 或 JSON `har_text`，非法格式返回 `400`、缺字段 `422`、非法 Content-Type `415`；最多处理 500 条，仅保留 `2xx` 响应，动态路径段归一化为 `{id}`/`{uuid}`，响应头按安全白名单过滤，按 `(method, path_pattern)` 幂等 upsert 并审计）；`api-pilot record` 新增 `--as-mock` 直推该接口；MCP 新增第 9 个工具 `import_recorded_har`（支持 `target="cases"|"mocks"`，统一携带 `preserve_existing_metadata=True` 保护权威 OpenAPI 契约）。

## ADR-048: Phase 34 响应后置管道 `post_vars`（`V017`）、`init-helper` 脚手架与只读代码仓库上下文同步（`V017` / MCP 第 10 工具）
- **状态**: Accepted（2026-12-28）
- **背景**: 企业响应常需在断言前后做解密、二次加工与跨步骤变量传递，仅靠 `pre_vars` 与 `extract` 无法覆盖响应后置加工与基于响应值的条件分支；同时私有签名算法接入门槛高、业务领域上下文手工录入成本高，需要零代码执行风险的一键脚手架与只读仓库扫描同步能力。
- **决策**:
  1. **纯 Alembic 单轨 `V017`（零新增依赖）**: 新增 `0011_v017_case_post_vars.py`（`down_revision="V016"`，前向不可假回滚），向 `test_cases` 新增 `post_vars`（PostgreSQL `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='[]'`），同步在 `0001_v007_baseline.py` 裁剪后置列，保证双库离线 `alembic upgrade head --sql` 零报错且无 `VALUES (NULL`。
  2. **响应后置声明式管道 `post_vars` 与 45 类断言**: `post_vars` 复用 `PreVarStep` 三态步骤（`expr` / `preset` / `helper`）与 `when` 条件白名单（`eq`/`ne`/`empty`/`not_empty`/`contains`/`not_contains`），在响应返回后按序求值；注入只读元变量 `_resp_status`、`_resp_text`、`_resp_headers_json`（禁止步骤名占用保留前缀 `_resp_`），不自动注入环境 `auto_apply` 预设，最多 30 步/40 有效步/5 次 Helper 调用；敏感值全链路脱敏并纳入自愈三阶段锁定字段。新增 3 类变量断言 `var_eq`、`var_contains`、`var_jsonpath_eq`（`target` 采用 `var_name:$.a.b` 格式），断言总数扩展至 **45 类**。
  3. **白名单纯函数扩展至 44 项**: `engine/functions.py` 补齐 `$b64_decode`、`$json_dumps`、`$regex_extract`（ReDoS 安全边界）、`$aes_cbc_decrypt`、`$aes_gcm_decrypt`、`$sm4_cbc_decrypt`、`$hmac_sha256_b64` 共 7 项，白名单总计 **44 项**，全程零 `eval`/`exec`。
  4. **`api-pilot init-helper` 本地 Helper 脚手架**: 新增 CLI 子命令，一键生成 `helper_app.py`（`/health`、`/sign`、`/decrypt`，Bearer Token 恒定时间校验、零硬编码密钥）、`test_helper_app.py`、`helper_hook_config.json` 与 `README.md`，生成后执行 `ast.parse` 语法门禁，支持 `--out`/`--name`/`--port`/`--force`。
  5. **纯静态只读代码仓库同步器与 MCP 第 10 工具**: 新建 `src/api_pilot/context_sync/`（`python_ast_scanner.py` 仅用 `ast.parse`，`generic_scanner.py` 以线性无回溯正则扫描 TS/JS、Java/Spring Boot、Go/Gin；跳过依赖/测试目录，单文件上限 512 KiB、默认最多 500 文件，绝不 `import`/`exec`/`eval` 目标仓库代码），汇总为脱敏且预算裁剪的 `DomainContextSpec`；新增 `api-pilot sync-context`（`--repo`、`--dry-run`、`--out`、`--server`、`--project-id`、`--api-token`，禁用系统代理与重定向并脱敏输出）与 MCP 第 10 个工具 `sync_domain_context`（项目级/端点级幂等同步）。MCP 工具边界收敛为 10 个核心工具，仍严禁暴露删除、服务端文件路径与自动 `apply` 修复。

## ADR-049: v1.1.0 生产可用性深度加固、PEP 517 发行打包与前端双语国际化架构（L2）
- **状态**: Accepted（2026-12-29）
- **背景**: 面向大规模多副本 Kubernetes 生产上线与标杆级开源发布，全面红队审计暴露 6 类核心缺口：① 隔离执行子进程 `stdin` 误传含密码的平台 PG/Redis DSN；② PostgreSQL 连接池缺少连接/语句/空闲事务超时保护，且大库日志清理未分批；③ 单进程 `--workers 1` API 中 27 条 `async def` 路由持有长 DB `Session` 或跨 `await` 未释放事务，API Token 每次鉴权无节流写 `last_used_at`；④ 多副本无 RWX 存储下本地备份 API 发生跨 Pod 404 分裂且仅单台 Worker 清理 `/data/runs`；⑤ K8s `ingress.yaml` 依赖默认禁用的 `configuration-snippet`、`migrate-job` 缺超时与 `NetworkPolicy`；⑥ `pyproject.toml` 缺少标准 PEP 517/621 元数据与显式 `websockets` 依赖，wheel 未内置 Alembic 迁移资产，前端缺少 6 项动态函数提示与国际化框架。
- **决策**:
  1. **零数据库 Schema 变更（保持 `V017`）与最小增量依赖（L2）**: 后端引入 PEP 517 构建后端 `hatchling>=1.27.0`、显式声明直接依赖 `websockets>=14.0`（原由 `uvicorn[standard]` 传递，运行集不变）及开发态 `pytest-cov>=6.0.0`；前端引入 `vue-i18n@^11.5.1`（默认 `zh-CN` 保证既有单测与 E2E 零回归），通过 Vite/Vitest `define.__APP_VERSION__` 注入版本号杜绝 `package.json` 整包信息泄露。
  2. **子进程最小权限隔离与 PG 超时防雪崩**: 新增 `core/sec/redact.py:strip_dsn_credentials` 在传给执行子进程前彻底剥离 PG/Redis 用户名、密码与查询参数；`core/db.py:create_db_engine` 针对 PostgreSQL 注入 `pool_timeout`、`connect_timeout`、TCP Keepalive、`statement_timeout` 与 `idle_in_transaction_session_timeout`（支持 `apply_statement_timeout=False` 豁免 Alembic 迁移与大库备份/恢复；逻辑快照备份先 `SET TRANSACTION` 再 `SET LOCAL` 超时清零并在压缩前即刻释放事务；过期日志清理改为 500 条按主键分批删除）。
  3. **27 条异步路由短连接化与 API Token 写节流**: 新增透明兼容 `app.dependency_overrides` 的 `run_in_db_thread` 与无长连接残留的 `get_current_principal_detached` / `require_superadmin_detached`；12 条高频/提交/取消/测试连通性路由彻底移除 `Depends(get_db)`（关闭 Session 前强制转 Pydantic 防 `DetachedInstanceError`，并严守先 RBAC 后限流与先鉴权后读体防 DoS），其余 15 条路由确保所有 `await` 前 100% 释放事务；API Token `last_used_at` 改为基于全局唯一 `token_hash` 的 60s 内存节流 + 条件原子更新。
  4. **无 RWX 存储防分裂闭环与 `api-pilot backup` CLI**: 新增 `BACKUP_STORAGE_SHARED`（`worker + false` 时 `/api/v1/admin/backups*` 显式返 `503` 防分裂）、每 Worker 独立周期执行 `prune_local_orphan_run_dirs` 清理本机 `/data/runs`、新增第 17 个 CLI 子命令 `api-pilot backup` 与 K8s 独立 RWO PVC 备份模板 `deploy/k8s/backup-cronjob.example.yaml`。
  5. **K8s 生产修补与可安装 Wheel 分发**: 移除 `ingress.yaml` `configuration-snippet` 拆为标准 `/metrics` 隔离 Ingress；补齐 `migrate-job` `activeDeadlineSeconds`、`emptyDir.sizeLimit`、Worker `topologySpreadConstraints`、`HPA` 缩容稳定窗与 `migrate`/`backup` `NetworkPolicy`；`pyproject.toml` 通过 `hatch.build.targets.wheel.force-include` 随包分发 `alembic.ini` 与 `alembic/` 至 `_alembic_assets/`（同时在源码环境保持 `T17-0` Fail-Fast 契约不变），并在 `Dockerfile` Stage 2 与 CI/Release 流水线补齐 Wheel 干净虚拟环境安装冒烟、PG16 全量回归与 SBOM/Provenance 供应链证明。

## ADR-050: v1.1.0 审计加固前向迁移 V018（列宽对齐、唯一/部分唯一索引与 JsonVariant NULL 语义统一）
- **状态**: Accepted（2026-12-30）
- **背景**: v1.1.0 生产审计发现历史 Schema 与协议/运行时存在断层：`audit_logs.resource_id`（64）、`llm_configs.api_key`（500）与 `test_runs.callback_url`（1000）列宽小于上层 Schema 允许值；`case_revisions(case_id, version)`、同项目非空 `test_cases.case_code` 与 `llm_configs` 单默认配置缺少数据库级唯一性兜底；SQLAlchemy JSON 列默认将 Python `None` 序列化为文本 `'null'`，导致可空列无法落真正 SQL `NULL`、非空 JSON 列语义失真，且存量库可能已存在重复版本、重复用例编号、多条默认配置与 `'null'` 脏数据。
- **决策**:
  1. **前向单轨 `V018` 与双库幂等扩列**: 新增 `0012_v018_audit_remediation_hardening.py`（`down_revision="V017"`，前向不可假回滚），将 `audit_logs.resource_id` 扩宽至 `VARCHAR(512)`、`llm_configs.api_key` 扩宽至 `VARCHAR(1024)`、`test_runs.callback_url` 扩宽至 `VARCHAR(2000)`；PostgreSQL 通过 `ALTER TABLE ... ALTER COLUMN ... TYPE` 在线/离线执行，SQLite 因动态类型不强制列宽而跳过 `ALTER COLUMN`，保证双库离线 `--sql` 可执行。索引创建统一经 `_ensure_index` 先探测再建（离线模式直接输出 DDL），索引名与 ORM、`0001_v007_baseline.py` 的 `_POST_V007_INDEXES` 逐字一致。
  2. **唯一与部分唯一索引**: 采用 `Index(..., unique=True)`（禁用 `UniqueConstraint`）建立 `uq_case_revisions_case_id_version`（`case_revisions(case_id, version)`）、`uq_test_cases_project_case_code`（`test_cases(project_id, case_code)`，部分唯一，SQLite/PostgreSQL 均豁免 `case_code = ''`）与 `uq_llm_configs_single_default`（`llm_configs(is_default)`，SQLite `is_default = 1` / PostgreSQL `is_default IS TRUE`）。
  3. **三类脏库在线去重策略**: 在线升级创建唯一索引前先执行幂等去重：① 同项目重复非空 `case_code` 保留一条，其余按 `__dup_{id}` 后缀截断至 64 字符并规避二次碰撞；② `case_revisions` 同 `(case_id, version)` 仅保留最大 `id`；③ `llm_configs` 多条 `is_default` 仅最大 `id` 保持默认，其余置为否；离线模式不执行数据回填，仅输出 DDL。
  4. **`JsonVariant(none_as_null=True)` 全模型启用与脏数据清洗**: `JsonVariant` 统一开启 `none_as_null=True`（PostgreSQL `JSONB` 同步），使 Python `None` 写入真正 SQL `NULL`；`V018` 在线将存量文本 `'null'` 清洗为语义正确的值：非空 dict 列回填 `'{}'`、非空 list 列回填 `'[]'`、可空列（如 `environments.auth_config`）置 SQL `NULL`；`case_storage` 同步在落库/同步前预去重并分配唯一 `case_code`，避免应用层并发写入触发新唯一索引冲突。







