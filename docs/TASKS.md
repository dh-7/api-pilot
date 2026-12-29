# TASKS.md — 0 到 1 原子任务队列

> Agent 必须按编号顺序逐个推进。每完成一个任务，运行 `scripts/verify.ps1` 通过后方可勾选 `[x]` 并更新 `docs/PROGRESS.md`。

- [x] **T00: 项目骨架与验收链路初始化**
  - **Acceptance Criteria**:
    - 目录骨架、`pyproject.toml`、`.env.example`、`AGENTS.md`、`docs/*`、`scripts/verify.ps1` 就绪。
    - `GET /health` 返回 `200` 且包含 `status: "ok"`。
    - `scripts/verify.ps1`（`ruff` + `mypy` + `pytest`）全部绿灯通过。

- [x] **T01: 数据库引擎与 8 张核心 ORM 模型 + 项目/环境/LLM 配置 API**
  - **Scope**: `src/api_pilot/core/db.py`、`src/api_pilot/models/`、`src/api_pilot/schemas/`、`src/api_pilot/api/`
  - **Acceptance Criteria**:
    - 完成 `projects`、`environments`、`llm_configs`、`api_endpoints`、`test_cases`、`test_suites`、`test_runs`、`case_results` 模型与自动建表。
    - 实现 `/api/v1/projects`、`/environments`、`/llm-configs` CRUD；`/llm-configs` 返回结果中 `api_key` 必须脱敏（如 `sk-****1234`）。
    - 新增集成测试覆盖创建项目、环境、LLM 配置与 Key 脱敏校验，`verify.ps1` 通过。

- [x] **T02: 内置靶场服务 `target_app`（含预埋缺陷）**
  - **Scope**: `src/target_app/main.py`
  - **Acceptance Criteria**:
    - 提供 6~8 个电商场景接口：`/auth/register`、`/auth/login`（签发 JWT）、`/products`、`/orders`（POST 创建 / GET 查询）。
    - 故意埋入 2 个典型缺陷：① 创建订单未校验 `quantity <= 0` 或库存不足导致异常；② 查询订单未校验归属用户造成越权漏洞。
    - 可独立导出有效 OpenAPI 3.x Schema，且配有基础单测验证正常流程与预埋缺陷触发，`verify.ps1` 通过。

- [x] **T03: OpenAPI 解析器（`specs/` 层）与接口导入接口**
  - **Scope**: `src/api_pilot/specs/openapi_parser.py`、`POST /api/v1/projects/{pid}/openapi/import`、`GET /endpoints`
  - **Acceptance Criteria**:
    - 能正确解析 OpenAPI 3.x JSON（含嵌套 `$ref` 引用展开、`query`/`path`/`requestBody`/`responses` 提取）。
    - 重复导入同一接口按 `(project_id, method, path)` 执行 upsert 更新而不产生脏重复数据。
    - 用 `target_app` 导出的 OpenAPI JSON 编写解析单测与导入接口集成测试，`verify.ps1` 通过。

- [x] **T04: Pytest 子进程执行引擎与测试集运行接口（无 AI 闭环）**
  - **Scope**: `src/api_pilot/engine/extractor.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/runner_service.py`、`/cases`、`/suites`、`/suites/{sid}/run`、`/runs/{rid}`
  - **Acceptance Criteria**:
    - 支持 `{{var_name}}` 变量替换、`{{$random_*}}` Faker 数据生成、JSONPath 变量提取与 5 种断言。
    - `runner_service` 通过 `asyncio.create_subprocess_exec` 隔离调用 `pytest` 执行 `test_executor.py`，不阻塞 FastAPI 主进程。
    - 使用 `target_app`（可通过本地端口或 ASGI 测试服务）验证“登录提取 token → 创建订单”串联用例跑通并落库 `case_results`，`verify.ps1` 通过。

- [x] **T05: LLM 客户端抽象（Mock + OpenAI 兼容协议）与 AI 用例生成自修复流**
  - **Scope**: `src/api_pilot/core/llm_client.py`、`src/api_pilot/services/ai_generator.py`、`POST /api/v1/endpoints/{eid}/generate-cases`
  - **Acceptance Criteria**:
    - `llm_client` 优先读取请求指定的 `llm_config_id`，其次读取默认 DB 配置，最后回退 `.env`（支持 `LLM_MODE=mock` 与 `openai_compatible`）。
    - 实现“LLM 生成 → `TestCaseSpec` Pydantic 校验 → 报错信息回传自动重试（最多 2 次）”自修复闭环。
    - 编写单测模拟 LLM 首次返回非法 JSON、第二次自修复成功，验证 `LLM_MODE=mock` 全绿，`verify.ps1` 通过。

- [x] **T06: 失败用例 AI 根因诊断接口**
  - **Scope**: `src/api_pilot/services/ai_diagnoser.py`、`POST /api/v1/case-results/{crid}/diagnose`
  - **Acceptance Criteria**:
    - 聚合接口文档定义、实际请求报文、实际响应与断言失败详情生成诊断结果并回写 `case_results.ai_diagnosis`。
    - 支持传入可选 `llm_config_id` 与 `mock` 模式离线测试，`verify.ps1` 通过。

- [x] **T07: 端到端全链路冒烟测试（E2E Smoke Test）与开发收尾**
  - **Scope**: `tests/test_e2e_pipeline.py`
  - **Acceptance Criteria**:
    - 在离线 `LLM_MODE=mock` 下完整串联：`target_app` OpenAPI 导入 → AI 生成用例 → 编排测试集 → 子进程执行 Pytest 命中预期通过与失败用例 → 触发 AI 诊断生成报告。
    - `scripts/verify.ps1` 一键通过且无残留临时垃圾文件。

## Phase 5 全面质量与能力升级（T10 ~ T26）

### Phase A：工程底座加固与架构整理
- [x] **T10: 核心模块拆包去重 + OpenAPI 全量契约解析**
  - **Scope**: `src/api_pilot/specs/schema_utils.py`、`src/api_pilot/core/mock_llm.py`、`src/api_pilot/core/llm_client.py`、`src/api_pilot/specs/openapi_parser.py`、`src/api_pilot/models/endpoint.py`、`src/api_pilot/core/db.py`、`src/api_pilot/schemas/endpoint.py`
  - **Acceptance Criteria**:
    - 抽出统一 `specs/schema_utils.py` 与 `core/mock_llm.py`，消除重复采样与大文件耦合；
    - `openapi_parser` 支持 `cookie_params`、备选 `alt_content_types`、`is_spec_deprecated`、`contract_version` 与 `contract_hash`，自动迁移补列生效，`verify.ps1` 全绿。
- [x] **T11: YAML 原子写入、序列化口径统一与 `case_code` 冲突消歧**
  - **Scope**: `src/api_pilot/services/case_storage.py`、`src/api_pilot/services/portable_yaml.py`、`src/api_pilot/api/cases.py`、`src/api_pilot/services/ai_generator.py`
  - **Acceptance Criteria**:
    - 所有 YAML / DDT 文件采用同目录临时文件 + `os.replace` 原子写入；`hydrate_case_from_yaml` 解析异常输出 `logger.warning`；
    - `update_case` 与预览路径统一走 `dump_request_spec`；同项目 `case_code` 冲突自动递增后缀消歧，`verify.ps1` 全绿。
- [x] **T12: 安全加固（SSRF 逐跳拦截、7 处上传限流、敏感头脱敏）与 Event Loop 安全并发限流**
  - **Scope**: `src/api_pilot/core/security.py`、`src/api_pilot/core/config.py`、`src/api_pilot/services/openapi_service.py`、`src/api_pilot/services/runner_service.py`、`src/api_pilot/engine/test_executor.py`、7 处上传路由、`tests/test_e2e_pipeline.py`、`tests/test_phase_a_hardening.py`
  - **Acceptance Criteria**:
    - URL 拉取与 Webhook 回调支持 SSRF 防护与逐跳重定向校验；7 处同步上传接口统一限制体积（超限 `413`）；
    - 默认开启 `mask_request_headers=True`（严格在 `find_unresolved_placeholders` 之后执行、不脱敏未解析 `{{var}}` 与响应 JSON），按 L3-0 方案 A 同步更新 `test_e2e_pipeline.py` 3 处断言；
    - 并发子进程信号量按运行期 Event Loop 惰性绑定且在获取信号量后才标记 `running`，排队支持取消，`verify.ps1` 全绿。

### Phase B：深层 Schema 解析、全约束 DDT 与可信覆盖率体系
- [x] **T13: 深层递归 Schema 遍历器与全字段约束规划**
  - **Scope**: `src/api_pilot/specs/schema_walker.py`、`src/api_pilot/services/coverage_planner.py`
  - **Acceptance Criteria**:
    - 支持嵌套 Object、多层 Array、`allOf`/`oneOf`/`anyOf`、`additionalProperties`、循环引用保护与完整字段路径；
    - 覆盖全部 JSON Schema 约束并修复 `maxLength > 256` 硬截断 Bug，严格区分契约确定性约束与无约束启发式探测，`verify.ps1` 全绿。
- [x] **T14: Pairwise IPOG 多字段组合与全维度 DDT 矩阵**
  - **Scope**: `src/api_pilot/services/pairwise.py`、`src/api_pilot/services/coverage_planner.py`
  - **Acceptance Criteria**:
    - 纯 Python IPOG 两两正交组合矩阵 + `dependentRequired`/条件 Schema 组合异常；
    - DDT 矩阵补齐 `header`/`cookie`/`form_body`/`multipart_body`/嵌套字段变异，显式约束违背收紧预期状态码且不误伤无约束启发式行，`verify.ps1` 全绿。
- [x] **T15: 可追溯 7 态覆盖率模型、双指标与 Mock 标签对齐**
  - **Scope**: `src/api_pilot/models/test_case.py`、`src/api_pilot/models/test_run.py`、`src/api_pilot/core/db.py`、`src/api_pilot/services/coverage_planner.py`、`src/api_pilot/core/mock_llm.py`、`tests/test_phase_b_deep_coverage.py`
  - **Acceptance Criteria**:
    - 显式 `coverage_points` 贯穿用例、YAML、执行结果；精准呈现 7 种覆盖状态与 `design_coverage_rate`（兼 `coverage_rate`）+ `verified_pass_rate`；
    - 消除单用例宽泛虚高匹配且既有覆盖率测试全绿，`verify.ps1` 全绿。

### Phase C：自动化执行引擎升级
- [x] **T16: 安全白名单动态函数引擎（支持嵌套变量）与 5 源变量提取**
  - **Scope**: `src/api_pilot/engine/functions.py`、`src/api_pilot/engine/extractor.py`、`src/api_pilot/schemas/test_case.py`、`src/api_pilot/engine/test_executor.py`
  - **Acceptance Criteria**:
    - 平衡大括号扫描器支持嵌套函数与变量渲染（零 `eval`/`exec`），完整支持时间/UUID/随机/摘要/HMAC/Base64 白名单函数；
    - 5 源 `ExtractRule`（`json`/`header`/`cookie`/`regex`/`text`）+ `required`/`default`/`sensitive` + 显式 `request.cookies`（保留零跨用例 Cookie 污染），`verify.ps1` 全绿。
- [x] **T17: `skipped` 四态全链路对齐 + Setup Fail-Fast + `depends_on` 依赖跳过**
  - **Scope**: `src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/runner_service.py`、`src/api_pilot/models/test_run.py`、`src/api_pilot/schemas/test_suite.py`、`src/api_pilot/services/report_exporter.py`、`frontend/src/api/types.ts`、`frontend/src/views/RunDetailView.vue`
  - **Acceptance Criteria**:
    - 5 处统计与展示口径全链路对齐 `total == passed + failed + skipped`；
    - Setup 失败触发 Main Fail-Fast 且保证 Teardown 清理；`depends_on` 依赖上游失败/跳过自动标记 `skipped`，`verify.ps1` 全绿。
- [x] **T18: 非幂等保护 Retry（指数退避）、`poll_until` 异步轮询与 `repeat`/`load_profile` 加固**
  - **Scope**: `src/api_pilot/schemas/test_case.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/runner_service.py`、`tests/test_phase_c_engine_upgrade.py`
  - **Acceptance Criteria**:
    - `RetryPolicy` 默认拦截 `POST`/`PATCH` 非幂等自动重试并记录全部 `attempts`；支持指数退避与 `poll_until` 异步轮询；
    - 互斥校验完备、`repeat`/`load_profile` 稳定性修复，`verify.ps1` 全绿。

### Phase D：契约自包含 YAML Bundle v2.0 与 CI/CD 深度加固
- [x] **T19: Bundle v2.0 契约自包含格式与 `contracts.yaml` 目录同步**
  - **Scope**: `src/api_pilot/services/portable_yaml.py`、`src/api_pilot/services/case_storage.py`、`src/api_pilot/services/openapi_service.py`
  - **Acceptance Criteria**:
    - 导出 Bundle v2.0 含完整展开的 `contracts` 与 `contract_key` 关联，并同步项目 `contracts.yaml`；导入 v2.0 自动重建端点关联且 100% 兼容 v1.0 历史 Bundle，`verify.ps1` 全绿。
- [x] **T20: 无库 `run-yaml` / `run-bundle` 契约校验、CLI 统一退出码与 CI/CD 报告加固**
  - **Scope**: `src/api_pilot/cli.py`、`src/api_pilot/services/report_exporter.py`、`docs/CI_CD.md`、`tests/test_phase_d_bundle_v2_cicd.py`
  - **Acceptance Criteria**:
    - `run-yaml` 排除 `contracts.yaml` 并自动注入契约执行 `json_schema` 断言；新增 `run-bundle`、`--var` 与 `--timeout`；统一退出码 `0/1/2/3`；
    - JUnit XML 非法字符过滤与四态规范输出，更新 `docs/CI_CD.md`，`verify.ps1` 全绿。

### Phase E：契约变更影响分析、AI 诊断分级与安全自愈闭环
- [x] **T21: 字段级契约变更影响分析引擎**
  - **Scope**: `src/api_pilot/services/contract_impact.py`、`src/api_pilot/services/openapi_service.py`、`src/api_pilot/schemas/endpoint.py`
  - **Acceptance Criteria**:
    - 识别参数/请求体/响应体/状态码/鉴权字段级 Diff 及 `breaking` 标志，精准定位受影响用例与原因，`verify.ps1` 全绿。
- [x] **T22: 多维证据 AI 根因诊断分级（兼容旧格式降级 + `real_bug` 禁自修护栏）**
  - **Scope**: `src/api_pilot/services/ai_diagnoser.py`、`src/api_pilot/core/mock_llm.py`、`src/api_pilot/models/test_run.py`、`src/api_pilot/schemas/test_suite.py`
  - **Acceptance Criteria**:
    - 聚合契约变更、历史结果与执行轨迹输出 7 类归因枚举；旧无 `category` 输出自动降级为 `indeterminate`；`real_bug` 强制禁止自动修用例，`verify.ps1` 全绿。
- [x] **T23: 受控 AI 增量修复、隔离前置回放回归验证与版本回滚审计**
  - **Scope**: `src/api_pilot/models/case_repair.py`、`src/api_pilot/schemas/repair.py`、`src/api_pilot/services/ai_repairer.py`、`src/api_pilot/api/repairs.py`、`src/api_pilot/core/db.py`、`tests/test_phase_e_impact_and_self_heal.py`
  - **Acceptance Criteria**:
    - 实现 `case_revisions` 与 `case_repair_proposals` 及完整外键级联；支持 Unified Diff、反放宽校验、带前置链路回放的隔离回归验证、DDT 行级边界、审计应用与一键回滚，`verify.ps1` 全绿。

### Phase F：轻量定时回归、趋势/Flaky 分析与前端工作台全量同步
- [x] **T24: 单机轻量定时回归调度器与失败通知**
  - **Scope**: `src/api_pilot/models/schedule.py`、`src/api_pilot/services/cron_utils.py`、`src/api_pilot/services/scheduler_service.py`、`src/api_pilot/api/schedules.py`、`src/api_pilot/main.py`
  - **Acceptance Criteria**:
    - 纯 Python 5 段 Cron 调度、`lifespan` 启停与优雅回收、SQLite 条件更新防重入与 SSRF 安全失败通知，`verify.ps1` 全绿。
- [x] **T25: 历史执行趋势与 Flaky 不稳定用例分析**
  - **Scope**: `src/api_pilot/services/analytics_service.py`、`src/api_pilot/api/runs.py`、`tests/test_phase_f_scheduler_and_analytics.py`
  - **Acceptance Criteria**:
    - 提供趋势聚合与 Flaky 翻转/重试稳定性评分 API 并通过全量单测，`verify.ps1` 全绿。
- [x] **T26: 前端工作台全量同步与全链路验收**
  - **Scope**: `frontend/src/api/*`、`frontend/src/views/*`、`frontend/src/components/*`、`docs/SPEC.md`、`docs/PROGRESS.md`
  - **Acceptance Criteria**:
    - 同步 7 态覆盖率、多源提取/控制原语编辑、7 类诊断与 Patch Diff 审核/回滚、定时回归与趋势/Flaky UI；`scripts/verify.ps1` 前后端全绿。

## Phase 6 轻量单机生产级演进（T27 ~ T32）

- [x] **T27: 多用户认证、项目级 RBAC（Admin/Maintainer/Viewer）、CI API Token 与实名审计日志**
  - **Scope**: `src/api_pilot/models/auth.py`、`src/api_pilot/schemas/auth.py`、`src/api_pilot/services/auth_service.py`、`src/api_pilot/api/auth.py`、`src/api_pilot/api/deps.py`、各业务路由 RBAC 接入
  - **Acceptance Criteria**:
    - 完成 `users`、`project_members`、`api_tokens`、`audit_logs` 模型与自动引导首个超级管理员；
    - 支持 JWT 登录（`/api/v1/auth/login`、`/me`、`/change-password`）、超管用户管理（`/api/v1/users`）、项目成员管理（`/api/v1/projects/{pid}/members`）、项目 API Token 管理（`/api/v1/projects/{pid}/tokens`）与项目审计日志（`/api/v1/projects/{pid}/audit-logs`）；
    - 严格执行 `admin`/`maintainer`/`viewer` 权限边界与非成员隔离，同时保持 `AUTH_ENABLED=false` 下既有测试兼容，`verify.ps1` 全绿。

- [x] **T28: 静态敏感数据加密（Encryption at Rest）、环境变量密钥隔离与速率限制**
  - **Scope**: `src/api_pilot/core/security.py`、`src/api_pilot/models/llm_config.py`、`src/api_pilot/models/project.py`、`src/api_pilot/services/portable_yaml.py`、`src/api_pilot/services/runner_service.py`
  - **Acceptance Criteria**:
    - 实现 `enc:v1:...` 对称认证加密；`llm_configs.api_key` 与 `environments.secret_vars` 数据库静态密文存储、运行期内存解密；
    - `environments.yaml` 不落盘明文 `secret_vars`，测试集运行结束后自动擦除 `runs/{rid}/input.json` 中的敏感凭据；
    - 实现进程内滑动窗口速率限制器（登录与 LLM 接口限流保护），`verify.ps1` 全绿。

- [x] **T29: LLM 指数退避重试、Token 用量账单与每日配额治理**
  - **Scope**: `src/api_pilot/models/llm_usage.py`、`src/api_pilot/core/llm_client.py`、`src/api_pilot/services/ai_generator.py`、`src/api_pilot/services/ai_diagnoser.py`、`src/api_pilot/services/ai_repairer.py`、`src/api_pilot/api/projects.py`
  - **Acceptance Criteria**:
    - `LLMClient` 支持上游调用指数退避重试、Token 统计与 `llm_usage_logs` 自动落库；
    - 支持 `LLM_DAILY_TOKEN_QUOTA` 每日配额门禁（超限返回 `429`）与 `GET /api/v1/projects/{pid}/llm-usage` 统计接口，`verify.ps1` 全绿。

- [x] **T30: 版本化数据库迁移引擎、历史运行产物生命周期清理与 SQLite 在线热备份**
  - **Scope**: `src/api_pilot/core/migrations.py`、`src/api_pilot/core/db.py`、`src/api_pilot/services/maintenance_service.py`、`src/api_pilot/api/admin.py`
  - **Acceptance Criteria**:
    - 实现 `schema_migrations` 版本化迁移追踪与幂等升级（`V001`~`V006`）；
    - 实现 `cleanup_expired_runs`（按保留天数与单 Suite 最大批次数清理 DB 记录及 `runs/{rid}` 目录）；
    - 基于 `sqlite3.Connection.backup()` 实现零停机在线热备份打包（`.tar.gz` 含 SQLite 快照与 `cases/` 目录）与备份轮转，`verify.ps1` 全绿。

- [x] **T31: 可观测性（Request-ID / `/health/ready` / `/metrics`）、子进程优雅停机与前端生产工作台升级**
  - **Scope**: `src/api_pilot/main.py`、`src/api_pilot/services/runner_service.py`、`frontend/src/*`
  - **Acceptance Criteria**:
    - 支持 `X-Request-ID` 响应头、`GET /health/ready` 深度就绪检查、`GET /metrics` Prometheus 指标以及 `lifespan` 退出时的在途子进程优雅回收；
    - 前端新增登录页、用户状态栏、项目成员/API Token/审计日志/LLM 用量及系统运维备份面板，`verify.ps1` 前后端全绿。

- [x] **T32: 生产容器化（多阶段 `Dockerfile` + `docker-compose.yml`）与 GitHub Actions CI 流水线**
  - **Scope**: `Dockerfile`、`.dockerignore`、`docker-compose.yml`、`.env.production.example`、`.github/workflows/ci.yml`、`README.md`、`docs/SPEC.md`
  - **Acceptance Criteria**:
    - 提供多阶段构建 `Dockerfile`（固定 `--workers 1`、非 root 账号、健康检查）、`docker-compose.yml` 数据卷持久化编排与 GitHub Actions CI 工作流；
    - 同步更新 `README.md`、`docs/SPEC.md` 与 `docs/PROGRESS.md`，全套 `scripts/verify.ps1` 验收通过。

## Phase 7 生产级安全红线与长期稳定运维闭环（T33 ~ T38，ADR-019）

- [x] **T33: 执行器与 LLM 探测 SSRF 全链路防护、子进程最小环境与残留明文清理**
  - **Scope**: `src/api_pilot/core/config.py`、`src/api_pilot/core/security.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/api/environments.py`、`src/api_pilot/api/llm_configs.py`、`src/api_pilot/services/runner_service.py`
  - **Acceptance Criteria**:
    - 同步/并发执行器逐跳校验 SSRF 与流式响应上限，支持 `ALLOWED_TARGET_HOSTS` 白名单且云元数据始终硬拦截；
    - 子进程仅继承最小白名单系统变量；`recover_interrupted_runs` 自动擦除遗留 `runs/*/input.json` 明文凭据，`verify.ps1` 全绿。

- [x] **T34: 生产 Fail-Fast 启动门禁、JWT `token_version` 即时吊销、可信代理限流与安全响应头**
  - **Scope**: `src/api_pilot/models/auth.py`、`src/api_pilot/schemas/auth.py`、`src/api_pilot/core/migrations.py`、`src/api_pilot/services/auth_service.py`、`src/api_pilot/api/auth.py`、`src/api_pilot/api/deps.py`、`src/api_pilot/core/security.py`、`src/api_pilot/main.py`
  - **Acceptance Criteria**:
    - `V007` 迁移补齐 `users.token_version`/`must_change_password`；改密、停用与 `/auth/logout` 立即吊销存量 JWT；
    - `APP_ENV=prod` 默认密钥/关闭鉴权/默认密码直接 Fail-Fast；仅信任 `TRUSTED_PROXY_IPS` 解析 `X-Forwarded-For`；安全头与生产隐藏 `/docs` 生效，`verify.ps1` 全绿。

- [x] **T35: `/metrics` 鉴权与低基数路由模板、AES-256-GCM 升级与密钥轮转 CLI**
  - **Scope**: `pyproject.toml`、`src/api_pilot/core/security.py`、`src/api_pilot/core/observability.py`、`src/api_pilot/main.py`、`src/api_pilot/services/maintenance_service.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**:
    - 引入 `cryptography` 升级 `enc:v2:` AES-256-GCM（兼容 `enc:v1:`），支持 `APIPILOT_ENCRYPTION_KEY` 密钥分离与 `api-pilot rotate-key` 单事务轮转；
    - `/metrics` 使用路由模板标签与 DB 统计缓存，在 `AUTH_ENABLED=true` 下强制校验 `METRICS_AUTH_TOKEN` 或超管权限，`verify.ps1` 全绿。

- [x] **T36: 备份完整性校验、一键恢复 CLI 与自动定时运维**
  - **Scope**: `src/api_pilot/services/maintenance_service.py`、`src/api_pilot/services/scheduler_service.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**:
    - `manifest.json` 记录 `db_sha256`；新增 `verify_backup_archive`、`restore_from_backup`（含 `.pre-restore` 回滚点）与 `api-pilot restore-backup` CLI；
    - 支持审计/LLM 日志保留清理与 `AUTO_BACKUP_CRON`/`AUTO_RETENTION_CRON` 自动调度，`verify.ps1` 全绿。

- [x] **T37: 列表可选分页、V007 复合索引与 LLM 错误分类重试/并发配额锁**
  - **Scope**: `src/api_pilot/api/cases.py`、`runs.py`、`endpoints.py`、`suites.py`、`auth.py`、`src/api_pilot/models/*`、`src/api_pilot/core/llm_client.py`
  - **Acceptance Criteria**:
    - 5 个核心列表支持可选 `limit`/`offset` + `X-Total-Count` 与 `hydrate_yaml=false`；创建 3 个复合索引；
    - LLM 客户端对 4xx 永久错误立即失败不重试并修复并发配额竞态，`verify.ps1` 全绿。

- [x] **T38: 前端安全联动、TLS 反代模板、CI 容器冒烟、专项测试与文档验收**
  - **Scope**: `frontend/src/*`、`deploy/*`、`docker-compose.yml`、`.env.production.example`、`.github/workflows/ci.yml`、`tests/test_phase7_production_readiness.py`、`docs/*`
  - **Acceptance Criteria**:
    - 前端支持登出吊销、强制改密提醒条与清理日志提示并新增 Vitest 安全测试；提供 Caddy/Nginx TLS 模板与容器启动冒烟 CI；
    - `tests/test_phase7_production_readiness.py` 全部通过且 `scripts/verify.ps1` 前后端全绿。

## Phase 9 企业级生产系统演进（M0 ~ M6，ADR-021）

- [x] **M0: 基线收口、Git 锚点与子进程管道句柄泄漏修复**
  - **Scope**: `src/api_pilot/services/runner_service.py`、`pyproject.toml`
  - **Acceptance Criteria**: 修复 Windows `ProactorEventLoop` 子进程传输关闭告警并启用 `PytestUnraisableExceptionWarning` 报错门禁，提交基线 Tag `v0.8.0-single-node`。
- [x] **M1: PostgreSQL 16 + Alembic `V008` 与数据库单一事实源（DB SSOT）**
  - **Scope**: `alembic/`、`src/api_pilot/core/db.py`、`src/api_pilot/models/*`、`src/api_pilot/services/case_storage.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**: `JsonVariant` 双方言支持、`V008` 迁移、移除隐式 YAML 覆盖、`ProjectDataFile` 入库与 `import-legacy-cases` CLI 通过验收。
- [x] **M2 & M3: Redis 协同、分布式 Worker 队列、`stdin` 密钥安全注入与流式执行**
  - **Scope**: `src/api_pilot/core/redis_coord.py`、`src/api_pilot/services/worker_service.py`、`src/api_pilot/services/runner_service.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/api/runs.py`
  - **Acceptance Criteria**: 支持 `SKIP LOCKED` 抢占与租约收割、Redis Lua 限流/分布式锁/取消广播、`stdin` 密文注入、NDJSON 流式上报、增量续跑与并发执行通过验收。
- [x] **M4: AI 用例审核门禁、4xx/5xx 反幻觉护栏与 `eval-llm` 黄金评测集**
  - **Scope**: `src/api_pilot/services/ai_generator.py`、`src/api_pilot/services/llm_eval_service.py`、`src/api_pilot/api/cases.py`、`.github/workflows/llm-eval.yml`
  - **Acceptance Criteria**: AI 草稿默认隔离、批量审核与试跑自动通过、4xx/5xx 幻觉断言清洗与 `api-pilot eval-llm` 通过验收。
- [x] **M5 & M6: OIDC SSO、中文增强报告、集群可观测性、容器/K8s、前端升级与全量门禁验收**
  - **Scope**: `src/api_pilot/services/oidc_service.py`、`report_exporter.py`、`maintenance_service.py`、`core/observability.py`、`Dockerfile`、`docker-compose.yml`、`deploy/k8s/*`、`frontend/src/*`、`docs/*`
  - **Acceptance Criteria**: 完成 OIDC/PKCE SSO、历史回归对比与增强中文 HTML 报告、Redis 探活与集群 Prometheus 指标、跨方言逻辑快照备份恢复、K8s 与 PG/Redis CI、Vue 3 工作台同步，最终通过 `scripts/verify.ps1`。

## Phase 10 生成质量收敛、实测探测与双版本差分评测（Q0 ~ Q5，ADR-022）

- [x] **Q0: 修复流式超时偶发失败、流式落库取消竞态与 `api-pilot migrate` 命令**
  - **Scope**: `tests/test_m2_m3_distributed_worker_and_streaming.py`、`src/api_pilot/services/runner_service.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**: 超时流式测试连续 5 次 100% 稳定通过；根治流式落库取消竞态；新增 `api-pilot migrate [--status] [--no-backup]` 并完成本地库升级，`verify.ps1` 全绿。
- [x] **Q1: 补全接口 `description`（`V009`）、基线请求、环境上下文与靶场防泄题双模式**
  - **Scope**: `src/api_pilot/specs/openapi_parser.py`、`models/endpoint.py`、`schemas/endpoint.py`、`core/migrations.py`、`alembic/versions/0003_v009_endpoint_description.py`、`services/openapi_service.py`、`import_service.py`、`portable_yaml.py`、`coverage_planner.py`、`ai_generator.py`、`src/target_app/main.py`
  - **Acceptance Criteria**: `api_endpoints.description` 入库且不参与 `contract_hash`；Prompt 注入描述、基线请求与脱敏环境上下文；`target_app` OpenAPI 无泄题词且支持 `defects_enabled` 双模式，`verify.ps1` 全绿。
- [x] **Q2: 逐条校验局部定向修复与 `test_data` 自动派生同步**
  - **Scope**: `src/api_pilot/schemas/test_case.py`、`api/cases.py`、`services/case_storage.py`、`portable_yaml.py`、`services/ai_generator.py`
  - **Acceptance Criteria**: 单接口生成保留合格用例、仅重修失败条目并输出 `dropped_cases`（串联流保持全有或全无）；`test_data` 自动随 `request` 派生与同步、批量导出省略默认副本并导入自动补回，`verify.ps1` 全绿。
- [x] **Q3: 公共隔离执行底座、自愈沙箱安全加固与生成前实测响应探测**
  - **Scope**: `src/api_pilot/engine/test_executor.py`、`services/isolated_executor.py`、`services/ai_repairer.py`、`services/response_probe.py`、`services/ai_generator.py`、`api/endpoints.py`
  - **Acceptance Criteria**: 探测与自愈验证统一走 `stdin` + 白名单环境变量 + SSRF/密钥隔离；支持只读默认探测与 2xx 实测响应骨架反幻觉清洗，`verify.ps1` 全绿。
- [x] **Q4: 用例卫生检查（H1~H4）与诊断契约未变更护栏**
  - **Scope**: `src/api_pilot/services/case_hygiene.py`、`services/ai_generator.py`、`services/ai_diagnoser.py`
  - **Acceptance Criteria**: 落地 H1~H4 卫生规则并回传 `quality_warnings`；诊断接入接口 `description` 并在契约指纹一致时将误判 `contract_change` 自动修正为 `outdated_case`，`verify.ps1` 全绿。
- [x] **Q5: 双版本差分黄金评测、中文 Markdown 报告、前端联动、专项测试与文档验收**
  - **Scope**: `src/api_pilot/services/llm_eval_service.py`、`src/api_pilot/cli.py`、`frontend/src/*`、`tests/test_phase10_quality_hardening.py`、`docs/*`、`README.md`
  - **Acceptance Criteria**: `eval-llm` 双版本差分口径与 `--report-md` 落地；前端支持环境选择、探测开关与质量告警展示；`test_phase10_quality_hardening.py` 与 `scripts/verify.ps1` 前后端全绿。

## Phase 11 生产级异步 AI 生成引擎、控量提速与模型治理（P0，ADR-023）

- [x] **P11-1: `V010` 数据库迁移、`AiGenerationJob`、`LLMConfig` 调优字段与协同扩展**
  - **Scope**: `src/api_pilot/models/ai_generation_job.py`、`models/llm_config.py`、`schemas/llm_config.py`、`api/llm_configs.py`、`core/migrations.py`、`alembic/versions/0004_v010_async_ai_jobs_and_llm_tuning.py`、`core/config.py`、`core/redis_coord.py`
  - **Acceptance Criteria**: `ai_generation_jobs` 与 `llm_configs` 4 列幂等升级至 `V010`；同步更新 3 处迁移版本测试断言。
- [x] **P11-2: LLM 模型级参数透传、`reasoning_effort` 自动降级与取消配额回滚**
  - **Scope**: `src/api_pilot/core/llm_client.py`
  - **Acceptance Criteria**: 支持模型级 `timeout_seconds`/`reasoning_effort`/`max_tokens`/`temperature` 透传、400/422 原地降级重试及 `CancelledError` 配额清理。
- [x] **P11-3: `fast` 控量提速、`max_cases` 保底裁剪与阶段/取消回调**
  - **Scope**: `src/api_pilot/schemas/test_case.py`、`services/coverage_planner.py`、`services/ai_generator.py`、`core/mock_llm.py`、`api/endpoints.py`
  - **Acceptance Criteria**: 同步端点 100% 向后兼容；`fast` 档位与 `max_cases` 裁剪生效（串联流不断链保护），支持阶段进度回调与取消钩子。
- [x] **P11-4: 持久化异步任务调度服务、REST API 与 Worker/运维集成**
  - **Scope**: `src/api_pilot/schemas/ai_job.py`、`services/ai_job_service.py`、`api/ai_jobs.py`、`api/router.py`、`services/worker_service.py`、`main.py`、`cli.py`、`core/observability.py`、`services/maintenance_service.py`
  - **Acceptance Criteria**: 6 个异步任务端点、双模式并发/取消/租约回收/项目落库锁、Worker 独立 AI 槽位、保留清理与指标全部落地。
- [x] **P11-5: 前端「AI 生成任务中心」、控量选项与模型调优 UI 及全量门禁验收**
  - **Scope**: `frontend/src/*`、`tests/test_phase11_async_ai_jobs.py`、`docs/*`
  - **Acceptance Criteria**: 完成 Pinia 任务中心轮询抽屉、批量生成多选、模型调优表单与专项测试，`scripts/verify.ps1` 前后端全绿。

## Phase 12 生产级 P0 阻断项清零专项（ADR-024）

- [x] **P12-1: 集群调度可靠性、启动迁移锁、优雅停机与 LLM 配额闭环**
  - **Scope**: `src/api_pilot/core/{config,db,migrations,redis_coord,llm_client}.py`、`src/api_pilot/services/{runner_service,worker_service,ai_job_service,isolated_executor,ai_diagnoser}.py`、`src/api_pilot/{main,cli}.py`
  - **Acceptance Criteria**: `recover_interrupted_runs` 仅限 `embedded`、并发启动迁移加 `pg_advisory_lock`、租约回收 CAS 与终态 `worker_id` 校验、Worker 槽位对齐、Redis `RedisError` 容错与异步化、子进程树清理与 `interrupted` 语义、LLM 配额锁 Fail-Closed `503` 与全路径闭环。
- [x] **P12-2: SSRF 建连防护、API Token 回收、凭据全链路脱敏与 OIDC 加固**
  - **Scope**: `src/api_pilot/core/security.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/{auth_service,oidc_service,ai_diagnoser,ai_repairer}.py`、`src/api_pilot/api/auth.py`、`src/api_pilot/schemas/auth.py`
  - **Acceptance Criteria**: 封禁 CGNAT/云元数据/IPv6 嵌入地址、DNS 失败 Fail-Closed 与 `httpcore` IP Pinning；项目 Token 联动成员回收；响应/断言/报错/LLM/跨源重定向全链路脱敏；OIDC 算法白名单/Cookie 防 CSRF/`oidc_code` 一次性交换。
- [x] **P12-3: PostgreSQL 灾备一致性、前端 Fail-Closed 与核心列表服务端分页**
  - **Scope**: `src/api_pilot/services/{maintenance_service,openapi_service}.py`、`src/api_pilot/api/{endpoints,cases}.py`、`src/api_pilot/main.py`、`frontend/src/*`
  - **Acceptance Criteria**: `PGPASSWORD` + 超时、PG 一致性流式快照、自引用两阶段恢复、`cases/` 原子替换；前端 `/auth/status` 异常 Fail-Closed；`CORS` 暴露分页头、SQL 分页下推及 4 大核心视图接入服务端分页。
- [x] **P12-4: 真实 PG16/Redis7 集成测试、K8s/Docker 对齐与全量验收**
  - **Scope**: `Dockerfile`、`docker-compose.yml`、`.env.production.example`、`deploy/k8s/*`、`.github/workflows/ci.yml`、`tests/test_pg_redis_integration.py`、`tests/test_phase12_p0_production_hardening.py`、`frontend/src/__tests__/authSecurity.test.ts`、`docs/*`
  - **Acceptance Criteria**: 修复容器 UID 与 K8s 迁移 Job/PVC 清单；补齐真实 PG16 + Redis7 集成套件与 Phase 12 专项前后端回归测试，通过 `scripts/verify.ps1`。

## Phase 13 生产级 P1 问题清零专项（ADR-025）

- [x] **P13-1: Alembic 离线 `--sql` 账本对齐、时区/会话工厂归一化与异步热路径脱敏解耦（工作包 A）**
  - **Scope**: `alembic/versions/0001~0004`、`src/api_pilot/core/{db,migrations,redis_coord}.py`、`src/api_pilot/services/{maintenance_service,llm_usage_service,scheduler_service,case_storage,portable_yaml,ai_generator,runner_service,ai_job_service,ai_diagnoser,ai_repairer,openapi_service,oidc_service}.py`、`src/api_pilot/api/{webhooks,llm_configs,endpoints,runs,repairs,suites,schedules,ai_jobs,auth,deps}.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**: `alembic upgrade head --sql` 在双库零报错且无 `VALUES (NULL`；`db_utc_datetime` 与 `session_factory_from_db` 全量替换；周期维护具备分钟级分布式槽位锁与 `renew_lock`、200 条分批及孤儿目录清理；磁盘 `fsync`/YAML/Redis 与长 `await` 解除共享 `Session` 阻塞；CLI 支持 `stdin` 传参并识别 `timed_out`/`interrupted`。
- [x] **P13-2: LLM 断路器/Retry-After/Loop 池化与只读可观测闭环（工作包 B）**
  - **Scope**: `src/api_pilot/core/{config,llm_client,observability,migrations}.py`、`src/api_pilot/services/ai_generator.py`、`src/api_pilot/{main,cli}.py`、`tests/conftest.py`
  - **Acceptance Criteria**: 上线跨请求断路器、Full Jitter + `Retry-After`、自修复 `max_retries_override=1` 与 `WeakKeyDictionary` Event Loop 隔离客户端池及关闭排干；`/metrics` 输出请求耗时 Histogram 与精确 `gauge`/`counter`；`get_migration_status` 完全只读；`/health/ready` 在 `prod` 脱敏异常/路径并在 `worker` 模式输出 `online_workers`；Worker 日志与 API 统一 JSON 化。
- [x] **P13-3: 纵深防 DoS、认证收敛与生产安全响应头加固（工作包 C）**
  - **Scope**: `src/api_pilot/core/security.py`、`src/api_pilot/engine/{extractor,test_executor}.py`、`src/api_pilot/services/auth_service.py`、`src/api_pilot/schemas/auth.py`、`src/api_pilot/api/{deps,auth,llm_configs,runs}.py`、`src/api_pilot/main.py`、`src/api_pilot/specs/openapi_parser.py`
  - **Acceptance Criteria**: `_BoundedSafeLoader` 阻断 YAML 别名炸弹；`extractor` 拦截嵌套量词与 1MiB 膨胀；执行器隔离非法 Base64、`load_profile`×DDT 放大与 >512 KiB 落库；认证实现三层登录限流、哑哈希防枚举、`must_change_password` 拦截、强密码复杂度与 JWT/ProjectToken 隔离、IPv4-mapped 可信代理；下发全局 CSP/HSTS/`no-store`、隔离沙箱报告与严格生产密钥校验。
- [x] **P13-4: 前端 401 互斥防风暴、全局错误边界与 48 条 Vitest 扩容（工作包 D）**
  - **Scope**: `frontend/vitest.config.ts`、`frontend/src/{api/client,router/index,main,App}.ts`、`frontend/src/stores/{auth,app,project}.ts`、`frontend/src/composables/useGlobalErrorBoundary.ts`、`frontend/src/components/layout/AppShell.vue`、`frontend/src/__tests__/*`
  - **Acceptance Criteria**: 落地 401 互斥锁、`clearLocalSession()`、`useGlobalErrorBoundary`、Node 安全的 `localStorage` 守卫与 `createAppRouter` 工厂；测试扩容至 6 文件 48 条并通过 `npm run lint`、`npm run test`、`npm run build`。
- [x] **P13-5: 只读容器、Worker 心跳探针、K8s/CI 供应链安全、0.2.0 版本对齐与全量验收（工作包 E）**
  - **Scope**: `Dockerfile`、`docker-compose.yml`、`.env.production.example`、`deploy/*`、`.github/workflows/{ci,release}.yml`、`pyproject.toml`、`uv.lock`、`frontend/package*.json`、`src/api_pilot/{__init__,services/worker_service,services/runner_service,cli,core/config}.py`、`tests/test_phase13_{p1_hardening,fault_injection_and_perf}.py`、`docs/*`
  - **Acceptance Criteria**: `pytest` 子进程禁用 `no:cacheprovider`、新增 `worker-health` 心跳文件探测、K8s `ServiceAccount`/`PDB`/`NetworkPolicy`/`ServiceMonitor`、Trivy/CI/Release 门禁及 `0.2.0` 对齐；补齐 Phase 13 专项/故障注入/性能基准测试并通过 `scripts/verify.ps1`。

## Phase 14 标准 REST/HTTP+JSON 接口测试完备性与契约 Mock 网关（ADR-026）

- [x] **P14-1: `V011` 数据库双轨迁移、模型/Schema 扩展、时区 Cron 与 Portable YAML 同步**
  - **Scope**: `src/api_pilot/models/{project,test_case,schedule,mock_stub,__init__}.py`、`src/api_pilot/core/migrations.py`、`alembic/versions/0005_v011_rest_completeness_and_mock_stubs.py`、`src/api_pilot/schemas/{environment,test_suite,schedule}.py`、`src/api_pilot/api/{environments,suites,schedules}.py`、`src/api_pilot/services/{cron_utils,scheduler_service,case_storage,portable_yaml}.py`
  - **Acceptance Criteria**: SQLite/PostgreSQL 双轨升级至 `V011` 且 `--sql` 离线正常；`auth_config` 禁明文密钥；`setup_suite_id` 链深校验防成环；IANA 时区 + DST 校准生效；便携式 YAML v2 往返同步新增字段。
- [x] **P14-2: 32 类响应断言、多模式/二进制提取与安全 AST `$calc` / 协议函数扩展**
  - **Scope**: `src/api_pilot/engine/{functions,extractor}.py`、`src/api_pilot/schemas/test_case.py`
  - **Acceptance Criteria**: 新增 11 类结构/列表/类型/正则/二进制断言；支持 `match_mode`（`first|all|count|last`）与 `source="binary"` 提取；上线 `$url_encode`/`$url_decode`/`$hmac_sha1`/`$hmac_sha512`/`$canonical_query`/`$aes_gcm_encrypt` 与纯 AST `$calc`。
- [x] **P14-3: 流控执行引擎升级（401 单飞刷新、`@service`、Cookie、`skip_if`、`for_each`）与全入口闭环**
  - **Scope**: `src/api_pilot/engine/test_executor.py`、`src/api_pilot/core/security.py`、`src/api_pilot/services/{runner_service,isolated_executor,ai_repairer,response_probe,case_storage}.py`、`src/api_pilot/api/{cases,runs}.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**: OAuth2/http_login 自动鉴权及单飞 401 刷新与安全豁免、同字段多文件上传、`persist_cookies`、`skip_if`、`for_each` 单条目流式不变量、`rerun-incomplete` 与 CLI 全入口闭环；SSRF Fail-Closed 与双栈多 IP 回退通过校验。
- [x] **P14-4: HAR 1.2 导入、多文件 OpenAPI ZIP `$ref` 合并与项目契约 Mock 网关**
  - **Scope**: `src/api_pilot/specs/{har_parser,openapi_parser,__init__}.py`、`src/api_pilot/schemas/{endpoint,mock_stub,__init__}.py`、`src/api_pilot/services/{import_service,openapi_service,mock_service,__init__}.py`、`src/api_pilot/api/{endpoints,mocks,router}.py`、`src/api_pilot/main.py`
  - **Acceptance Criteria**: HAR 静态资源/伪头过滤导入生成断言；ZIP 跨文件相对 `$ref` 解析与流式 Zip Bomb/遍历阻断；`/mock/{pid}/...` 短事务原子计数、契约回退、零密钥泄露与 `sandbox` CSP 隔离生效。
- [x] **P14-5: AI 护栏对齐、Redis Ephemeral 容错、OIDC 缓存与生产运维加固**
  - **Scope**: `src/api_pilot/services/{ai_generator,ai_repairer,oidc_service}.py`、`src/api_pilot/core/redis_coord.py`、`docker-compose.yml`、`deploy/k8s/networkpolicy.yaml`
  - **Acceptance Criteria**: AI 生成/修复对齐 32 类断言强度护栏；Redis `ephemeral` 读写故障平滑回退内存；OIDC Discovery/JWKS 支持 300s 缓存与未知 `kid` 强制刷新；Compose API `--workers 1`、Worker NetPol 补齐双栈 `ipBlock` 屏蔽。
- [x] **P14-6: 前端表单/视图全量同步、Phase 14 专项前后端测试与全量验收交付**
  - **Scope**: `frontend/src/api/{types,mocks,endpoints}.ts`、`frontend/src/utils/{format,templateVars,caseFormHelpers}.ts`、`frontend/src/components/{cases/CaseFormDrawer,suites/SuiteCaseSorter}.vue`、`frontend/src/views/{Environments,Suites,Endpoints,QualityOps}View.vue`、`frontend/src/__tests__/phase14Helpers.test.ts`、`tests/test_phase14_rest_completeness.py`、`docs/*`
  - **Acceptance Criteria**: 修复非 JSON 提取保存丢失与字符串数字误转；前端支持 HAR/ZIP 导入、Mock 桩管理、环境/套件/时区/流控表单配置；新增前后端专项测试并通过唯一门禁 `scripts/verify.ps1`。

## Phase 15 极致测试 UX 工作台与 Phase 15.1 审计收口（ADR-027）

- [x] **P15-1: 交互式单用例调试与环境鉴权自检引擎 + 模块树/克隆接口**
  - **Scope**: `src/api_pilot/services/{debug_service,isolated_executor}.py`、`src/api_pilot/api/{cases,environments}.py`、`src/api_pilot/engine/test_executor.py`
  - **Acceptance Criteria**: 零 DB Schema 变更（保持 `V011`）；支持 `POST /projects/{pid}/cases/debug`、`POST /projects/{pid}/environments/test-auth`、`POST /cases/{cid}/clone`、`GET /projects/{pid}/cases/modules` 与 `module` 精确过滤，全程子进程隔离、`stdin` 传密文与 4 重脱敏预览。
- [x] **P15-2: 前端一体化调试工作台、可视化编辑器与 Phase 15.1 审计收口**
  - **Scope**: `frontend/src/{stores/project,components/layout/AppShell,components/cases/*,components/environments/AuthConfigEditor,components/common/{JsonTreePicker,TemplateInsertPopover},views/{Cases,Endpoints,Environments,QualityOps}View}.*`、`tests/test_phase15_ux_workbench.py`、`frontend/src/__tests__/phase15UxHelpers.test.ts`
  - **Acceptance Criteria**: 顶栏环境切换与变量速览、双栏响应树点选提取/断言、YAML 双向同步脏检查、`978px` 窄屏响应式与操作列吸边修复；通过 `scripts/verify.ps1`（`pytest` 198 passed, 2 skipped；`vitest` 61 passed）。

## Phase 16 生产收口、实战验证、留存补强与 AI 护城河深化（四阶段路线）

- [x] **P16-1: 阶段一 — 基线收口、全量拉取止血与 `ids`/`module_prefix` 查询契约**
  - **Scope**: `src/api_pilot/{schemas/test_case,api/cases}.py`、`frontend/src/api/cases.ts`、`frontend/src/components/suites/SuiteCaseSorter.vue`、`frontend/src/views/{Suites,ProjectOverview,QualityOps,Runs,Cases}View.vue`、`frontend/src/components/cases/CaseFormDrawer.vue`、`tests/test_phase15_ux_workbench.py`、`frontend/src/__tests__/phase15UxHelpers.test.ts`、`docs/SPEC.md`
  - **Acceptance Criteria**: 完成存量基线原子 Commit；后端支持 `ids`（去重上限 200、`INT4` 校验）、`module_prefix`（双库 `escape="\\"`）与 `module` 归一化（`<= 100`）；前端消除 `SuitesView`/`ProjectOverviewView` 无分页全量拉取，其余下拉补 `limit: 500` 安全上限；`scripts/verify.ps1` 与 Alembic 双库离线 SQL 校验全绿并推送 `main`。
- [x] **P16-2: 阶段二 — 真实外部业务项目实战验证（Dogfooding，5 工作日）**
  - **Scope**: `docs/archive/DOGFOODING_REPORT.md`
  - **Acceptance Criteria**: 在 3 类靶标（标准 REST / 残缺文档 HAR / 故障注入变更）与真实 LLM 下完成端到端闭环，记录 7 项量化指标与 Top 5 摩擦点，阻断级 P0 Bug 清零。
- [x] **P16-3: 阶段 3A — IM 通知卡片、多级模块树、新手引导、全通道 SSRF 提示与 Playwright 安全网**
  - **Scope**: `src/api_pilot/{core/security,core/config,services/notification_service,services/runner_service,services/worker_service,api/schedules,schemas/schedule}.py`、`frontend/src/{utils/moduleTree,utils/ssrfHint,api/client,api/schedules,views/CasesView,views/ProjectOverviewView,views/QualityOpsView,views/RunDetailView,components/cases/ResponseInspector,components/environments/AuthConfigEditor}.*`、`scripts/e2e_server_runner.py`、`frontend/e2e/smoke.spec.ts`、`.github/workflows/ci.yml`
  - **Acceptance Criteria**: 零 DB 变更支持飞书/钉钉/企微卡片（流式 64 KiB 上限、业务错误码校验、`test-notify` 10次/分防 IDOR）；`NTree` 多级目录树；双通道幂等 SSRF 中文排障提示；4 条跨平台 Playwright 冒烟用例接入 CI。
- [x] **P16-4: 阶段 3B — 在 Playwright 绿灯保护下拆解 `CaseFormDrawer.vue` 并视觉降噪**
  - **Scope**: `frontend/src/components/cases/{CaseFormDrawer,CaseElementsTab,CaseRequestExtractTab,CaseAssertionsDdtTab,CaseDebugContextBar}.vue`
  - **Acceptance Criteria**: `CaseFormDrawer.vue` 缩减至 `< 550` 行、SSOT 归属清晰、无本地副本竞态；默认主焦点切至「请求与提取」，次级文案折叠；Playwright 与 `verify.ps1` 全绿。
- [x] **P16-5: 阶段四 — `eval-llm` 多场景扩容、Prompt 量化调优与后端巨型文件绞杀者拆包**
  - **Scope**: `src/api_pilot/services/{llm_eval_service,eval_scenarios/*,coverage_planner,coverage/*}.py`、`src/api_pilot/engine/{test_executor,load_runner,http_transport,env_auth}.py`、`src/api_pilot/core/mock_llm.py`、`src/api_pilot/cli.py`
  - **Acceptance Criteria**: `eval-llm` 支持多场景与量化门槛对比；后端拆包保障 `monkeypatch` 工厂注入、只读容器 `PYTHONDONTWRITEBYTECODE` + `-B` 与双入口测试全绿。

## Phase 17 生产性能、可观测与安全收敛（`V012`，ADR-031）

- [x] **T17-0: 纯 Alembic 单轨收敛与迁移测试去硬编码**
  - **Scope**: `src/api_pilot/core/migrations.py`、`tests/test_*migration*.py` 等 6 个迁移测试
  - **Acceptance Criteria**: `V008+` 收敛为纯 Alembic 单轨（`upgrade_fn=None`），缺失 `alembic.ini` 时 Fail-Fast，双库离线 `alembic upgrade head --sql` 零 `VALUES (NULL`。

- [x] **T17-1: 流式字节偏移增量读与 Run 详情服务端分页**
  - **Scope**: `alembic/versions/0006_v012_prod_perf_and_mock_tokens.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/runner/stream_reader.py`、`src/api_pilot/api/runs.py`、`frontend/src/{api/runs,composables/useRunPolling,views/RunDetailView}.*`
  - **Acceptance Criteria**: 执行器长驻 append 流、`stream_reader` 按 `"rb"` 字节偏移增量读并拆离 `stream_byte_offset`/`ingested_count`；`V012` 补 `ix_case_results_run_status_id`；`runs` API 支持 `?include_results=false`、`GET /runs/{rid}/case-results` 与 RBAC 保护的单条详情查询。

- [x] **T17-2: 持久化可轮转/吊销项目 Mock Token**
  - **Scope**: `alembic/versions/0006_v012_prod_perf_and_mock_tokens.py`、`src/api_pilot/models/mock_stub.py`、`src/api_pilot/services/mock_service.py`、`src/api_pilot/api/mocks.py`、`src/api_pilot/main.py`、`frontend/src/components/endpoints/EndpointMockDrawer.vue`
  - **Acceptance Criteria**: 上线 `project_mock_tokens` 表、移除 `?mock_token=` Query 明文、60s 节流原子更新 `last_used_at`、`/mocks/token/rotate` 响应头强制 `no-store`。

- [x] **T17-3: 无 DB 依赖 `/metrics` 分域、`prod+worker` 门禁与异步批量诊断 `diagnose_run`**
  - **Scope**: `src/api_pilot/core/observability.py`、`src/api_pilot/main.py`、`deploy/k8s/servicemonitor.example.yaml`、`src/api_pilot/services/ai_job_service.py`、`src/api_pilot/api/runs.py`、`frontend/src/{stores/aiJobs,components/ai/AiGenerationJobsDrawer,views/RunDetailView}.*`、`tests/test_phase17_prod_perf_and_security.py`
  - **Acceptance Criteria**: `/metrics?scope=process|cluster|all` 解除无条件 `Depends(get_db)`；`APP_ENV=prod` + `RUN_DISPATCH_MODE=worker` 禁 SQLite；`diagnose_run` 异步并发受 `Semaphore(3)` 控制、独立 Session、`409` 去重并支持取消保留摘要；专项测试 5/5 通过。

## Phase 18 专业测试人员核心能力增强（`V013`，ADR-032）

- [x] **T18-1: 多角色身份槽位 `auth_profiles` 与前端类型域拆分**
  - **Scope**: `alembic/versions/0007_v013_qa_power_features.py`、`src/api_pilot/engine/env_auth.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/ai_gen/prompts.py`、`frontend/src/api/types/*`、`frontend/src/components/{environments/AuthConfigEditor,cases/CaseRequestExtractTab,cases/CaseFormDrawer}.vue`、`frontend/src/views/EnvironmentsView.vue`、`frontend/src/utils/caseFormCodec.ts`
  - **Acceptance Criteria**: `V013` 新增 `environments.{auth_profiles,data_sources}` 与 `test_cases.{auth_profile,data_checks}`；`_MultiProfileAuthRegistry` 全量接入并向 AI Prompt 注入角色键名；`types.ts` 拆为 8 个无环域模块并保留 barrel 重导出。

- [x] **T18-2: 企业加密/签名函数矩阵与只读 PG/SQLite/Redis 数据校验器**
  - **Scope**: `src/api_pilot/engine/{functions,data_checker,test_executor}.py`、`src/api_pilot/engine/extraction/templates.py`、`src/api_pilot/core/{config,sec/redact}.py`、`frontend/src/api/types/case.ts`
  - **Acceptance Criteria**: 静态 `_FUNCTION_REGISTRY` + 括号/引号平衡 `_split_args`（还原 `\n`/`\r`/`\t` 转义）+ 零私钥回显 + 10 个零新依赖企业函数（AES-CBC/SM3/SM4-CBC/RSA-OAEP/RSA-PSS/RSA-PKCS1/JWT 禁 `none`/canonical_json）；`data_checker.py` 经 `ContextVar` 接入执行器并在磁盘快照中脱敏；PEM 私钥块擦除生效。

- [x] **T18-3: CSV/Excel DDT 导入导出与防注入独立 `pytest + httpx` 代码包导出**
  - **Scope**: `pyproject.toml`、`uv.lock`、`src/api_pilot/services/{tabular_ddt,pytest_exporter}.py`、`src/api_pilot/api/{cases,suites}.py`、`src/api_pilot/cli.py`、`frontend/src/{api/dataFiles,api/suites,views/DataFilesView,views/SuitesView}.*`
  - **Acceptance Criteria**: 引入 `openpyxl>=3.1.5`；CSV UTF-8/BOM/GBK 与 XLSX `read_only=True` 防 Zip Bomb 导入、导出防公式注入；导出 ZIP 采用纯数据驱动 `cases_data.json`、标识符消毒与 `ast.parse` 门禁，`.env.example` 零明文且实测解压运行 `pytest` 通过。

- [x] **T18-4: 用例批量治理、独立多 Tab `QuickDebugView` 与 Pytest 插件裁剪**
  - **Scope**: `src/api_pilot/api/cases.py`、`src/api_pilot/schemas/test_case.py`、`src/api_pilot/services/runner/background.py`、`frontend/src/components/cases/{CaseBatchActionBar,CaseBatchUpdateModal}.vue`、`frontend/src/utils/quickDebugStorage.ts`、`frontend/src/views/{QuickDebugView,CasesView}.vue`、`frontend/src/{router/index,components/layout/AppShell}.*`、`tests/test_phase18_qa_power_features.py`
  - **Acceptance Criteria**: `batch-delete` 行锁清理套件引用、`batch-update` 记录前后 `CaseRevision` 快照；正式 Pytest 子进程补充 `-c os.devnull -o addopts= -p no:cacheprovider -p no:anyio -p no:faker -p no:asyncio`；`QuickDebugView` 上线 `/projects/:pid/debug`；专项测试 7/7 通过。

## Phase 19 Prompt 智能裁剪、巨石绞杀者拆包与死代码清零（ADR-033）

- [x] **T19-1: Prompt 专用 OpenAPI Schema 智能裁剪器**
  - **Scope**: `src/api_pilot/specs/schema_utils.py`、`src/api_pilot/services/{ai_gen/prompts,ai_diagnoser,ai_repairer}.py`
  - **Acceptance Criteria**: `prune_schema_for_prompt` 与 `serialize_bounded_json` 保留 `required`/约束字段、兼容 OpenAPI 布尔 `required: true` 且不篡改原始 Schema/`mock_context`，替换全部 4 处无上限序列化锚点。

- [x] **T19-2: 后端 4 大与前端 2 大巨石文件绞杀者拆包**
  - **Scope**: `src/api_pilot/core/{security.py,sec/*}`、`src/api_pilot/engine/{extractor.py,extraction/*}`、`src/api_pilot/services/{ai_generator.py,ai_gen/*}`、`src/api_pilot/services/{runner_service.py,runner/*}`、`frontend/src/views/{EndpointsView,CasesView}.vue`、`frontend/src/components/endpoints/Endpoint{Import,Diff,Generate}Modal.vue`、`frontend/src/components/cases/{CaseModuleTreeSidebar,CaseDetailAndSuiteModals}.vue`
  - **Acceptance Criteria**: 保留完整 Facade 重导出与 `monkeypatch` 穿透（`security.py` 137 行、`extractor.py` 67 行、`ai_generator.py` 85 行、`runner_service.py` 528 行、`EndpointsView.vue` 541 行、`CasesView.vue` 948 行），前端消除 `vue/no-mutating-props`。

- [x] **T19-3: 死代码清零、专项测试、文档对齐与全量终验**
  - **Scope**: `src/api_pilot/{services/case_storage,services/__init__,api/cases,services/ai_repairer,services/portable_yaml,services/coverage/evaluator}.py`、`frontend/src/{api/cases,composables/useCaseFormSupport,views/CasesView,views/ProjectOverviewView,components/suites/SuiteCaseSorter}.*`、`tests/test_phase19_pruner_strangler_and_cleanup.py`、`frontend/src/__tests__/phase18QaPower.test.ts`、`frontend/e2e/smoke.spec.ts`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`、`README.md`
  - **Acceptance Criteria**: 全量迁移并移除 `SlidingWindowRateLimiter`/`rate_limiter` 与 `hydrate_case_from_yaml`；双库离线 SQL（SQLite/PG 均含 `V012`/`V013`、`NULL_ROWS=0`）与 `scripts/verify.ps1` 全绿（`ruff` 0、`mypy` 139 文件 0、`pytest` `224 passed, 2 skipped`、`eslint` 0、`vitest` 11 文件 `71 passed`、`vue-tsc && vite build` `9.08s`）。

## Phase 20 Mealie 实测 6 项 AI 生成短板专项加固（ADR-034）

- [x] **T20-1: 三态鉴权姿态判定与 H9 公开接口鉴权改写**
  - **Scope**: `src/api_pilot/services/ai_gen/{auth_posture,prompts,single_endpoint,flow}.py`、`src/api_pilot/services/case_hygiene.py`
  - **Acceptance Criteria**: 新增 `auth_posture.py`（`.as_string().is_not(None)` 方言无关探测 + `protected|public|unknown` 三态）；H9 改写公开接口缺失/无效凭据 401/403 用例并同步剥离残留错误体 JSONPath 断言。

- [x] **T20-2: H7 单接口 `setup` 降级、预算生产者闭包与批内 `depends_on` 重映射**
  - **Scope**: `src/api_pilot/services/{case_hygiene,case_storage}.py`、`src/api_pilot/services/ai_gen/sanitizer.py`
  - **Acceptance Criteria**: `mode="single"` 禁止 `phase="setup"` 并自动补局部 `depends_on` 与重排；预算裁剪维护生产者-消费者依赖闭包；`prepare_cases_yaml_batch` 两遍重映射批内撞码引用。

- [x] **T20-3: H8 性能断言 `load_profile` 补齐与安全剥离**
  - **Scope**: `src/api_pilot/services/{coverage_planner,case_hygiene}.py`
  - **Acceptance Criteria**: 缺失 `load_profile` 且满足非冲突条件时补请求级/默认压测档位，否则剥离负载断言并保底 `status_code`。

- [x] **T20-4: 错误体接地清洗增强与包裹结构潜伏缺陷修复**
  - **Scope**: `src/api_pilot/specs/schema_utils.py`、`src/api_pilot/services/ai_gen/sanitizer.py`、`src/api_pilot/services/case_hygiene.py`
  - **Acceptance Criteria**: 新增共享 `extract_error_response_schema` 兼容包裹结构与扁平结构；覆盖全部 16 类 body JSONPath 断言、保留 `jsonpath_exists False`、处理混合期望码；H4 弱断言告警对真实包裹结构生效。

- [x] **T20-5: 新增 `jsonpath_in` 断言类型（33 类）与 H10 候选列表改写**
  - **Scope**: `src/api_pilot/schemas/test_case.py`、`src/api_pilot/engine/extraction/assertions.py`、`src/api_pilot/services/{pytest_exporter,ai_repairer,response_probe,case_hygiene}.py`、`frontend/src/{api/types/common,utils/format,utils/caseFormHelpers,utils/caseFormCodec}.ts`、`frontend/src/__tests__/{caseFormCodec,phase14Helpers}.test.ts`
  - **Acceptance Criteria**: 前后端与导出包全量支持 `jsonpath_in`（区分 bool 与 int、非空列表校验）；H10 基于 Schema 类型与探测骨架将标量候选列表 `jsonpath_eq` 转为 `jsonpath_in`。

- [x] **T20-6: 巨型 Schema 智能压缩、合法基线与隐式预算**
  - **Scope**: `src/api_pilot/core/config.py`、`src/api_pilot/specs/schema_utils.py`、`src/api_pilot/services/coverage/point_planner.py`、`src/api_pilot/services/ai_gen/{prompts,single_endpoint,flow}.py`、`src/api_pilot/services/ai_generator.py`
  - **Acceptance Criteria**: `prune_schema_for_prompt` 支持 `aggressive`/`compact`/`drop_read_only` 与 `$sameAs` 折叠；基线序列化保证合法 JSON；巨型接口启用紧凑摘要、隐式 LLM 预算与 `G1_giant_schema_compaction` 告警。

- [x] **T20-7: 专项测试、文档同步与全量验收门禁**
  - **Scope**: `tests/test_phase20_generation_hygiene_hardening.py`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`
  - **Acceptance Criteria**: 专项测试覆盖全部 6 项短板与潜伏缺陷回归；`scripts/verify.ps1` 退出码 `0`。

## Phase 21 Vikunja 实测 3 项新暴露短板加固（ADR-035）

- [x] **T21-1: 环境鉴权头统一解析、DDT/合成/探测继承与 `SEC_DDT` 置空修正**
  - **Scope**: `src/api_pilot/services/ai_gen/{auth_posture,single_endpoint,flow,prompts}.py`、`src/api_pilot/services/{coverage_planner,response_probe}.py`
  - **Acceptance Criteria**: 新增 `resolve_env_managed_auth_headers`/`resolve_primary_auth_header`/`strip_managed_auth_placeholders`；DDT 与合成用例在环境托管鉴权时不再硬编码 `{{auth_token}}`，`SEC_DDT` 缺失凭据行显式置空安全头且不误清业务头，`response_probe` 不因缺 `auth_token` 误跳过，`default_headers` 键名透传至 Prompt（不泄值）。

- [x] **T21-2: 卫生规则 H11（重放对齐）/ H12（冗余鉴权清洗）/ H13（无体保护）与 H3/H8 协同**
  - **Scope**: `src/api_pilot/services/case_hygiene.py`
  - **Acceptance Criteria**: H11 展开标量/单元素/候选集、对齐 `request.repeat`、处理互斥冲突并与 H8 正确协同；H12 移除冗余占位符并固化非 `Basic` 拼接篡改头（保护 `auth_profile` 与 `extracted_vars`）；H13 与 H3 保护 `HEAD`/`204`/`205`/`304` 且不误伤期望纯 `200` 的条件请求用例。

- [x] **T21-3: `repeat_consistent_jsonpath` 与 `IDEM_REPLAY` 的 `304` 兼容**
  - **Scope**: `src/api_pilot/engine/extraction/assertions.py`、`src/api_pilot/services/coverage_planner.py`
  - **Acceptance Criteria**: 非 `strict` 模式认可 `{304, 400, 409, 422}`（`strict` 与 5xx 仍拒绝）；`PUT`/`PATCH` 的 `IDEM_REPLAY` 纳入 `304`；`PW_DDT` 对 `HEAD`/`204`/`205` 不追加 `json_schema`。

- [x] **T21-4: 专项测试、离线路演、文档同步与全量验收门禁**
  - **Scope**: `tests/test_phase21_repeat_auth_nobody_hardening.py`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`
  - **Acceptance Criteria**: 专项测试与强关联回归全绿；Vikunja `eval.db` 只读离线路演确认修复率；`scripts/verify.ps1` 退出码 `0`。

## Phase 22 Grocy 实测 4 项 ApiPilot 自身缺陷修复（ADR-036）

- [x] **T22-1: `jsonpath_exists` / `header_exists` 空值语义四端对齐与 H14**
  - **Scope**: `src/api_pilot/engine/extraction/assertions.py`、`src/api_pilot/services/pytest_exporter.py`、`src/api_pilot/schemas/test_case.py`、`src/api_pilot/services/case_hygiene.py`
  - **Acceptance Criteria**: `_parse_exists_expected` 统一解析 `""`/`None`/`"true"`/`"false"`，H14 自动规范非布尔 `expected` 且跳过 DDT 模板。

- [x] **T22-2: 路径参数非空枚举采样、`available_vars` 优先绑定与多参数路径安全替换**
  - **Scope**: `src/api_pilot/specs/schema_utils.py`、`src/api_pilot/services/coverage/point_planner.py`、`src/api_pilot/services/coverage_planner.py`、`src/api_pilot/services/ai_gen/{single_endpoint,prompts}.py`
  - **Acceptance Criteria**: 跳过空枚举首项、透传 `available_vars`、变异多参数路径不产出 `//` 或裸 `{param}`；Prompt 补充多态路径与 `$` 前缀约束。

- [x] **T22-3: H15 `body_not_contains` 响应字段冲突豁免与 H16 模板函数 `$` 前缀修复**
  - **Scope**: `src/api_pilot/engine/functions.py`、`src/api_pilot/services/case_hygiene.py`
  - **Acceptance Criteria**: H15 仅在预期允许 2xx 时豁免合法字段冲突；H16 自动补齐白名单函数 `$` 前缀并对未知函数告警，不误伤无括号变量名。

- [x] **T22-4: 专项测试、Grocy `eval.db` 离线路演、文档同步与全量验收门禁**
  - **Scope**: `tests/test_phase22_exists_path_leak_template_hardening.py`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`
  - **Acceptance Criteria**: 专项测试与 Grocy 离线路演全绿；`scripts/verify.ps1` 退出码 `0`。

## Phase 23 多角色自动推断、高危写操作防护与套件容错隔离（V014，ADR-037）

- [x] **T23-1: 命名 `auth_profile` 自动推断、显式透传、DDT/探测绑定与 401 刷新联动**
  - **Scope**: `src/api_pilot/services/ai_gen/{auth_posture,single_endpoint,flow,prompts}.py`、`src/api_pilot/services/{coverage_planner,response_probe,case_hygiene,ai_job_service}.py`、`src/api_pilot/schemas/{test_case,ai_job}.py`、`src/api_pilot/api/{endpoints,ai_jobs}.py`、`src/api_pilot/engine/{env_auth,test_executor}.py`、`frontend/src/api/types/ai.ts`、`frontend/src/views/EndpointsView.vue`、`frontend/src/components/endpoints/EndpointGenerateModal.vue`
  - **Acceptance Criteria**: 硬排除登录/认证端点、排他语境匹配且保护 `rbac` 越权反例、三入口校验返回 HTTP `400`、`SEC_DDT` 自定义头与渲染后 401 续期联动、H12 兼容 Phase 21、命名槽位探测剥离默认占位符。

- [x] **T23-2: 高危破坏性写操作识别 SSOT、H17 与审批 `409` 防线**
  - **Scope**: `src/api_pilot/services/case_risk.py`、`src/api_pilot/services/case_hygiene.py`、`src/api_pilot/schemas/test_case.py`、`src/api_pilot/api/cases.py`、`src/api_pilot/services/runner/finalize.py`、`frontend/src/api/{client.ts,types/case.ts}`、`frontend/src/utils/caseRisk.ts`、`frontend/src/views/CasesView.vue`、`frontend/src/components/cases/CaseFormDrawer.vue`
  - **Acceptance Criteria**: R1/R2/R3 覆盖改密、账号权限与无前置删种子（含 `{{req_path}}` / `data_file`），`batch-review` 与 `PUT /cases/{cid}` 跃迁 `approved` 阻断 `409 HIGH_RISK_CASES_REQUIRE_ACK`，禁高危草稿自动转正，前端二次确认弹窗完整接住 `409`。

- [x] **T23-3: 鉴权槽位故障隔离、`TestSuite.setup_failure_policy` 与 `V014` 全链路透传**
  - **Scope**: `alembic/versions/0008_v014_suite_setup_failure_policy.py`、`src/api_pilot/core/migrations.py`、`src/api_pilot/models/test_case.py`、`src/api_pilot/schemas/test_suite.py`、`src/api_pilot/api/suites.py`、`src/api_pilot/engine/{env_auth,test_executor}.py`、`src/api_pilot/services/{isolated_executor,ai_repairer,portable_yaml,pytest_exporter}.py`、`src/api_pilot/services/runner/context_builder.py`、`src/api_pilot/cli.py`、`frontend/src/api/types/run.ts`、`frontend/src/views/SuitesView.vue`
  - **Acceptance Criteria**: 默认槽位失败不连坐公开与命名槽位，命名 DDT 首行失败后其余行 `skipped`，`dependents_only` 精准变量依赖传递闭包，SQLite/PG 双库离线 SQL 均含 `V014` 且零 `VALUES (NULL`，全入口与导出 Pytest 包真实支持。

- [x] **T23-4: 前后端专项测试、大型真实项目离线实战回放、文档同步与全量验收门禁**
  - **Scope**: `tests/test_phase23_role_risk_and_resilience.py`、`frontend/src/__tests__/phase23RoleRiskResilience.test.ts`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`
  - **Acceptance Criteria**: 新增测试与全量回归全绿；真实业务基线（46 接口 / 1,035 用例）回放达成 `9/9` 绑定 `0` 误绑、`160` 条高危 `0` 漏检 `0` 误报、模拟 Suite D 零连坐；`scripts/verify.ps1` 退出码 `0`。

### 后续独立待办（不纳入 Phase 20/21/22）
- [x] **Suite 级 `setup_failure_policy`**：已纳入 Phase 23（`V014`，ADR-037）完成。
- [ ] **OpenAPI 可选鉴权 `[{}, {bearer: []}]` 解析**：在解析器区分可选鉴权与强制鉴权（注意会改变 `contract_hash`）。

## Phase 24 零迁移生产稳定性与安全收尾（ADR-038）

- [x] **T24-1: Worker 独立心跳、单飞维护、探针生存停机序与槽位锁释放（WP1）**
  - **Scope**: `src/api_pilot/services/{worker_service,scheduler_service}.py`、`deploy/k8s/configmap-secret.example.yaml`
- [x] **T24-2: 压测防 OOM、连接池上限、安全 POSIX `RLIMIT` 与 CLI 透传（WP2）**
  - **Scope**: `src/api_pilot/core/config.py`、`src/api_pilot/engine/{http_transport,load_runner,test_executor}.py`、`src/api_pilot/services/runner/{subprocess_exec,background}.py`、`src/api_pilot/services/isolated_executor.py`、`src/api_pilot/cli.py`
- [x] **T24-3: 并发状态机 CAS 防脏写与优雅停机 `interrupted` 语义对齐（WP3）**
  - **Scope**: `src/api_pilot/services/runner/{finalize,background}.py`、`src/api_pilot/services/{runner_service,ai_job_service,worker_service}.py`
- [x] **T24-4: 灾备恢复原子化、非 superuser 兼容、挂载点安全与续期备份锁（WP4）**
  - **Scope**: `src/api_pilot/services/{maintenance_service,scheduler_service}.py`、`src/api_pilot/api/admin.py`
- [x] **T24-5: 全链路异步 DNS 卸载（WP5）**
  - **Scope**: `src/api_pilot/core/sec/ssrf.py`、`src/api_pilot/core/{security,llm_client}.py`、`src/api_pilot/services/{notification_service,oidc_service}.py`、`src/api_pilot/engine/http_transport.py`、`src/api_pilot/api/{llm_configs,webhooks,schedules}.py`
- [x] **T24-6: 安全 P1 全链路收口（WP6）**
  - **Scope**: `src/api_pilot/services/{ai_repairer,portable_yaml,pytest_exporter,auth_service}.py`、`src/api_pilot/api/{repairs,endpoints,auth,projects,environments}.py`、`src/api_pilot/main.py`、`deploy/k8s/configmap-secret.example.yaml`
- [x] **T24-7: Alembic 前向护栏、无锁热索引与双账本健康校验（WP7）**
  - **Scope**: `alembic/env.py`、`alembic/versions/0001~0008`、`src/api_pilot/core/migrations.py`
- [x] **T24-8: 前端生产收尾、默认脱敏对齐、显式依赖锁定与专项回归验收（WP8）**
  - **Scope**: `frontend/src/*`、`frontend/{package.json,package-lock.json,vite.config.ts}`、`tests/test_phase24_prod_stability_and_security.py`、`frontend/src/__tests__/phase24ProductionPolish.test.ts`、`.github/workflows/ci.yml`、`docs/*`

## Phase 25 Gotify v3.2.0 实战暴露的 4 项平台短板加固（ADR-039）

- [x] **T25-1: Swagger 2.0 单文件上传路径统一**
  - **Scope**: `src/api_pilot/services/openapi_service.py`、`src/api_pilot/api/endpoints.py`、`tests/test_t03_openapi_import.py`
- [x] **T25-2: AI 诊断非正主键边界防误判护栏与修复根因脱敏透传**
  - **Scope**: `src/api_pilot/services/{ai_diagnoser,ai_repairer}.py`
- [x] **T25-3: 前置卫生规则 H18（文本断言归位清洗）与 H19（鉴权槽位归一化）**
  - **Scope**: `src/api_pilot/services/case_hygiene.py`、`src/api_pilot/services/ai_gen/{single_endpoint,flow}.py`
- [x] **T25-4: 只读探测与 Prompt 基线统一剥离托管鉴权占位符**
  - **Scope**: `src/api_pilot/services/ai_gen/auth_posture.py`、`src/api_pilot/services/response_probe.py`、`src/api_pilot/services/ai_gen/single_endpoint.py`
- [x] **T25-5: 专项测试、全量验收门禁与 Gotify 现场复验**
  - **Scope**: `tests/test_phase25_gotify_field_hardening.py`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`

## Phase 26 代码债清理、巨石文件绞杀者拆包与开源社区化完备包（ADR-040）

- [x] **T26-1: 存量工作区全量审计与三组原子化收口提交**
  - **Scope**: 运维/CI/Alembic 离线基线（14 文件）、后端全栈审计整改与回归测试（46 文件）、前端精密工程设计系统与命令面板及分页/冷启动修复（36 文件）
- [x] **T26-2: `case_hygiene.py` 拆包为声明式 `services/hygiene/` 19 规则管线包**
  - **Scope**: `src/api_pilot/services/hygiene/{__init__,helpers,auth_rules,assertion_rules,payload_rules,structure_rules,pipeline}.py`、`src/api_pilot/services/case_hygiene.py`
- [x] **T26-3: `test_executor.py` 抽离 `case_runner.py` 与 `suite_runner.py`（主文件 `< 600` 行）**
  - **Scope**: `src/api_pilot/engine/{case_runner,suite_runner,test_executor}.py`
- [x] **T26-4: `cli.py` 拆为 `cli/` 子命令包、`AppShell.vue` 三子组件化及拆包契约单测**
  - **Scope**: `src/api_pilot/cli/*`、`frontend/src/components/layout/{AppShell,AppEnvSwitcher,AppUserMenu,AppSidebar}.vue`、`tests/test_hygiene_pipeline_and_strangler.py`
- [x] **T26-5: 开源发布最小完备包、中英双语 README、架构文档同步与全量终验**
  - **Scope**: `LICENSE`、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`、`README.md`、`README_EN.md`、`docs/{ARCHITECTURE,DECISIONS,SPEC,TASKS,PROGRESS}.md`

## Phase 27 原生薄层 MCP Server 与轻量无侵入 HTTP 录制代理（ADR-041）

- [x] **T27-1: 引入官方 `mcp>=2.0.0,<3.0.0` SDK 依赖并完成安全架构评审**
  - **Scope**: `pyproject.toml`、`uv.lock`
- [x] **T27-2: 实现 Thin HTTP Wrapper 原生 MCP Server（8 个高价值 Tools + `api-pilot mcp`）**
  - **Scope**: `src/api_pilot/mcp_server/{__init__,config,client,schemas,tools,server}.py`、`src/api_pilot/cli/{mcp_cmd,__init__}.py`
- [x] **T27-3: 实现零新依赖本地回环 HTTP 录制代理、访问日志解析与推送（`api-pilot record`）**
  - **Scope**: `src/api_pilot/recorder/{__init__,normalizer,har_builder,proxy,access_log,uploader}.py`、`src/api_pilot/cli/{record_cmd,__init__}.py`
- [x] **T27-4: 编写 MCP 与录制代理离线专项单测套件（11 项全链路安全与功能验证）**
  - **Scope**: `tests/test_mcp_server.py`、`tests/test_http_recorder.py`
- [x] **T27-5: 编写 `docs/MCP_INTEGRATION.md`、同步工程文档与 `README` 并通过 `scripts/verify.ps1`**
  - **Scope**: `docs/{MCP_INTEGRATION,DECISIONS,SPEC,TASKS,PROGRESS}.md`、`README.md`、`README_EN.md`

## Phase 28 持久化领域业务上下文、任务级模型分层路由与安全草稿试跑分流（`V015`，ADR-042）

- [x] **T28-1: 纯 Alembic 单轨 `V015` 迁移、双库基线对齐与 ORM/Schema 扩展**
  - **Scope**: `alembic/versions/{0009_v015_domain_context_and_llm_task_routes,0001_v007_baseline}.py`、`src/api_pilot/core/migrations.py`、`src/api_pilot/models/{project,endpoint,llm_config,__init__}.py`、`src/api_pilot/schemas/{domain_context,triage,llm_config,ai_job,project,endpoint,__init__}.py`
- [x] **T28-2: 持久化领域业务上下文服务、CRUD API、Portable YAML 保真与三环节自动注入（含 F3 护栏）**
  - **Scope**: `src/api_pilot/services/domain_context.py`、`src/api_pilot/api/{projects,endpoints}.py`、`src/api_pilot/services/portable_yaml.py`、`src/api_pilot/services/ai_gen/{prompts,single_endpoint,flow}.py`、`src/api_pilot/services/{ai_diagnoser,ai_repairer}.py`
- [x] **T28-3: 5 槽位任务级 LLM 分层路由（4 级平滑回退）与异步受控自愈提案端点**
  - **Scope**: `src/api_pilot/core/llm_client.py`、`src/api_pilot/api/{llm_configs,repairs}.py`、`src/api_pilot/services/ai_job_service.py`、`src/api_pilot/services/ai_gen/{sanitizer,single_endpoint,flow}.py`、`src/api_pilot/services/{ai_diagnoser,ai_repairer}.py`
- [x] **T28-4: 安全草稿批量试跑分流（Triage）引擎与 R1~R3 零发包拦截端点**
  - **Scope**: `src/api_pilot/services/draft_triage_service.py`、`src/api_pilot/api/cases.py`
- [x] **T28-5: `eval-llm` 工单状态机领域上下文对比评测与后端专项测试**
  - **Scope**: `src/api_pilot/services/eval_scenarios/ticketing.py`、`src/api_pilot/core/mock_llm.py`、`src/api_pilot/services/llm_eval_service.py`、`src/api_pilot/cli/{__init__,ops_cmd}.py`、`tests/test_phase28_domain_context_routing_triage.py`
- [x] **T28-6: 前端领域规则编辑器、模型路由、异步自愈进度、草稿分流面板、Vitest 单测与全量门禁验收**
  - **Scope**: `frontend/src/{api,components,stores,utils,views,__tests__}/*`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`

## Phase 29 声明式变量预处理管道（`pre_vars`）、受控外部 HTTP Helper Hook 与代码逃生舱（`V016`，ADR-043）

- [x] **T29-1: 纯 Alembic 单轨 `V016` 迁移、双库基线对齐、ORM/Schema 扩展与密钥轮转**
  - **Scope**: `alembic/versions/{0010_v016_pre_vars_and_helper_hooks,0001_v007_baseline}.py`、`src/api_pilot/core/migrations.py`、`src/api_pilot/models/{project,test_case}.py`、`src/api_pilot/schemas/{pre_vars,environment,test_case,__init__}.py`、`src/api_pilot/services/maintenance_service.py`
- [x] **T29-2: 白名单纯函数补齐（6 项）、防 DoS 模板深度/循环护栏与 `pre_vars` / Helper 执行引擎**
  - **Scope**: `src/api_pilot/engine/{functions,pre_vars,case_runner,suite_runner,test_executor}.py`、`src/api_pilot/engine/extraction/templates.py`
- [x] **T29-3: 受控 Helper SSRF/加密/脱敏 REST API、隔离子进程 `test-helper` 与 AI 自愈三阶段强制锁定**
  - **Scope**: `src/api_pilot/api/{environments,cases}.py`、`src/api_pilot/services/{debug_service,isolated_executor,case_storage,ai_repairer,__init__}.py`、`src/api_pilot/services/runner/context_builder.py`
- [x] **T29-4: 全入口透传（`portable_yaml` / CLI 三入口）与 `pytest_exporter` 纯数据驱动 `hooks.py` 代码逃生舱**
  - **Scope**: `src/api_pilot/services/{portable_yaml,pytest_exporter}.py`、`src/api_pilot/cli/yaml_cmd.py`
- [x] **T29-5: 前端可视化 `pre_vars` / 预设 / Helper Hook 编排、只读预览、嵌套变量依赖修复与 `sessionStorage` 脱敏**
  - **Scope**: `frontend/src/{api,components/common/PreVarsEditor.vue,components/environments/{PreVarPresetsEditor,HelperHooksEditor}.vue,components/cases/*,utils/*,views/{EnvironmentsView,QuickDebugView}.vue}`
- [x] **T29-6: 前后端安全专项回归测试、全栈唯一门禁 `scripts/verify.ps1` 与工程文档同步**
  - **Scope**: `tests/test_phase29_pre_vars_and_helper_hooks.py`、`frontend/src/__tests__/{phase29PreVarsAndHelpers,phase15UxHelpers}.test.ts`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`

## Phase 30 协议边界克制扩展——原生 SSE 流式 HTTP 与轻量 GraphQL 支持（零迁移，ADR-044）

- [x] **T30-1: 阶段 A SSE 协议模型、38 类断言、流式传输状态机与脱敏执行引擎**
  - **Scope**: `src/api_pilot/schemas/test_case.py`、`src/api_pilot/engine/extraction/{templates,assertions,extractors}.py`、`src/api_pilot/engine/{http_transport,case_runner,test_executor}.py`
- [x] **T30-2: 阶段 A SSE 调试封顶与 `-N` cURL、`pytest_exporter`、AI 护栏/H3/H8 与 `target_app` 演示流端点**
  - **Scope**: `src/api_pilot/services/{debug_service,pytest_exporter,ai_repairer}.py`、`src/api_pilot/services/hygiene/{assertion_rules,structure_rules}.py`、`src/target_app/main.py`
- [x] **T30-3: 阶段 B 零依赖 GraphQL Introspection/SDL 解析器、5 个导入/Diff API 与字段级影响分析**
  - **Scope**: `src/api_pilot/specs/{graphql_parser,__init__}.py`、`src/api_pilot/schemas/{endpoint,test_case,__init__}.py`、`src/api_pilot/services/{openapi_service,contract_impact,__init__}.py`、`src/api_pilot/api/endpoints.py`
- [x] **T30-4: 阶段 B GraphQL 声明式执行、Bundle/导出脱敏、AI Mock/Sanitizer、`H20` 第 20 条卫生规则与 `target_app` `/graphql`**
  - **Scope**: `src/api_pilot/engine/{http_transport,extraction/templates}.py`、`src/api_pilot/services/{portable_yaml,coverage/point_planner,case_hygiene}.py`、`src/api_pilot/services/ai_gen/{prompts,sanitizer}.py`、`src/api_pilot/services/hygiene/{assertion_rules,pipeline}.py`、`src/api_pilot/core/mock_llm.py`、`src/target_app/main.py`、`tests/test_hygiene_pipeline_and_strangler.py`
- [x] **T30-5: 前端 SSE 时间线/断言/表单/报告抽屉与 GraphQL 导入/Diff/编辑/脱敏同步**
  - **Scope**: `frontend/src/{api/*,utils/*,components/cases/*,components/endpoints/EndpointImportModal.vue,views/{QuickDebugView,RunDetailView}.vue}`
- [x] **T30-6: 前后端 SSE/GraphQL 全链路专项测试、文档同步与全栈唯一门禁 `scripts/verify.ps1`**
  - **Scope**: `tests/test_phase30_sse_and_graphql.py`、`frontend/src/__tests__/{phase30SseGraphql,caseFormCodec}.test.ts`、`docs/{DECISIONS,SPEC,TASKS,PROGRESS}.md`

## Phase 31 核心千行巨石文件二次绞杀者拆包（零迁移 / 零新依赖）

- [x] **T31-1: `ai_job_service.py` 拆包为 `services/ai_jobs/` 子包（门面 111 行）**
  - **Scope**: `src/api_pilot/services/ai_job_service.py`、`src/api_pilot/services/ai_jobs/{__init__,exceptions,locks,lifecycle,submitters,executors}.py`
- [x] **T31-2: `case_runner.py` 抽离 `case_helpers.py` 与 `case_loops.py`（主文件 736 行）**
  - **Scope**: `src/api_pilot/engine/{case_runner,case_helpers,case_loops}.py`
- [x] **T31-3: `pytest_exporter.py` 拆包为 `services/pytest_export/` 子包（门面 50 行）**
  - **Scope**: `src/api_pilot/services/pytest_exporter.py`、`src/api_pilot/services/pytest_export/{__init__,templates,sanitizer,packager}.py`
- [x] **T31-4: 拆包契约回归单测与全栈唯一门禁 `scripts/verify.ps1` 验收**
  - **Scope**: `tests/test_phase31_strangler_contracts.py`、`docs/{TASKS,PROGRESS}.md`

## Phase 32 协议边界扩展——原生 WebSocket 全链路支持与可选 gRPC Unary 反射适配器（零迁移）

- [x] **T32-1: WebSocket 协议 Schema（42 类断言）、IP Pinning 传输层、提取/断言引擎与离线靶场**
  - **Scope**: `src/api_pilot/schemas/{test_case,__init__}.py`、`src/api_pilot/engine/{ws_transport,case_runner,case_helpers,extraction/assertions,extraction/extractors}.py`、`src/target_app/main.py`
- [x] **T32-2: WebSocket 调试/导出/自愈锁定/卫生跳过与可选依赖组 `api-pilot[grpc]` Unary 适配器**
  - **Scope**: `pyproject.toml`、`src/api_pilot/services/{debug_service,ai_repairer,pytest_export/*,hygiene/*}.py`、`src/api_pilot/specs/{grpc_reflection,__init__}.py`、`src/api_pilot/engine/grpc_transport.py`
- [x] **T32-3: 前端 WebSocket 编辑/时间线查看器/脱敏存储与前后端专项测试全量验收**
  - **Scope**: `frontend/src/{api/types/*,utils/*,components/cases/*,views/*,__tests__/*}`、`tests/test_phase32_websocket_and_grpc.py`、`docs/{TASKS,PROGRESS}.md`

## Phase 33 无侵入流量录制增强与 MCP 协同闭环（零迁移 / 零新依赖）

- [x] **T33-1: 正向多目标 HTTP 代理（禁 CONNECT 501）、跨请求自动串联 `flow_synthesizer` 与 ASGI 录制中间件**
  - **Scope**: `src/api_pilot/recorder/{proxy,flow_synthesizer,asgi_middleware,__init__}.py`、`src/api_pilot/cli/record_cmd.py`
- [x] **T33-2: HAR 一键转契约 Mock 桩 API、MCP 第 9 工具 `import_recorded_har` 与全栈验收**
  - **Scope**: `src/api_pilot/{schemas/mock_stub,services/mock_service,api/mocks,api/router,recorder/uploader,mcp_server/*}.py`、`tests/{test_phase33_recorder_pro,test_mcp_server}.py`、`docs/{TASKS,PROGRESS}.md`

## Phase 34 响应后置管道（`V017`）、Helper 脚手架与只读代码仓库业务上下文同步

- [x] **T34-1: 纯 Alembic 单轨 `V017` 迁移、`post_vars` 管道、3 类变量断言（45 类）与 7 个加解密/正则纯函数（44 项）**
  - **Scope**: `alembic/versions/{0011_v017_case_post_vars,0001_v007_baseline}.py`、`src/api_pilot/{core/migrations,models/test_case,schemas/*,engine/*,services/*,api/cases,cli/yaml_cmd}.py`
- [x] **T34-2: 本地 Helper 脚手架 `api-pilot init-helper`、纯静态只读 `context_sync/` 扫描器、`sync-context` CLI 与 MCP 第 10 工具 `sync_domain_context`**
  - **Scope**: `src/api_pilot/context_sync/*`、`src/api_pilot/cli/{helper_cmd,context_cmd,__init__}.py`、`src/api_pilot/mcp_server/*`
- [x] **T34-3: 前端 `post_vars`/45 类断言同步、`V017` 对比基准刷新与全栈门禁验收**
  - **Scope**: `frontend/src/{api/types/*,utils/*,components/cases/*,views/*,__tests__/*}`、`tests/test_phase34_post_vars_and_context_sync.py`、`docs/{archive/DOGFOODING_REPORT,TASKS,PROGRESS}.md`

## Phase 35 开源门面终极收口——高清 UI 截图、文档全量对齐与 Playwright E2E 验收

- [x] **T35-1: 编写 Playwright 自动化高清截图脚本并生成 5 张 `1440×900 @2x` UI 截图资产**
  - **Scope**: `scripts/capture_readme_screenshots.mjs`、`docs/assets/01~05*.png`
- [x] **T35-2: 双语 README、架构图、ADR-045~048、SPEC、CHANGELOG 全量同步对齐与 Playwright E2E 终验**
  - **Scope**: `README.md`、`README_EN.md`、`CHANGELOG.md`、`docs/{ARCHITECTURE,DECISIONS,SPEC,TASKS,PROGRESS}.md`

## v1.1.0 生产高可用加固与开源项目标杆化（ADR-049）

- [x] **T36-1: 后端子进程 DSN 脱敏、防自查归一化、PG 超时治理、API Token 写节流、异步短连接与无 RWX 备份 CLI**
  - **Scope**: `src/api_pilot/{core,api,services,engine,cli}/**`、`alembic/env.py`、`scripts/soak_test.py`
- [x] **T36-2: Kubernetes / Docker / 反向代理加固、PEP 517 打包分发、社区治理与 CI/Release 供应链升级**
  - **Scope**: `deploy/k8s/*.yaml`、`deploy/{Caddyfile,nginx.conf}.example`、`Dockerfile`、`docker-compose.yml`、`pyproject.toml`、`.github/**`、`CODE_OF_CONDUCT.md`、`scripts/verify.sh`、`Makefile`
- [x] **T36-3: 文档净化归档、前端 44 项动态函数对齐、`vue-i18n` 双语核心壳层与全栈专项回归测试**
  - **Scope**: `docs/**`、`README*.md`、`SECURITY.md`、`CONTRIBUTING.md`、`frontend/src/{locales,components,views,utils,__tests__}/**`、`frontend/e2e/i18n.spec.ts`、`tests/test_v110_prod_and_oss_readiness.py`
