# TASKS.md — 0 到 1 原子任务队列

> Agent 必须按编号顺序逐个推进。每完成一个任务，运行 `scripts/verify.ps1` 通过后方可勾选 `[x]` 并更新 `docs/PROGRESS.md`。

- [x] **T00: 项目骨架与验收链路初始化**
  - **Acceptance Criteria**:
    - 目录骨架、`pyproject.toml`、`.env.example`、`AGENTS.md`、`docs/*`、`scripts/verify.ps1` 就绪。
    - `GET /health` 返回 `200` 且包含 `status: "ok"`。
    - `scripts/verify.ps1`（`ruff` + `mypy` + `pytest`）全部绿灯通过。

- [ ] **T01: 数据库引擎与 8 张核心 ORM 模型 + 项目/环境/LLM 配置 API**
  - **Scope**: `src/api_pilot/core/db.py`、`src/api_pilot/models/`、`src/api_pilot/schemas/`、`src/api_pilot/api/`
  - **Acceptance Criteria**:
    - 完成 `projects`、`environments`、`llm_configs`、`api_endpoints`、`test_cases`、`test_suites`、`test_runs`、`case_results` 模型与自动建表。
    - 实现 `/api/v1/projects`、`/environments`、`/llm-configs` CRUD；`/llm-configs` 返回结果中 `api_key` 必须脱敏（如 `sk-****1234`）。
    - 新增集成测试覆盖创建项目、环境、LLM 配置与 Key 脱敏校验，`verify.ps1` 通过。

- [ ] **T02: 内置靶场服务 `target_app`（含预埋缺陷）**
  - **Scope**: `src/target_app/main.py`
  - **Acceptance Criteria**:
    - 提供 6~8 个电商场景接口：`/auth/register`、`/auth/login`（签发 JWT）、`/products`、`/orders`（POST 创建 / GET 查询）。
    - 故意埋入 2 个典型缺陷：① 创建订单未校验 `quantity <= 0` 或库存不足导致异常；② 查询订单未校验归属用户造成越权漏洞。
    - 可独立导出有效 OpenAPI 3.x Schema，且配有基础单测验证正常流程与预埋缺陷触发，`verify.ps1` 通过。

- [ ] **T03: OpenAPI 解析器（`specs/` 层）与接口导入接口**
  - **Scope**: `src/api_pilot/specs/openapi_parser.py`、`POST /api/v1/projects/{pid}/openapi/import`、`GET /endpoints`
  - **Acceptance Criteria**:
    - 能正确解析 OpenAPI 3.x JSON（含嵌套 `$ref` 引用展开、`query`/`path`/`requestBody`/`responses` 提取）。
    - 重复导入同一接口按 `(project_id, method, path)` 执行 upsert 更新而不产生脏重复数据。
    - 用 `target_app` 导出的 OpenAPI JSON 编写解析单测与导入接口集成测试，`verify.ps1` 通过。

- [ ] **T04: Pytest 子进程执行引擎与测试集运行接口（无 AI 闭环）**
  - **Scope**: `src/api_pilot/engine/extractor.py`、`src/api_pilot/engine/test_executor.py`、`src/api_pilot/services/runner_service.py`、`/cases`、`/suites`、`/suites/{sid}/run`、`/runs/{rid}`
  - **Acceptance Criteria**:
    - 支持 `{{var_name}}` 变量替换、`{{$random_*}}` Faker 数据生成、JSONPath 变量提取与 5 种断言。
    - `runner_service` 通过 `asyncio.create_subprocess_exec` 隔离调用 `pytest` 执行 `test_executor.py`，不阻塞 FastAPI 主进程。
    - 使用 `target_app`（可通过本地端口或 ASGI 测试服务）验证“登录提取 token → 创建订单”串联用例跑通并落库 `case_results`，`verify.ps1` 通过。

- [ ] **T05: LLM 客户端抽象（Mock + OpenAI 兼容协议）与 AI 用例生成自修复流**
  - **Scope**: `src/api_pilot/core/llm_client.py`、`src/api_pilot/services/ai_generator.py`、`POST /api/v1/endpoints/{eid}/generate-cases`
  - **Acceptance Criteria**:
    - `llm_client` 优先读取请求指定的 `llm_config_id`，其次读取默认 DB 配置，最后回退 `.env`（支持 `LLM_MODE=mock` 与 `openai_compatible`）。
    - 实现“LLM 生成 → `TestCaseSpec` Pydantic 校验 → 报错信息回传自动重试（最多 2 次）”自修复闭环。
    - 编写单测模拟 LLM 首次返回非法 JSON、第二次自修复成功，验证 `LLM_MODE=mock` 全绿，`verify.ps1` 通过。

- [ ] **T06: 失败用例 AI 根因诊断接口**
  - **Scope**: `src/api_pilot/services/ai_diagnoser.py`、`POST /api/v1/case-results/{crid}/diagnose`
  - **Acceptance Criteria**:
    - 聚合接口文档定义、实际请求报文、实际响应与断言失败详情生成诊断结果并回写 `case_results.ai_diagnosis`。
    - 支持传入可选 `llm_config_id` 与 `mock` 模式离线测试，`verify.ps1` 通过。

- [ ] **T07: 端到端全链路冒烟测试（E2E Smoke Test）与开发收尾**
  - **Scope**: `tests/test_e2e_pipeline.py`
  - **Acceptance Criteria**:
    - 在离线 `LLM_MODE=mock` 下完整串联：`target_app` OpenAPI 导入 → AI 生成用例 → 编排测试集 → 子进程执行 Pytest 命中预期通过与失败用例 → 触发 AI 诊断生成报告。
    - `scripts/verify.ps1` 一键通过且无残留临时垃圾文件。
