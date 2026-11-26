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
