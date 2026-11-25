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
