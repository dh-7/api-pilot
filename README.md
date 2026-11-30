# ApiPilot

AI 驱动的自动化接口测试生成、执行、根因诊断与受控自愈平台（FastAPI 后端 + Vue 3 工作台 + 无头 CI/CD 工具链）。

## 核心能力
- **多源接口资产导入与字段级契约影响分析**：支持 OpenAPI 3.x（`.json` / `.yaml` / `.yml`，含非 `2xx` 错误响应、`cookie_params`、备选 `alt_content_types` 与 `contract_hash`）与 Swagger 2.0 文件上传或 HTTP(S) URL 导入，内置 SSRF 逐跳重定向拦截与上传限流（`413`）；支持 `/openapi/diff` 与 `/openapi/diff-url` 输出字段级 Diff、破坏性变更标记及受影响用例分析，同时支持 cURL 命令与 Postman Collection v2.0/v2.1 快速导入。
- **AI 用例生成、深层 Schema 与可信 7 态覆盖率**：支持单接口多策略生成（`positive` / `boundary` / `negative` / `security`）、深层递归 Schema 遍历 + 纯 Python IPOG Pairwise 多字段正交组合，在 `exhaustive` 模式下自动合成涵盖 Header/Cookie/Query/Form/Multipart 与嵌套字段的 DDT 参数矩阵；基于显式 `coverage_points` 提供 7 态覆盖模型与双指标（设计覆盖率 `design_coverage_rate` + 实测通过率 `verified_pass_rate`）；支持多接口串联场景流生成（`functional` / `security_idor` / `resilience` 与 `auto_order` 依赖排序），通过 `TestCaseSpec` Pydantic v2 严格校验与多轮自修复闭环，兼容离线 `mock` 与云端 `openai_compatible`（如 DeepSeek）动态配置。
- **八大要素 & 契约自包含 YAML Bundle v2.0**：采用“磁盘 YAML 原子写入主存储（`{CASES_DIR}/project_{pid}/{case_code}_{id}.yaml`）+ SQLite 索引”模式，同步维护 `environments.yaml`、`suites.yaml` 与 `contracts.yaml`；支持内联 `parameters`、沙箱 `data/*.yaml` 数据驱动以及契约自包含 Bundle v2.0 整项目迁移（100% 兼容 v1.0）。
- **高级隔离执行引擎与并发压测**：基于独立 Pytest 子进程隔离执行（内置并发信号量限流与默认敏感请求头脱敏），支持 `json_body` / `form_body` / `multipart_body`、显式 `cookies`（零跨用例 Cookie 污染）、单用例 `timeout_ms`、`phase`（`setup` Fail-Fast + `teardown` 必清理）、`depends_on` 依赖自动跳过（四态对齐 `passed`/`failed`/`error`/`skipped`）、非幂等保护指数退避 `retry`、`poll_until` 异步轮询、`repeat` / `delay_before_ms`、`load_profile` 轻量并发压测、零 `eval`/`exec` 白名单动态函数（时间/UUID/随机/MD5/SHA256/HMAC/Base64，支持嵌套变量）、5 源变量提取（`json`/`header`/`cookie`/`regex`/`text`）与 **16 种断言**（含 `json_schema` 契约校验、`header_eq`、数值比较及压测统计断言）。
- **7 类 AI 根因诊断与受控自愈回滚闭环**：聚合契约变更、历史执行与请求轨迹输出 7 类归因（`real_bug` / `outdated_case` / `invalid_test_data` / `env_issue` / `network_error` / `contract_change` / `indeterminate`），硬锁 `real_bug` 禁止修改用例；对可自修类别生成 Unified Diff 提案，经反放宽校验与带前置链路回放的隔离沙箱验证后由人工审核应用，并留存 `case_revisions` 历史快照支持一键回滚。
- **质量运营、轻量定时回归与 CI/CD 工具链**：内置单机 5 段 Cron 定时回归调度器（防重入 + SSRF 安全失败通知）、历史通过率/耗时趋势与 Flaky 不稳定用例排行分析；提供无头 CLI（`api-pilot run` / `run-yaml` / `run-bundle` / `trigger`，支持 `--var` / `--timeout` 与统一退出码 `0/1/2/3`）、Webhook 触发与异步回调，以及标准 `JUnit XML` 和零外部依赖交互式单文件 `HTML` 报告（详见 [CI/CD 集成指南](docs/CI_CD.md)）。
- **Web 可视化工作台**：基于 Vue 3 + TypeScript + Naive UI + CodeMirror 6 + SortableJS，提供项目管理、多源导入与字段级影响预览、7 态覆盖率评估、CodeMirror YAML/JSON 双视图编辑、DDT 类表格编辑、3 步串联向导、测试集拖拽编排、四态自动轮询报告、7 类诊断与 Patch Diff 审核/回滚、定时回归与趋势/Flaky 质量运营面板。

## 环境要求
- Windows / Linux
- Python 3.12+ & [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ & `npm`（开发或构建前端时使用）

## 快速开始

### 1. 初始化后端环境
```powershell
copy .env.example .env
uv sync
```

### 2. 构建前端（单端口一体化运行推荐）
FastAPI 已内置 `frontend/dist` 静态资源与 SPA 路由托管。构建前端后只需启动后端即可访问完整 Web 界面：
```powershell
cd frontend
npm install
npm run build
cd ..
```

启动 ApiPilot 服务（默认访问 `http://127.0.0.1:8000`）：
```powershell
uv run python -m uvicorn api_pilot.main:app --app-dir src --reload
```

### 3. 前后端分离开发模式
如需前端热更新（HMR），可保留后端运行在 `8000` 端口，另开终端启动 Vite 开发服务器（自动代理 `/api` 与 `/health` 至 `127.0.0.1:8000`）：
```powershell
cd frontend
npm run dev
```
开发态访问地址：`http://127.0.0.1:5173`

### 4. 启动内置电商靶场服务（可选演示/联调）
ApiPilot 内置了一个包含典型预埋缺陷的电商演示服务（`target_app`），可用于本地完整体验“导入 OpenAPI → 生成用例 → 运行测试集 → AI 诊断”闭环：
```powershell
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001
```
启动后可直接通过 URL 导入 `http://127.0.0.1:8001/openapi.json`（或在导出后上传），并在测试环境配置 `base_url = http://127.0.0.1:8001` 进行联调。

### 5. 无头 CLI 与 CI/CD 集成
支持零数据库 GitOps 模式（直接读取 `cases/project_{pid}` YAML 或 Bundle v2.0，自动注入契约执行 `json_schema` 校验）与本地 DB / 远程 Webhook 触发模式，统一退出码 `0/1/2/3`，详细示例见 [CI/CD 集成指南](docs/CI_CD.md)：
```powershell
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" --base-url http://127.0.0.1:8001 --var env_tag=ci --timeout 120 --junit-out reports/junit.xml --html-out reports/report.html
uv run api-pilot run-bundle --bundle ./project_bundle_v2.yaml --suite "Smoke Suite" --base-url http://127.0.0.1:8001 --junit-out reports/junit.xml
```

## 质量检查与验收

一键运行全套检查（`ruff` + `mypy` + `pytest` + 前端 `lint` / `test` / `typecheck` / `build`）：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

单独运行前端检查：
```powershell
cd frontend
npm run lint
npm run typecheck
npm run test
npm run build
```
