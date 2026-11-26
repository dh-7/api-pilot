# ApiPilot

AI 驱动的自动化接口测试生成、执行与故障诊断平台（FastAPI 后端 + Vue 3 工作台 + 无头 CI/CD 工具链）。

## 核心能力
- **多源接口资产导入与差量同步**：支持 OpenAPI 3.x（`.json` / `.yaml` / `.yml`，含非 `2xx` 错误响应与 Schema）与 Swagger 2.0 文件上传或 HTTP(S) URL 导入，自动展开 `$ref` 与安全方案（`securitySchemes`）；支持 `/openapi/diff` 与 `/openapi/diff-url` 识别新增/变更/废弃接口，以及 cURL 命令与 Postman Collection v2.0/v2.1 快速导入。
- **AI 用例生成、覆盖率规划与自修复**：支持单接口多策略生成（`positive` / `boundary` / `negative` / `security`）、确定性 8 维度覆盖率评估与 `exhaustive` 模式 DDT 参数矩阵自动合成，以及多接口场景流串联（`functional` / `security_idor` / `resilience` 与 `auto_order` 依赖排序）；通过 `TestCaseSpec` Pydantic v2 严格校验与多轮自修复闭环，支持离线 `mock` 与云端 `openai_compatible`（如 DeepSeek）动态配置。
- **八大要素 & YAML / DDT 存储**：采用“磁盘 YAML 主存储（`{CASES_DIR}/project_{pid}/{case_code}_{id}.yaml`）+ SQLite 索引”模式，支持内联 `parameters`、沙箱 `data/*.yaml` 数据驱动以及环境/用例/测试集/整项目 Bundle 可移植迁移。
- **扩展执行引擎、并发压测与批量 AI 诊断**：基于独立 Pytest 子进程隔离执行，支持 `json_body` / `form_body` / `multipart_body`、单用例 `timeout_ms`、`phase`（`setup` / `main` / `teardown` 清理保障）、`repeat` / `delay_before_ms`、`load_profile` 轻量并发压测、`{{var_name}}` / `{{$random_*}}` 变量渲染、JSONPath 变量提取与 **16 种断言**（含复用 `response_schema`/`error_responses` 的 `json_schema` 契约校验、`header_eq`、数值比较及 `p95`/`p99`/`error_rate`/`rps`/`success_count` 压测统计断言）；支持运行中止与失败用例单条/一键批量并发 AI 根因诊断。
- **CI/CD 与离线报告**：提供无头 CLI（`api-pilot run` / `run-yaml` / `trigger`）、Webhook 触发与异步回调（`POST /api/v1/webhooks/trigger`），以及标准 `JUnit XML` 和零外部依赖交互式单文件 `HTML` 报告（详见 [CI/CD 集成指南](docs/CI_CD.md)）。
- **Web 可视化工作台**：基于 Vue 3 + TypeScript + Naive UI + CodeMirror 6 + SortableJS，提供项目管理、多源导入与差量同步中心、覆盖率预览与评估、CodeMirror YAML/JSON 双视图编辑、DDT 类表格编辑、3 步串联向导、测试集拖拽编排、自动轮询执行报告、压测统计与批量诊断、报告导出。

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
支持零数据库 GitOps 模式（直接读取 `cases/project_{pid}` YAML）与本地 DB / 远程 Webhook 触发模式，详细示例见 [CI/CD 集成指南](docs/CI_CD.md)：
```powershell
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" --base-url http://127.0.0.1:8001 --junit-out reports/junit.xml --html-out reports/report.html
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
