# ApiPilot

AI 驱动的自动化接口测试生成、执行与故障诊断平台（FastAPI 后端 + Vue 3 工作台）。

## 核心能力
- **OpenAPI 3.x 资产管理**：支持 `.json` / `.yaml` / `.yml` 导入，自动展开嵌套 `$ref` 与安全方案（`securitySchemes`），按 `(project_id, method, path)` 幂等更新。
- **AI 用例生成与自修复**：支持单接口多策略生成（`positive` / `boundary` / `negative` / `security`）与多接口业务流串联生成，通过 `TestCaseSpec` Pydantic v2 严格校验与多轮自修复闭环，支持离线 `mock` 与云端 `openai_compatible`（如 DeepSeek）动态配置。
- **八大要素 & YAML / DDT 存储**：采用“磁盘 YAML 主存储（`{CASES_DIR}/project_{pid}/{case_code}_{id}.yaml`）+ SQLite 索引”模式，支持内联 `parameters`、沙箱 `data/*.yaml` 数据驱动以及环境/用例/测试集/整项目 Bundle 可移植迁移。
- **隔离执行与 AI 根因诊断**：基于独立 Pytest 子进程隔离执行，支持 `{{var_name}}` / `{{$random_*}}` 变量渲染、JSONPath 变量提取与 5 种断言，并对失败/错误用例提供 AI 根因诊断。
- **Web 可视化工作台**：基于 Vue 3 + TypeScript + Naive UI + CodeMirror 6 + SortableJS，提供项目管理、CodeMirror YAML/JSON 双视图编辑、DDT 类表格编辑、3 步串联向导、测试集拖拽编排与自动轮询执行报告。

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
启动后可将 `http://127.0.0.1:8001/openapi.json` 导出或在测试环境配置 `base_url = http://127.0.0.1:8001` 进行联调。

## 质量检查与验收

一键运行全套检查（`ruff` + `mypy` + `pytest`，以及可选的前端检查）：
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
