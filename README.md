# ApiPilot

AI 驱动的自动化接口测试生成、执行、根因诊断与受控自愈平台（FastAPI 后端 + Vue 3 工作台 + 无头 CI/CD 工具链，支持团队级轻量单机生产部署）。

## 核心能力
- **多源接口资产导入与字段级契约影响分析**：支持 OpenAPI 3.x（`.json` / `.yaml` / `.yml`）与 Swagger 2.0 文件上传或 HTTP(S) URL 导入，内置 SSRF 逐跳重定向拦截与上传限流（`413`）；支持 `/openapi/diff` 输出字段级 Diff、破坏性变更标记及受影响用例分析，并支持 cURL 与 Postman Collection v2.0/v2.1 导入。
- **AI 用例生成、深层 Schema 与可信 7 态覆盖率**：支持单接口多策略生成、深层递归 Schema 遍历 + 纯 Python IPOG Pairwise 组合、DDT 参数矩阵与 7 态双指标覆盖率（`design_coverage_rate` + `verified_pass_rate`）；支持多接口串联流生成与 `TestCaseSpec` 多轮自修复闭环，兼容离线 `mock` 与云端 `openai_compatible`（如 DeepSeek，含指数退避重试与每日 Token 配额账单治理）。
- **八大要素 & 契约自包含 YAML Bundle v2.0**：采用“磁盘 YAML 原子写入主存储 + SQLite WAL 索引”模式，同步维护 `environments.yaml`（加密 `secret_vars` 绝不落盘明文）、`suites.yaml` 与 `contracts.yaml`。
- **高级隔离执行引擎与并发压测**：基于独立 Pytest 子进程隔离执行（支持 `lifespan` 优雅停机回收、并发信号量限流、敏感头与加密环境变量脱敏、执行后自动擦除 `runs/{rid}/input.json` 密钥），支持 `setup` Fail-Fast + `teardown` 清理、`depends_on` 依赖跳过、非幂等保护指数退避 `retry`、`poll_until` 异步轮询、`load_profile` 轻量压测、零 `eval`/`exec` 白名单动态函数、5 源变量提取与 16 种断言。
- **7 类 AI 根因诊断与受控自愈回滚闭环**：输出 7 类归因并硬锁 `real_bug` 禁止修改用例；对可自修类别生成 Unified Diff 提案，经反放宽校验与带前置回放的隔离沙箱验证后由人工审核应用，并留存 `case_revisions` 历史快照支持一键回滚。
- **团队级安全与生产运维闭环（Phase 6）**：
  - **多用户认证 + 项目级 RBAC + CI API Token + 审计日志**：支持 JWT 登录（`AUTH_ENABLED=true|false`）、超管用户管理、项目 `admin`/`maintainer`/`viewer` 三级权限隔离、项目级 `ap_live_` CI Token（SHA-256 哈希落库）与实名不可变审计日志。
  - **静态敏感数据加密（`enc:v1:...`）与限流**：`llm_configs.api_key` 与 `environments.secret_vars` 入库自动 Encrypt-then-MAC 加密；登录与 LLM 接口内置进程内滑动窗口限流保护。
  - **版本化迁移、生命周期清理与在线热备份**：`schema_migrations` 追踪 `V001`~`V006`；支持按保留天数与单 Suite 批次数自动/手动清理过期运行产物；基于 `sqlite3.Connection.backup()` 一键零停机热备份（`.tar.gz` 含 SQLite 快照与 `cases/`）。
  - **可观测性**：全链路 `X-Request-ID` 追踪、`GET /health/ready` 深度就绪探针、`GET /metrics` Prometheus 指标与生产态 JSON 结构化日志。
- **Web 可视化工作台**：基于 Vue 3 + TypeScript + Naive UI，涵盖登录态、项目资产/用例/DDT/测试集/报告/自愈/定时回归与项目成员/CI Token/审计日志/LLM 用量/系统运维备份控制台。

## 环境要求
- Windows / Linux
- Python 3.12+ & [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ & `npm`（开发或构建前端时使用）
- Docker & Docker Compose（生产容器化部署时使用）

## 快速开始

### 1. 本地开发与一体化运行
```powershell
copy .env.example .env
uv sync
cd frontend && npm install && npm run build && cd ..
uv run python -m uvicorn api_pilot.main:app --app-dir src --reload
```
默认访问 `http://127.0.0.1:8000`；如需前端 HMR 可另开终端在 `frontend/` 执行 `npm run dev`（访问 `http://127.0.0.1:5173`）。

### 2. 生产级 Docker 单实例部署（推荐）
```bash
cp .env.production.example .env.production
# 修改 .env.production 中的 APIPILOT_SECRET_KEY、INITIAL_ADMIN_PASSWORD 与 LLM_API_KEY
docker compose up -d --build
```
- 容器固定以 `--workers 1` + 非 root `apipilot` 用户运行，确保 SQLite WAL、进程内并发信号量、在途子进程句柄与 Cron 调度器状态一致。
- 持久化数据卷挂载于 `/data/db`、`/data/cases`、`/data/runs`、`/data/backups`，健康探针指向 `GET /health/ready`。

### 3. 启动内置电商靶场服务（可选演示/联调）
```powershell
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001
```

### 4. 无头 CLI 与 CI/CD 集成
支持零数据库 GitOps 模式（`run-yaml` / `run-bundle`）与远程 API Token 触发模式（`trigger --api-token`），统一退出码 `0/1/2/3`，详见 [CI/CD 集成指南](docs/CI_CD.md)：
```powershell
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" --base-url http://127.0.0.1:8001 --var env_tag=ci --timeout 120 --junit-out reports/junit.xml --html-out reports/report.html
uv run api-pilot trigger --server http://127.0.0.1:8000 --suite-id 1 --env-id 1 --api-token ap_live_xxx --junit-out reports/junit.xml
```

## 质量检查与验收

一键运行全套检查（`ruff` + `mypy` + `pytest` + 前端 `lint` / `test` / `typecheck` / `build`）：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```