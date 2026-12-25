# ApiPilot

AI 驱动的企业级自动化接口测试生成、执行、根因诊断与受控自愈平台（FastAPI 无状态 API 集群 + 独立 `api-pilot worker` 执行池 + PostgreSQL 16 + Redis 7 + Vue 3 工作台 + 无头 CI/CD 工具链）。

## 核心能力
- **多源接口资产导入与字段级契约影响分析**：支持 OpenAPI 3.x（`.json` / `.yaml` / `.yml`）与 Swagger 2.0 文件上传或 HTTP(S) URL 导入，内置 SSRF 逐跳重定向拦截与上传限流（`413`）；支持 `/openapi/diff` 输出字段级 Diff、破坏性变更标记及受影响用例分析，并支持 cURL 与 Postman Collection v2.0/v2.1 导入。
- **AI 用例生成、实测响应探测、用例卫生与双版本差分评测**：支持单接口多策略生成、深层递归 Schema 遍历 + 纯 Python IPOG Pairwise 组合、DDT 参数矩阵与 7 态双指标覆盖率（`design_coverage_rate` + `verified_pass_rate`）；生成时可结合接口 `description`、合法基线请求、脱敏环境上下文及隔离实测响应骨架，支持逐条局部定向修复、2xx/4xx 反幻觉清洗、H1~H4 用例卫生检查与 `draft` 审核门禁，并内置 `api-pilot eval-llm` 双版本差分评测基准（支持 `--report-md` 导出中文 Markdown 报告）。
- **双引擎数据库 SSOT 与纯 Alembic `V014` 迁移体系**：支持 PostgreSQL 16（`psycopg[binary]` + `JSONB`）与 SQLite 3.x，`V008+` 全量收敛为纯 Alembic 单轨托管；用例与 DDT 数据集（`ProjectDataFile`）统一以数据库为单一事实源（DB SSOT），新增支持 `.csv`（UTF-8/BOM/GBK）与 `.xlsx`（流式防 Zip Bomb 与防公式注入）表格化 DDT 导入导出，以及防代码注入的独立 `pytest + httpx` ZIP 代码包导出（`api-pilot export-pytest`）。
- **专业 QA 核心能力（`V013` ~ `V014`）**：支持环境多角色身份槽位 `auth_profiles` 与自动角色推断绑定（惰性握手、并行零串权、`auth_profile="none"`、默认槽位故障隔离）；高危破坏性写操作识别（R1/R2/R3）与全入口审批 `409` 防线；`TestSuite.setup_failure_policy`（`fail_fast | dependents_only` 精准变量依赖传递闭包）；10 个零新依赖企业加密/签名动态函数（AES-CBC/SM3/SM4-CBC/RSA-OAEP/RSA-PSS/RSA-PKCS1/JWT/canonical_json，随机 IV、异常零私钥回显）；声明式只读 PostgreSQL/SQLite/Redis 数据校验 `data_checks`（IP Pinning、会话级 `default_transaction_read_only=on`、词法防 `E'...'` 绕过、`set_authorizer` + 进度超时中断、禁自读平台库、9 命令白名单）；批量编辑/删除（含套件行锁清理与 `CaseRevision` 快照）；独立多 Tab 快速调试工作台（`/projects/:pid/debug`，`sessionStorage` 全字段脱敏）。
- **生产稳定性与安全加固（`V012`）**：执行流式回传采用 `"rb"` 字节偏移增量读与 `RunDetailView` 服务端分页；持久化可独立轮转/吊销项目 Mock Token（移除 `?mock_token=` Query 明文）；`/metrics?scope=process|cluster|all` 无 DB 依赖进程监控分离；批量失败诊断异步化（`diagnose_run` 去重 `409`）；`APP_ENV=prod` + `RUN_DISPATCH_MODE=worker` 禁止 SQLite；Prompt 专用 OpenAPI Schema 智能裁剪器与前后端巨石文件绞杀者拆包。
- **分布式 Worker 执行池、NDJSON 流式上报与增量重跑**：支持 `RUN_DISPATCH_MODE=worker` 多实例 API + `api-pilot worker` 进程池（PostgreSQL `SKIP LOCKED` 抢占、租约心跳与过期孤儿收割）、Redis 7 分布式锁/Lua 限流/Pub-Sub 取消广播、`stdin` 安全传参（磁盘不留密钥）、NDJSON 实时增量落库（保留 `timed_out`/`interrupted` 前已完成结果）、`POST /runs/{rid}/rerun-incomplete` 增量续跑与无状态独立用例并发执行。
- **7 类 AI 根因诊断与受控自愈回滚闭环**：输出 7 类归因并硬锁 `real_bug` 禁止修改用例；对可自修类别生成 Unified Diff 提案，经反放宽校验与带前置回放的隔离沙箱验证后由人工审核应用，并留存 `case_revisions` 历史快照支持一键回滚。
- **企业级安全、OIDC SSO、增强报告与集群可观测性**：
  - **认证与鉴权**：默认开启 `AUTH_ENABLED=true` 与 `ALLOW_PRIVATE_NETWORK_URLS=false`；支持本地 JWT（`token_version` 即时吊销）、企业 OIDC / OAuth2 + PKCE 单点登录、项目级 RBAC、`ap_live_` CI Token 与不可变审计日志。
  - **加密与备份恢复**：支持 `enc:v2:` AES-256-GCM 静态加密与 `api-pilot rotate-key` 单事务密钥轮转；支持 SQLite 在线热备、`pg_dump`/`pg_restore` 与跨方言 `logical_snapshot.tar.gz` 备份及校验恢复。
  - **可观测性与报告**：全链路 `X-Request-ID`、`/health/ready`（含 DB 迁移版本与 Redis 探活）、`/metrics` Prometheus 集群指标（排队数、运行数、在线 Worker、待审核草稿数）及预置 Grafana 大盘模板 [grafana-dashboard-apipilot.json](deploy/monitoring/grafana-dashboard-apipilot.json)；支持 JUnit XML、简体中文增强交互 HTML 报告（七态覆盖率与历史回归对比）及 `GET /runs/{rid}/compare`。
- **Web 可视化工作台**：基于 Vue 3 + TypeScript + Naive UI，涵盖登录与 OIDC SSO、项目概览、资产/用例审核门禁、DDT、测试集并发与草稿试跑、流式运行报告与历史回归对比、自愈回滚、RBAC/审计/运维面板。

## 环境要求
- Windows / Linux
- Python 3.12+ & [`uv`](https://docs.astral.sh/uv/)
- Node.js 20+ & `npm`（开发或构建前端时使用）
- Docker & Docker Compose（生产集群容器化部署：PostgreSQL 16 + Redis 7）或 Kubernetes 1.26+（参考 `deploy/k8s/`）

## 快速开始

### 1. 本地开发与一体化运行（离线 SQLite + 内存协同回退）
```powershell
copy .env.example .env
uv sync
cd frontend && npm install && npm run build && cd ..
uv run alembic upgrade head
uv run python -m uvicorn api_pilot.main:app --app-dir src --reload
```
默认访问 `http://127.0.0.1:8000`；如需前端 HMR 可另开终端在 `frontend/` 执行 `npm run dev`（访问 `http://127.0.0.1:5173`）。

### 2. 企业级生产 Docker Compose 部署（PostgreSQL 16 + Redis 7 + API + Worker）
```bash
cp .env.production.example .env.production
# 修改 .env.production 中的 POSTGRES_PASSWORD、APIPILOT_SECRET_KEY、APIPILOT_ENCRYPTION_KEY、INITIAL_ADMIN_PASSWORD 与 LLM_API_KEY
docker compose --env-file .env.production up -d --build
```
- `migrate` 服务自动执行 `alembic upgrade head`；`api` 服务以 `RUN_DISPATCH_MODE=worker`（固定 `--workers 1` 对齐进程内指标，横向扩多副本）无状态启动；`worker` 服务运行 `api-pilot worker --concurrency 4 --enable-scheduler`。
- Kubernetes 生产清单模板见 `deploy/k8s/`（含 ConfigMap/Secret 模板、API/Worker Deployment、HPA 与 TLS Ingress）。
- 完整上线配置、密钥轮转、备份恢复、监控告警与故障排查步骤见 [生产部署与运维 Runbook](docs/PRODUCTION_RUNBOOK.md)。

### 3. 启动内置电商靶场服务（可选演示/联调）
```powershell
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001
```

### 4. 无头 CLI 与 CI/CD 集成
支持零数据库 GitOps 模式（`run-yaml` / `run-bundle`）、远程 API Token 触发模式（`trigger --api-token`）与 LLM 质量基准评测（`eval-llm`），详见 [CI/CD 集成指南](docs/CI_CD.md)：
```powershell
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" --base-url http://127.0.0.1:8001 --var env_tag=ci --timeout 120 --junit-out reports/junit.xml --html-out reports/report.html
uv run api-pilot trigger --server http://127.0.0.1:8000 --suite-id 1 --env-id 1 --api-token ap_live_xxx --junit-out reports/junit.xml
uv run api-pilot migrate --status
uv run api-pilot eval-llm --min-score 0.80 --report-out reports/eval.json --report-md reports/eval.md
uv run api-pilot eval-llm --scenario rbac --llm-mode mock --min-score 0.95
uv run api-pilot eval-llm --scenario all --llm-mode mock --min-score 0.95
```

## 质量检查与验收

一键运行全套检查（`ruff` + `mypy` + `pytest` + 前端 `lint` / `test` / `typecheck` / `build`）：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```
