# ApiPilot

<p align="center">
  <strong>AI 驱动的企业级接口自动化测试生成、隔离执行、根因诊断与受控自愈平台</strong>
</p>

<p align="center">
  <a href="https://github.com/dh-7/api-pilot/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dh-7/api-pilot/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/dh-7/api-pilot/releases"><img alt="Release" src="https://img.shields.io/github/v/release/dh-7/api-pilot?color=0D9488" /></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-0D9488.svg" /></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-3776AB.svg" />
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg" />
  <img alt="Vue 3 + Naive UI" src="https://img.shields.io/badge/Frontend-Vue%203%20%2B%20Naive%20UI-42B883.svg" />
  <img alt="Zero eval/exec" src="https://img.shields.io/badge/Security-Zero%20eval%2Fexec-1E293B.svg" />
  <img alt="Alembic V017" src="https://img.shields.io/badge/Alembic-V017-0F172A.svg" />
</p>

<p align="center">
  <strong>简体中文</strong> | <a href="README_EN.md">English</a>
</p>

---

**ApiPilot** 面向真实研发与 QA 团队，解决传统 AI 测试工具“**幻觉多、误报高、生成代码不安全、平台强锁定**”四大痛点。平台基于声明式标准化中间协议 `TestCaseSpec`，打通 **OpenAPI / Swagger / GraphQL / HAR / Postman / cURL 资产导入 → 实测探测与 AI 用例生成 → 20 条确定性卫生护栏（H1 ~ H20） → 隔离子进程执行与只读数据校验 → 7 类 AI 根因诊断 → 受控自愈回滚 → 独立 `pytest` 导出** 全生命周期闭环。

## 为什么选择 ApiPilot（4 大核心差异化能力）

1. **AI 受控自愈与 7 类根因诊断（绝不放宽断言掩盖真 Bug）**
   - 聚合契约变更、执行快照、历史趋势、持久化领域业务上下文（`domain_context`）与响应体给出 7 类归因（`real_bug | outdated_case | invalid_test_data | env_issue | network_error | contract_change | indeterminate`）。
   - **硬核护栏**：对 `real_bug`、非正主键零值逃逸（如 `GET /user/0` 返回 200 零值对象）、终态越权 2xx 等真实缺陷**强制禁修**；对可自愈条目输出 Unified Diff、锁定高敏字段/防断言放宽、经**带前置链路回放的隔离沙箱验证**后由人工确认应用，并留存 `case_revisions` 版本快照一键回滚；支持异步修复任务中心与安全草稿试跑分流（Triage，R1~R3 高危写操作零发包隔离）。
2. **20 条声明式反幻觉卫生护栏（H1 ~ H20）+ 持久化领域上下文 + 双版本差分评测**
   - `services/hygiene/` 采用声明式管线（`pre` 10 条 + 2xx/4xx 接地清洗 + `post` 10 条），系统性根治大模型常见幻觉：单接口误标 `setup`、公开接口机械断言 401/403、标量候选列表误用 `jsonpath_eq`、重放序列错配、`HEAD/204/304` 误加 `json_schema`、冗余鉴权头污染、未授权安全用例被自动鉴权覆盖、错位文本断言、非法角色槽位与 GraphQL 正向用例遗漏 `$.errors` 校验等。
   - 支持项目级/端点级**持久化领域业务上下文（`domain_context`）**，并由纯静态只读代码仓库扫描同步器（`api-pilot sync-context`，Python AST + TS/Java/Go，**零代码执行**）自动提取路由、状态机守卫、权限与错误码；内置 5 槽位任务级模型分层路由（`generate_fast` / `generate_standard` / `generate_flow` / `diagnose` / `repair`）。
   - 内置 `api-pilot eval-llm` 双版本差分基准（健康版测误报率、缺陷版测真实检出率，支持 `ecommerce` / `ticketing` / `rbac` / `all` 场景、`--domain-context-mode` 消融对比与 `--report-md` 中文报告）。
3. **零 `eval/exec` 企业级纵深安全基线**
   - 严禁执行大模型生成的任意代码；全部用例以声明式协议经 Pydantic v2 校验并在独立隔离子进程（`-B`、`stdin` 内存注入凭据、最小白名单环境变量、POSIX `RLIMIT`）中运行，支持只读容器根文件系统。
   - 内置 `httpcore` / WebSocket 建连期 IP Pinning SSRF 防护（WebSocket 强制禁代理、禁重定向）、AES-256-GCM（`enc:v2:`）静态加密与密钥轮转、项目级 RBAC + OIDC/PKCE SSO、只读 PostgreSQL/SQLite/Redis 数据校验器（`data_checks`）与高危破坏性写操作审批 HTTP `409` 防线。
4. **无厂商锁定的独立 `pytest + httpx` 导出与 GitOps 无头 CLI**
   - 一键将任意测试集导出为防代码注入、纯数据驱动的独立 `pytest + httpx` ZIP 工程包（`api-pilot export-pytest`），解压即跑，预留 `hooks.py` 本地代码逃生舱，彻底消除平台锁定顾虑。
   - 原生支持无数据库 GitOps CLI（`run-yaml` / `run-bundle`）、远程 CI Token 触发（`trigger`）、本地 Helper 微服务脚手架（`init-helper`）、只读代码仓库上下文同步（`sync-context`）及 JUnit XML / 离线中文 HTML 报告。

---

## 与同类开源项目定位对比

| 维度 | **ApiPilot** | MeterSphere | Bruno / Hoppscotch | Schemathesis | HttpRunner |
| --- | --- | --- | --- | --- | --- |
| **核心定位** | AI 驱动全生命周期接口测试与受控自愈平台 | 重型一站式企业测试管理平台 | 开发者手工 API 调试与协作客户端 | 基于属性（PBT）的 OpenAPI 模糊测试工具 | 面向开发/测开的声明式测试框架 |
| **AI 生成反幻觉能力** | 实测探测 + 20 条声明式卫生护栏 + 持久化领域上下文 + 双版本差分 `eval-llm` | 基础辅助生成 | 无或基础补全 | 无（纯契约 Fuzzing） | 有限实验性能力 |
| **失败诊断与受控自愈** | 7 类归因 + `real_bug` 硬锁禁修 + 沙箱回放验证 + 异步自愈 + 版本回滚 | 无内置受控自愈闭环 | 无 | 仅报错与复现样例 | 无 |
| **执行安全与隔离** | 零 `eval/exec` + 独立子进程 + IP Pinning SSRF + 只读 `data_checks` | JVM 脚本执行（配置较重） | 客户端本地 JS 脚本 | Python 进程内执行 | 支持 Python/Go 钩子代码 |
| **反平台锁定导出** | 原生一键导出可独立运行 `pytest + httpx` ZIP + GitOps YAML + `hooks.py` | 强绑定平台生态 | 原生 Git 文件友好 | CLI/库直接集成 | 原生脚本/YAML 仓库 |
| **部署与运维体量** | 轻量单机 SQLite 到 PG16+Redis7+Worker 平滑扩展 | 需 MySQL/Kafka/MinIO 等重组件 | 桌面端/轻量静态站 | 单 CLI 包 | 单 CLI 包 |

---

## 3 分钟快速体验（内置 `target_app` 靶场）

仓库内置了带有典型业务缺陷（下单库存/非法数量未校验、订单越权查询）的电商靶场服务 `target_app`，可在完全离线（`LLM_MODE=mock`）或接入 DeepSeek / OpenAI 兼容模型下 3 分钟跑通完整闭环。

### Windows（PowerShell 5.1）
```powershell
# 1. 安装依赖并初始化本地 SQLite 数据库（约 1 分钟）
copy .env.example .env
uv sync
uv run alembic upgrade head

# 2. 终端 A：启动内置靶场服务（http://127.0.0.1:8001/openapi.json）
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001

# 3. 终端 B：构建前端（首次）并启动 ApiPilot 工作台（http://127.0.0.1:8000）
Push-Location frontend; npm ci; npm run build; Pop-Location
$env:LLM_MODE = "mock"; $env:AUTH_ENABLED = "false"; $env:ALLOW_PRIVATE_NETWORK_URLS = "true"
uv run python -m uvicorn api_pilot.main:app --app-dir src --port 8000

# 4. 终端 C：直接体验离线双版本差分 AI 黄金评测（30 秒内生成中文 Markdown 报告）
uv run api-pilot eval-llm --scenario ecommerce --llm-mode mock --min-score 0.90 --report-md reports/eval.md
```

### Linux / macOS
```bash
# 1. 安装依赖并初始化本地 SQLite 数据库
cp .env.example .env
uv sync
uv run alembic upgrade head

# 2. 后台启动内置靶场服务（http://127.0.0.1:8001/openapi.json）
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001 &

# 3. 构建前端并启动 ApiPilot（访问 http://127.0.0.1:8000）
(cd frontend && npm ci && npm run build)
LLM_MODE=mock AUTH_ENABLED=false ALLOW_PRIVATE_NETWORK_URLS=true \
  uv run python -m uvicorn api_pilot.main:app --app-dir src --port 8000

# 4. 运行双版本差分 AI 黄金评测并导出中文报告
uv run api-pilot eval-llm --scenario ecommerce --llm-mode mock --min-score 0.90 --report-md reports/eval.md
```

> **快速上手路径**：打开 `http://127.0.0.1:8000` → 新建项目 → 在「环境配置」添加 `http://127.0.0.1:8001` → 在「接口资产 & AI」通过 URL 导入 `http://127.0.0.1:8001/openapi.json` → 一键 AI 生成用例并勾选实测探测 → 编排测试集执行，触发预埋缺陷并体验 7 类根因诊断与受控自愈！
>
> **分发形态说明**：Python Wheel 包（`pip install api-pilot` / `uv tool install api-pilot`）提供 **无头 CLI（`api-pilot`）、MCP Server 与 FastAPI 后端 API**（内置 Alembic 迁移脚本）；完整 **Vue 3 Web 工作台** 推荐使用官方多架构 Docker 镜像（`ghcr.io/dh-7/api-pilot:1.1.0`）或按上方步骤从源码构建 `frontend/`。

---

## 界面预览（UI Screenshots）

### 1. 精密工程工作台与 `Ctrl+K` 命令面板
![工作台与全局命令面板](docs/assets/01-workbench-command-palette.png)

四大生命周期侧边栏、浅/深双主题令牌、全局命令面板与七态契约覆盖率总览。

### 2. 双栏用例即时试跑与响应树点选
![双栏用例调试与响应 JSON 树点选](docs/assets/02-case-debug-json-picker.png)

`Ctrl+Enter` 隔离子进程试跑，悬停响应 JSON 树一键生成提取/45 类断言与 44 项动态函数，支持 SSE / WebSocket 时间线。

### 3. 7 类 AI 根因诊断与受控 Diff 自愈
![AI 根因诊断与受控修复 Diff](docs/assets/03-ai-diagnosis-repair-diff.png)

左侧色条结构化诊断面板、`real_bug` 禁修标识、Unified Diff 审核与隔离前置回放验证。

### 4. 流式执行报告、趋势与 Flaky 雷达
![执行报告、趋势与 Flaky 雷达](docs/assets/04-run-report-flaky-radar.png)

NDJSON 实时执行进度、历史回归差异对比、独立 `pytest` 导出与飞书/钉钉/企微通知。

### 5. 流式协议、WebSocket 调试与领域上下文同步
![SSE/WebSocket 调试与领域上下文视图](docs/assets/05-streaming-ws-domain-context.png)

原生 SSE 事件时间线与 WebSocket 多步会话调试、45 类断言扩展，以及持久化 `domain_context` 与只读代码仓库同步可视化。

---

## 核心能力全景

- **协议覆盖与多源资产**：完整支持 REST/HTTP+JSON、Multipart/Binary、原生 **SSE 流式 HTTP**（`text/event-stream`，TTFB/事件数/聚合文本/末帧 JSON 断言）、轻量 **GraphQL**（Introspection JSON / SDL 契约解析与 Diff、field 级执行、`$.errors` 护栏）、原生 **WebSocket**（多步收发、SSRF IP Pinning / 禁代理 / 禁重定向）与可选依赖组 `api-pilot[grpc]` 的 gRPC Unary 反射适配器；同时支持 OpenAPI 3.x / Swagger 2.0（单文件 / 多文件 `.zip` 跨文件 `$ref` / URL）、HAR 1.2、Postman v2.0/v2.1、cURL 导入，以及字段级契约 Diff 影响分析、项目级无状态契约 Mock 网关（`/mock/{pid}/...`）与可轮转持久化 Mock Token。
- **反幻觉与领域上下文**：**20 条声明式卫生护栏（`H1~H20`）** + **持久化领域业务上下文（`domain_context`）** + **纯静态只读代码仓库扫描同步器（`api-pilot sync-context`，Python AST + TS/Java/Go，零代码执行）** + **5 槽位模型分层路由** + **异步自愈** + **安全草稿试跑分流（Triage）**，配合实测探测、三态鉴权姿态、双版本差分 `eval-llm` 与 7 类根因诊断闭环。
- **AI 生态与流量录制**：严格 Thin HTTP Wrapper 原生 **MCP Server（10 个核心工具）**，含 `import_recorded_har` 与 `sync_domain_context`，支持 `stdio` 与可选 `streamable-http` + 本地回环反代/正向多目标 HTTP 代理（`CONNECT 501`、回环白名单）+ 跨请求流自动串联（`--synthesize-flow`）+ 一键 HAR 转 Mock（`--as-mock`）+ 零依赖轻量 ASGI 录制中间件（`ApiPilotRecorderMiddleware`）。
- **零脚本高扩展执行底座**：**45 类响应与变量断言**、**44 项白名单纯函数**（含 AES-CBC/GCM 加解密、国密 SM3/SM4 加解密、RSA、JWT、ReDoS 安全正则提取）、**`pre_vars` + `post_vars` 前后置声明式管道（`when` 条件）**、受控外部 HTTP Helper Hook + **`api-pilot init-helper` 本地 Helper 微服务一键脚手架** + 导出独立 `pytest + httpx` ZIP 的 `hooks.py` 本地代码逃生舱；同时提供多角色身份槽位 `auth_profiles`（并发单飞 401 刷新 + 故障隔离）、`setup`/`main`/`teardown` 编排与 `setup_failure_policy`、DDT（YAML / CSV / Excel `.xlsx`）、`for_each` / `skip_if` / `repeat` / `poll_until` / 固定协程池压测 `load_profile` 及只读 PG/SQLite/Redis `data_checks`。
- **数据库基线与生产集群**：纯 Alembic 单轨迁移基线 **`V017`**；支持 PostgreSQL 16 + Redis 7 + 无状态 FastAPI API + 独立 `api-pilot worker` 进程池；OIDC / OAuth2 + PKCE 单点登录、项目 RBAC 与不可变审计；`/metrics?scope=process|cluster|all` 与预置 Grafana 大盘；SQLite 热备、PG 事务级备份恢复与跨方言逻辑快照。

---

## 生产集群部署（Docker Compose & Kubernetes）

```bash
cp .env.production.example .env.production
# 修改 POSTGRES_PASSWORD、REDIS_PASSWORD、APIPILOT_SECRET_KEY、APIPILOT_ENCRYPTION_KEY、INITIAL_ADMIN_PASSWORD 与 LLM_API_KEY
docker compose --env-file .env.production up -d --build
```

- `migrate` 一次性容器自动执行 `alembic upgrade head`；
- `api` 无状态服务以 `RUN_DISPATCH_MODE=worker` 启动（可水平扩展多副本）；
- `worker` 运行 `api-pilot worker --concurrency 4 --enable-scheduler` 承载分布式执行、定时回归与自动维护；
- Kubernetes 生产清单（含 `Deployment`、`HPA`、`PDB`、`NetworkPolicy`、`Ingress`、`ServiceMonitor`）见 `deploy/k8s/`，完整上线与运维指南见 [生产部署与运维手册](docs/PRODUCTION_RUNBOOK.md)。

---

## 无头 CLI 与 CI/CD 集成

```powershell
# 1. 零数据库 GitOps 模式直接执行项目 YAML 目录并产出 JUnit / HTML 报告
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" `
  --base-url http://127.0.0.1:8001 --var env_tag=ci --timeout 120 `
  --junit-out reports/junit.xml --html-out reports/report.html

# 2. 远程触发 ApiPilot 服务并等待结果（退出码 0 通过 / 1 失败 / 2 配置错 / 3 超时中止）
uv run api-pilot trigger --server http://127.0.0.1:8000 --suite-id 1 --env-id 1 `
  --api-token ap_live_xxx --junit-out reports/junit.xml

# 3. 导出脱离平台可独立运行的 pytest + httpx ZIP 代码包
uv run api-pilot export-pytest --suite-id 1 --env-id 1 --out reports/suite_pytest.zip

# 4. 数据库迁移检查与多场景 AI 黄金评测
uv run api-pilot migrate --status
uv run api-pilot eval-llm --scenario all --llm-mode mock --min-score 0.95

# 5. 启动薄层原生 MCP Server（供 Cursor / Claude Code / Antigravity 接入，10 个核心工具）
$env:APIPILOT_SERVER_URL = "http://127.0.0.1:8000"; $env:APIPILOT_API_TOKEN = "ap_live_xxx"
uv run api-pilot mcp

# 6. 启动本地回环无侵入 HTTP 反向代理录制（导出去重脱敏 HAR 1.2 并可选推送，不覆盖权威 OpenAPI）
uv run api-pilot record --listen 127.0.0.1:8888 --target http://127.0.0.1:8001 --har-out reports/recorded.har

# 7. 正向多目标代理录制 + 跨请求流自动串联 + 一键 HAR 转 Mock 桩
uv run api-pilot record --mode forward --listen 127.0.0.1:8888 `
  --allow-host api.example.com --har-out reports/recorded.har `
  --synthesize-flow reports/flow_cases.json --as-mock `
  --server http://127.0.0.1:8000 --project-id 1 --api-token ap_live_xxx

# 8. 一键生成可运行的本地私有加解密/签名 Helper 微服务脚手架
uv run api-pilot init-helper --out ./apipilot_helper --name custom_signer --port 8099

# 9. 纯静态只读扫描代码仓库并同步领域业务上下文（Python AST + TS/Java/Go，零代码执行）
uv run api-pilot sync-context --repo ./my-service --dry-run --out reports/domain_context.json
uv run api-pilot sync-context --repo ./my-service --server http://127.0.0.1:8000 `
  --project-id 1 --api-token ap_live_xxx
```

---

## 本地质量验收门禁

```powershell
# Windows 一键验收（ruff + mypy + pytest + 前端 eslint / vitest / vue-tsc / vite build）
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

```bash
# Linux / macOS 一键验收（支持 --fast 快速开发模式）
bash scripts/verify.sh
```

## 文档导航

- 系统架构与安全纵深：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- 需求规格与 API 契约：[docs/SPEC.md](docs/SPEC.md)
- 架构决策账本（ADR）：[docs/DECISIONS.md](docs/DECISIONS.md)
- 生产部署与运维 Runbook：[docs/PRODUCTION_RUNBOOK.md](docs/PRODUCTION_RUNBOOK.md)
- CI/CD 与无头 CLI 指南：[docs/CI_CD.md](docs/CI_CD.md)
- AI Coding MCP 与流量录制指南：[docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md)
- 安全政策与漏洞披露：[SECURITY.md](SECURITY.md)
- 参与贡献指南：[CONTRIBUTING.md](CONTRIBUTING.md)
- 版本更新日志：[CHANGELOG.md](CHANGELOG.md)

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 开源发布。
