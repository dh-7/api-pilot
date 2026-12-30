# ApiPilot 系统架构设计（ARCHITECTURE.md）

本文档阐述 ApiPilot 的分布式总体分层架构、AI 生成与 20 条卫生护栏及受控自愈闭环、企业级纵深安全防御体系，以及核心源码目录组织。关于详细接口契约与数据表定义，请参见 [docs/SPEC.md](SPEC.md)；历史架构决策请参见 [docs/DECISIONS.md](DECISIONS.md)。

---

## 1. 总体分层与分布式部署架构

ApiPilot 支持 **零外部中间件单机模式**（`RUN_DISPATCH_MODE=embedded` + SQLite + 进程内协同器，便于本地调试与离线验证）与 **无状态集群生产模式**（`RUN_DISPATCH_MODE=worker` + PostgreSQL 16 + Redis 7 + 多副本 API + 独立 Worker 进程池）。

```mermaid
flowchart TB
    subgraph Clients["客户端与 CI/CD 入口"]
        WebUI["Vue 3 + Naive UI 工作台 (SPA)"]
        CLI["无头 CLI (api-pilot run / run-yaml / record / sync-context / init-helper / eval-llm)"]
        MCPClient["AI Coding 客户端 (Cursor / Claude Code / Antigravity)"]
        Webhook["CI/CD Webhook 触发器"]
    end

    subgraph ControlPlane["无状态控制面 (FastAPI API 集群)"]
        Auth["认证与 RBAC / OIDC PKCE / API Token"]
        API["REST API 路由层 (/api/v1/*)"]
        MCPServer["MCP Server (Thin HTTP Wrapper, 10 Tools)"]
        MockGW["契约 Mock 网关 (/mock/{pid}/*)"]
        Specs["规范解析层 (specs/: OpenAPI / Swagger / GraphQL / HAR / Postman / cURL / gRPC Reflection)"]
        AISvc["AI 编排服务 (ai_gen / hygiene H1~H20 / domain_context / 5 槽位路由 / ai_diagnoser / ai_repairer / draft_triage)"]
        Recorder["录制与上下文同步 (recorder 反代/正向/ASGI 中间件 + context_sync 只读仓库扫描)"]
    end

    subgraph StateLayer["持久化与协同底座"]
        PG["PostgreSQL 16 (JSONB / SKIP LOCKED / Alembic V018) 或 SQLite"]
        Redis["Redis 7 (Lua 限流 / 分布式锁 / 取消广播 / Worker 心跳)"]
        LLM["外部 OpenAI 兼容 LLM (或离线 Mock)"]
    end

    subgraph ExecPlane["隔离执行面 (api-pilot worker 进程池)"]
        Worker["分布式 Worker (独立心跳 / 租约续期 / 定时调度)"]
        Subproc["隔离子进程 (pytest -B / python -B -m + stdin 注入)"]
        Engine["核心执行引擎 (suite_runner / case_runner / case_helpers / case_loops / http_transport SSE / ws_transport / grpc_transport / env_auth / pre_vars+post_vars / load_runner / data_checker / 45 类断言)"]
        Target["被测业务 API 与只读外部数据源 (PG/SQLite/Redis)"]
    end

    WebUI --> Auth
    CLI --> API
    CLI --> Recorder
    MCPClient --> MCPServer
    MCPServer --> API
    Webhook --> API
    Auth --> API
    API --> Specs
    API --> AISvc
    API --> PG
    API --> Redis
    MockGW --> PG
    Recorder --> API
    AISvc --> LLM
    AISvc --> Subproc
    Worker --> PG
    Worker --> Redis
    Worker --> Subproc
    Subproc --> Engine
    Engine --> Target
```

### 核心设计要点
1. **DB 单一事实源（DB SSOT）**：测试用例与 DDT 数据集统一持久化在关系型数据库中；YAML 与 Bundle v2.0 仅作为 GitOps 无头执行与可移植导入导出载体，避免磁盘与数据库双向覆写漂移。
2. **PostgreSQL `SKIP LOCKED` + 租约心跳**：`worker` 模式下 API 仅写入 `pending` 任务记录，Worker 通过行锁抢占执行并由独立协程持续刷新租约与健康文件；任何节点崩溃或优雅停机均按 CAS 状态机收口为 `interrupted` 且保留已完成结果。
3. **NDJSON 字节偏移流式入库**：子进程每完成一条用例即追加写入 NDJSON 行，主控侧按 `"rb"` + `seek()` 字节偏移增量落库，消除大套件 O(N²) 重读与中途取消丢结果问题。
4. **纯 Alembic 单轨演进至 `V018`**：数据库统一由 Alembic 单轨托管，最新基线 `V018` 补齐列宽对齐、唯一/部分唯一索引与 `JsonVariant(none_as_null=True)` 历史 `'null'` 清洗（前序 `V017` 在 `test_cases` 引入响应后置变量管道 `post_vars`）；PostgreSQL 与 SQLite 双库离线 SQL 导出均保持清洁可重放。

---

## 2. AI 生成、20 条反幻觉卫生护栏与受控自愈闭环

ApiPilot 拒绝让大模型直接生成可执行代码，而是围绕标准化声明式契约 `TestCaseSpec` 构建“生成 → 实测探测 → 20 条卫生护栏 → 审核门禁 → 安全草稿试跑分流 → 隔离执行 → 7 类诊断 → 异步受控自愈回滚”全闭环：

```mermaid
flowchart LR
    SpecIn["接口/GraphQL 契约 + 描述 + 基线请求 + 脱敏环境"] --> Probe["隔离只读实测探测 (response_probe)"]
    SpecIn --> Planner["深层 Schema 遍历 + IPOG Pairwise 覆盖规划"]
    DomainCtx["持久化领域业务上下文 domain_context (sync-context / API / MCP)"] --> Planner
    DomainCtx --> Gen
    DomainCtx --> Diag
    DomainCtx --> Repair
    Probe --> Gen["LLM 生成与逐条定向局部修复 (5 槽位模型分层路由)"]
    Planner --> Gen

    subgraph HygienePipe["声明式卫生护栏与反幻觉清洗 (services/hygiene/, 20 条 H1~H20)"]
        Pre["Pre 阶段 (10 条): H7 -> H19 -> H9 -> H10 -> H8 -> H11 -> H13 -> H14 -> H18 -> H16"]
        Ground["2xx / 4xx 响应骨架与错误体接地反幻觉清洗"]
        Post["Post 阶段 (10 条): H2 -> H1 -> H3 -> H4 -> H15 -> H6 -> H12 -> H5 -> H17 -> H20"]
        Pre --> Ground --> Post
    end

    Gen --> Pre
    Post --> DraftGate["Draft 审核门禁 + 高危写操作 409 防线"]
    DraftGate --> Triage["安全草稿试跑分流 Triage (R1~R3 零发包隔离 / ready_to_approve / needs_review)"]
    Triage --> Exec["隔离子进程执行 (45 类断言 + pre_vars/post_vars + 44 项纯函数 + 只读 data_checks)"]
    Exec -->|失败| Diag["7 类多维证据 AI 根因诊断 + 非正主键/终态越权边界护栏"]
    Diag -->|real_bug / env_issue / indeterminate| HardStop["强制禁修护栏 (禁止自动放宽用例)"]
    Diag -->|outdated_case / contract_change / invalid_test_data| Repair["异步受控修复提案 (Unified Diff + 高敏字段锁定)"]
    Repair --> Verify["带前置链路回放的隔离沙箱验证"]
    Verify --> Apply["人工确认应用 + case_revisions 版本快照一键回滚"]
```

### 20 条卫生规则声明式分层（`src/api_pilot/services/hygiene/`）
- **前置阶段（`pre`，接地清洗前，10 条）**：`H7`（单接口禁 `setup` 降级）→ `H19`（`auth_profile` 归一化与安全回退）→ `H9`（公开接口误断言 401/403 改写）→ `H10`（标量候选列表转 `jsonpath_in`）→ `H8`（负载断言 `load_profile` 补齐/剥离）→ `H11`（重放断言与 `repeat` 对齐）→ `H13`（`HEAD`/`204`/`205`/`304` 无体保护）→ `H14`（`exists` 非布尔期望规范化）→ `H18`（`body_contains`/`body_not_contains` 错位 `target` 归位清洗）→ `H16`（白名单动态函数补 `$` 前缀）。
- **后置阶段（`post`，接地清洗后，10 条）**：`H2`（单变量异常检查与基线恢复）→ `H1`（创建接口唯一字面量随机化）→ `H3`（实测契约一致补 `json_schema`）→ `H4`（弱异常断言告警与堆栈防泄露补齐）→ `H15`（2xx 合法字段子串冲突豁免）→ `H6`（请求头语法清洗）→ `H12`（环境托管鉴权头去冗与篡改头固化）→ `H5`（未授权用例显式置空注入头）→ `H17`（委托 `case_risk.py` 高危破坏性写操作告警）→ `H20`（GraphQL 正向用例补齐 `jsonpath_exists($.errors, false)`，负向 200 用例提示校验错误体）。
- **协议与执行扩展**：支持原生 SSE 流式 HTTP、轻量 GraphQL（Introspection/SDL）、原生 WebSocket 与可选 gRPC Unary 适配器；断言扩展至 **45 类**（含 SSE/WebSocket/变量断言）；白名单动态纯函数共 **44 项**（零 `eval/exec`）；声明式 `pre_vars`/`post_vars` 管道支持 `when` 条件与受控外部 HTTP Helper Hook。

---

## 3. 企业级纵深安全防御架构

```mermaid
flowchart TD
    Req["外部 HTTP 请求 / CI 触发 / 定时任务 / MCP 调用"] --> Layer1

    subgraph Layer1["第一道防线：身份、权限与入口限流"]
        A1["本地 JWT (token_version 吊销) / OIDC PKCE / 项目 API Token / MCP ap_live_ Token"]
        A2["项目级 RBAC (admin / maintainer / viewer) + 不可变审计日志"]
        A3["Redis Lua 滑动窗口限流 + 生产启动 Fail-Fast 门禁"]
    end

    Layer1 --> Layer2

    subgraph Layer2["第二道防线：输入解析与审批边界"]
        B1["有界 YAML 解析器 (防锚点炸弹与深层递归)"]
        B2["流式 ZIP / XLSX / HAR 预检 (防 Zip Bomb / 路径穿越 / 公式注入)"]
        B3["正则 ReDoS 静态拦截 + 高危写操作审批 HTTP 409 防线"]
    end

    Layer2 --> Layer3

    subgraph Layer3["第三道防线：凭证加密与执行沙箱"]
        C1["AES-256-GCM (enc:v2:) 静态加密 + 密钥轮转 CLI"]
        C2["零 eval/exec + 纯 AST $calc + 44 项白名单纯函数 + pre_vars/post_vars 受控管道"]
        C3["隔离子进程 (-B / stdin 密文注入 / 最小白名单 env / POSIX RLIMIT)"]
    end

    Layer3 --> Layer4

    subgraph Layer4["第四道防线：出站网络、数据源与快照隔离"]
        D1["SSRF 防护 + 建连期 IP Pinning + 禁元数据/私网/跨源带头重定向 + WebSocket proxy=None/禁重定向"]
        D2["只读 data_checks (PG READ ONLY / SQLite authorizer / Redis 白名单)"]
        D3["响应/报错/LLM 上下文/导出全链路脱敏 + Mock 网关 CSP sandbox"]
        D4["MCP Thin HTTP Wrapper 零 DB 导入 + context_sync 只读静态扫描零代码执行 + 录制代理回环绑定/CONNECT 501"]
    end
```

---

## 4. 核心代码目录结构

```text
api-pilot/
├── alembic/                       # 纯 Alembic 单轨迁移脚本 (0001_v007 ~ 0012_v018)
├── deploy/                        # Caddy/Nginx TLS 模板、K8s 清单与 Grafana 监控大盘
├── docs/                          # 架构、规格、ADR 决策账本、CI/CD 与生产运维手册
├── frontend/                      # Vue 3 + TypeScript + Naive UI + Pinia 可视化工作台
│   ├── e2e/                       # Playwright 黄金路径与审计回归 E2E 安全网
│   └── src/
│       ├── api/                   # 按领域拆分的 HTTP API 客户端与类型定义 (types/*)
│       ├── components/
│       │   ├── cases/             # 用例双栏编辑器、调试响应树、SSE/WS 时间线与批量治理组件
│       │   ├── common/            # PageHeader / HttpMethodBadge / EmptyState / JsonTreePicker
│       │   ├── endpoints/         # 接口导入（含 GraphQL Tab）、契约 Diff、AI 生成与 Mock 抽屉
│       │   └── layout/            # AppShell / AppSidebar / AppEnvSwitcher / AppUserMenu / CommandPalette
│       ├── stores/                # Pinia 状态管理 (auth / app / project / aiJobs)
│       ├── styles/                # tokens.css 浅/深精密工程设计令牌与主题覆写
│       └── views/                 # 16 个核心业务视图
└── src/
    ├── target_app/                # 内置电商双模式靶场服务（用于 3 分钟体验与差分评测）
    └── api_pilot/
        ├── api/                   # FastAPI 路由与 RBAC 依赖注入
        ├── cli/                   # 无头 CLI 子命令包 (common / run_cmd / yaml_cmd / ops_cmd / mcp_cmd / record_cmd / helper_cmd / context_cmd)
        ├── context_sync/          # 纯静态只读代码仓库业务上下文同步器 (builder / python_ast_scanner / generic_scanner)
        ├── core/                  # 配置、双引擎 DB、迁移账本、Redis 协同、LLM 客户端与 sec/ 安全包
        ├── engine/                # 隔离执行引擎
        │   ├── test_executor.py   # Pytest / -m 双入口薄门面
        │   ├── case_runner.py     # 单用例主流程编排
        │   ├── case_helpers.py    # 响应处理、断言评估、脱敏与 Helper 辅助
        │   ├── case_loops.py      # DDT / for_each / repeat / poll_until 循环编排
        │   ├── suite_runner.py    # 阶段调度、依赖传递闭包、槽位隔离与无状态并发循环
        │   ├── http_transport.py  # 有界请求、安全重试、Cookie 策略与 SSE 流式解析
        │   ├── ws_transport.py    # 原生 WebSocket 多步会话（SSRF IP Pinning / proxy=None / 禁重定向）
        │   ├── grpc_transport.py  # 可选 gRPC Unary 传输适配器（依赖 api-pilot[grpc]）
        │   ├── env_auth.py        # 多角色身份槽位与单飞 401 自动刷新
        │   ├── pre_vars.py        # pre_vars / post_vars 声明式管道与受控外部 HTTP Helper Hook
        │   ├── load_runner.py     # 固定协程池压测与分位指标统计
        │   ├── data_checker.py    # 只读 PG / SQLite / Redis 数据校验器
        │   ├── functions.py       # 零 eval 白名单动态函数 (44 项) 与纯 AST $calc
        │   └── extraction/        # 平衡模板渲染、6 源变量提取与 45 类断言引擎
        ├── mcp_server/            # 原生 MCP Server（Thin HTTP Wrapper，10 Tools，stdio / streamable-http）
        ├── models/                # SQLAlchemy 2.0 ORM 模型（双方言 JsonVariant）
        ├── recorder/              # 本地回环录制代理与流量加工 (proxy / normalizer / har_builder / access_log / flow_synthesizer / asgi_middleware / uploader)
        ├── schemas/               # Pydantic v2 请求/响应与 TestCaseSpec 协议模型
        ├── services/              # 核心业务编排层
        │   ├── ai_jobs/           # 异步 AI 任务中心子包 (exceptions / locks / lifecycle / submitters / executors)
        │   ├── hygiene/           # 声明式 20 条卫生护栏包 (pipeline + 4 领域规则 + helpers)
        │   ├── ai_gen/            # Prompt 构建、三态鉴权姿态、反幻觉接地清洗与生成流
        │   ├── coverage/          # 覆盖率模型、检查点规划与 7 态双指标评估
        │   ├── eval_scenarios/    # 多场景双版本差分黄金评测靶标 (ecommerce / ticketing / rbac)
        │   ├── runner/            # 执行上下文构造、子进程调度、NDJSON 流式读取与终态 CAS
        │   ├── pytest_export/     # 独立 pytest + httpx ZIP 导出子包 (templates / sanitizer / packager)
        │   ├── ai_generator.py    # AI 生成门面
        │   ├── ai_diagnoser.py    # 7 类多维证据根因诊断与非正主键/终态越权边界护栏
        │   ├── ai_repairer.py     # 受控自愈提案、反放宽校验与版本快照回滚
        │   ├── domain_context.py  # 持久化领域业务上下文合并、预算裁剪与注入
        │   ├── draft_triage_service.py # 安全草稿试跑分流（Triage）
        │   ├── case_risk.py       # 高危破坏性写操作识别 SSOT (R1/R2/R3)
        │   ├── pytest_exporter.py # 独立 pytest + httpx 导出薄门面
        │   └── mock_service.py    # 契约 Mock 网关、Mock 桩与 HAR 转 Mock
        └── specs/                 # OpenAPI 3.x / Swagger 2.0 / GraphQL / HAR 1.2 / Postman / cURL / gRPC Reflection 解析器
```
