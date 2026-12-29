# 更新日志（Changelog）

本文件遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/) 规范，版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

---

## [1.1.0] - 2026-12-29

生产环境高可用加固与开源项目标杆化正式版（Tag: `v1.1.0`，纯 Alembic 单轨数据库基线 **`V017`**）。

### 生产级高可用加固与开源治理（2026-12-29，ADR-049）

#### Added
- **独立在线备份 CLI 与 K8s 备份 CronJob**：新增第 17 个 CLI 子命令 `api-pilot backup`（输出归档路径与 SHA-256，与 `restore-backup` 对称），配套 [backup-cronjob.example.yaml](deploy/k8s/backup-cronjob.example.yaml)（独立 RWO PVC + `apipilot-sa` 最小权限上下文）与 `apipilot-backup-netpol` / `apipilot-migrate-netpol` 网络隔离策略。
- **生产长稳压测签收脚本与开源社区完备套件**：新增 [scripts/soak_test.py](scripts/soak_test.py)（零额外依赖异步压测 + `/health/ready` 与 `/metrics` 水位采集）、Linux/macOS 一键验收脚本 [scripts/verify.sh](scripts/verify.sh)、[Makefile](Makefile)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、GitHub Issue/PR 表单模板及 `.github/dependabot.yml`。
- **PEP 517/621 可独立运行发行包与供应链证明**：[pyproject.toml](pyproject.toml) 补齐 `hatchling` 构建系统、Apache-2.0 元数据、显式 `websockets>=14.0` 依赖，并随 Wheel 分发 `_alembic_assets/`（同时保持源码树 `T17-0` Fail-Fast 契约）；CI/Release 新增干净虚拟环境 Wheel 安装冒烟、PG16 全量 Phase 26~34 回归、Docker Buildx SBOM/Provenance 证明与可选 PyPI OIDC Trusted Publishing。
- **前端 `vue-i18n` 中英双语底座与 44 项动态函数全量对齐**：补齐 `templateCatalog.ts` 缺失的 6 项加解密/签名函数对齐后端 44 项；引入 `vue-i18n`（默认 `zh-CN` 零破坏既有测试）联动 Naive UI 双语包与顶栏 `ZH / EN` 实时切换，首期完成主壳层、导航、命令面板、用户菜单、登录页、404 与通用组件双语化。

#### Changed
- **PostgreSQL 连接池超时与长耗时维护豁免**：为 PG 引擎注入 `pool_timeout`、`connect_timeout`、TCP Keepalive、`statement_timeout`（默认 30s）与 `idle_in_transaction_session_timeout`（默认 60s）；全量豁免 Alembic 迁移（含 `external_conn`）与大库备份/恢复；逻辑快照备份先 `SET TRANSACTION` 再 `SET LOCAL` 清零超时并在 `tar.gz` 压缩前即刻释放事务；过期日志清理改为 500 条按主键分批删除。
- **27 条异步路由短连接化与 API Token 写节流**：新增透明兼容 `dependency_overrides` 的 `run_in_db_thread` 与 `get_current_principal_detached` / `require_superadmin_detached`，12 条高频异步路由彻底移除长 DB `Session`（关闭前强制转 Pydantic、严守先 RBAC 后限流与先鉴权后读体防 DoS），其余 15 条全量确保 `await` 前零事务滞留；API Token `last_used_at` 改为基于 `token_hash` 的 60s 节流 + 条件原子更新。
- **K8s / 容器 / 反代生产基线对齐**：移除 `ingress.yaml` 中默认被禁用的 `configuration-snippet` 拆为独立 `/metrics` 隔离 Ingress；补齐 `/tmp` `emptyDir.sizeLimit`、`migrate-job` `activeDeadlineSeconds`、Worker `topologySpreadConstraints`、`HPA` 缩容稳定窗与反代 `300s` 超时对齐；`Dockerfile` 锁定 `uv==0.13.4` 并新增 `ARG INSTALL_GRPC=false` 按需构建参数。
- **文档净化与历史过程文档归档**：清理全仓 16 处本机绝对路径与 1 处断链，同步更新 `MCP_INTEGRATION.md`（10 工具 + 正向代理/中间件）与 `CI_CD.md`（17 子命令 + Actions v7），将历史阶段计划归档至 `docs/archive/`。

#### Fixed
- **最小权限子进程隔离**：通过 `strip_dsn_credentials` 在向隔离执行子进程 `stdin` 传递防自查拓扑前彻底剥离平台 PG/Redis 明文密码。
- **无 RWX 存储多副本状态分裂**：新增 `BACKUP_STORAGE_SHARED`（`worker + false` 时备份 API 显式返 `503` 防跨 Pod 404），并在每台 Worker 中周期独立运行 `prune_local_orphan_run_dirs` 回收本机 `/data/runs` 孤儿目录。
- **生产启动门禁与前端指纹防护**：`validate_production_baseline` 阻断 `CHANGE_ME` DSN/Redis 与模板占位 `LLM_API_KEY`（保留纯 Web UI 加密模型配置合法路径）；前端改用构建期 `__APP_VERSION__` 常量渲染版本并修正登录页过时的 `33 类` 断言文案为 `45 类`。

### Phase 27 ~ Phase 35 核心功能演进（纳入 v1.1.0）

> 数据库基线演进：`V014` → `V015`（领域上下文与任务级模型路由）→ `V016`（`pre_vars` / `pre_var_presets` / `helper_hooks`）→ **`V017`**（`post_vars`），全程纯 Alembic 单轨、前向不可假回滚。

#### Added
- **Phase 27 — 原生 MCP Server 与无侵入回环录制代理**：基于官方 `mcp` SDK 构建严格 Thin HTTP Wrapper 的 MCP Server（首批 8 工具，`stdio` / 可选 `streamable-http`）；新增纯用户态 `api-pilot record` 回环反向代理与 Nginx/JSON 访问日志转 HAR 1.2，零新增依赖且不覆盖权威 OpenAPI 元数据。
- **Phase 28 — 持久化领域上下文、5 槽位模型分层路由、异步自愈与安全草稿试跑分流（`V015`）**：项目级/端点级 `domain_context` 与 Token 预算裁剪注入；`llm_task_routes` 支持 `generate_fast` / `generate_standard` / `generate_flow` / `diagnose` / `repair` 5 槽位模型路由；异步修复提案任务；`cases/triage-trial` 安全试跑分流（R1~R3 高危写操作零发包隔离）；`eval-llm --domain-context-mode` 消融对比。
- **Phase 29 — 声明式 `pre_vars` 管道、受控外部 HTTP Helper Hook 与代码逃生舱（`V016`）**：新增 `pre_vars` / `pre_var_presets` / `helper_hooks` 数据列与三态步骤（`expr` / `preset` / `helper`）；模板防 DoS 护栏、敏感值全链路脱敏与 Helper 连通性自检 API；白名单纯函数扩展至 37 项；独立 `pytest + httpx` 导出预留 `hooks.py` 本地扩展逃生舱。
- **Phase 30 — 原生 SSE 流式 HTTP 与轻量 GraphQL（零迁移）**：新增 `stream_mode="sse"` 流式消费与 5 类 SSE 断言、`specs/graphql_parser.py`（Introspection JSON / SDL）、5 个 GraphQL 契约入口与声明式 GraphQL 请求；断言扩展至 38 类，卫生管线扩展至 20 条（新增 `H20_graphql_errors_guard`）。
- **Phase 31 — 核心千行巨石文件二次绞杀者拆包（零迁移）**：`ai_job_service.py` → `services/ai_jobs/`、`case_runner.py` → `case_helpers.py` + `case_loops.py`、`pytest_exporter.py` → `services/pytest_export/`；保留薄 Facade 与对象身份一致，新增防回潮行数门禁测试。
- **Phase 32 — 原生 WebSocket 全链路与可选 gRPC Unary 适配器（零迁移）**：`WebSocketSpec` 多步会话、`websockets 17.4` 传输层（SSRF IP Pinning / `proxy=None` / 禁重定向）、4 类 WebSocket 断言使总数达 **42 类**；新增可选依赖组 `api-pilot[grpc]`、`specs/grpc_reflection.py` 与 `engine/grpc_transport.py`（仅 Unary，流式明确忽略）。
- **Phase 33 — 无侵入流量录制增强与 MCP 协同闭环（零迁移）**：`record --mode forward` 正向多目标代理（`CONNECT 501`、回环白名单与元数据封禁）、`flow_synthesizer` 跨请求自动串联（`--synthesize-flow`）、`ApiPilotRecorderMiddleware` 零依赖 ASGI 录制中间件；新增 `POST /api/v1/projects/{pid}/import/har-to-mocks`、`record --as-mock` 与 MCP 第 9 工具 `import_recorded_har`。
- **Phase 34 — 响应后置管道 `post_vars`（`V017`）、Helper 脚手架与只读仓库上下文同步**：
  - 纯 Alembic 单轨 `V017` 为 `test_cases` 新增 `post_vars` 列；支持 `when` 条件、`_resp_*` 只读元变量与敏感脱敏；新增 `var_eq` / `var_contains` / `var_jsonpath_eq` 3 类断言，断言总数达 **45 类**；
  - 白名单纯函数补齐 7 项（`$b64_decode`、`$json_dumps`、`$regex_extract`、`$aes_cbc_decrypt`、`$aes_gcm_decrypt`、`$sm4_cbc_decrypt`、`$hmac_sha256_b64`），总计 **44 项**，全程零 `eval`/`exec`；
  - 新增 `api-pilot init-helper` 一键生成可运行本地 Helper 微服务脚手架；
  - 新增纯静态只读 `context_sync/`（Python AST + TS/Java/Go 线性正则，零代码执行）、`api-pilot sync-context` CLI 与 MCP 第 10 工具 `sync_domain_context`，MCP 工具边界收敛为 **10 个核心工具**。
- **Phase 35 — 开源门面与工程文档全量同步对齐至 `V017`**：README 中英双语同步最新能力数字与真实截图内嵌预览，补齐 `ARCHITECTURE.md` 三张架构图、`DECISIONS.md` ADR-045~048、`SPEC.md` 4.25~4.28 与 CHANGELOG 里程碑。

#### Changed
- 数据库迁移连续演进 `V015 → V016 → V017`，SQLite 与 PostgreSQL 双库离线 `alembic upgrade head --sql` 保持零报错、零 `VALUES (NULL`。
- 卫生护栏由 19 条扩展至 **20 条（`H1~H20`）**；断言由 33 类扩展至 **45 类**；白名单纯函数扩展至 **44 项**；MCP 工具由 8 个扩展至 **10 个**。
- `api-pilot record` 由单一反向代理扩展为反向代理 / 正向多目标代理 / 访问日志导入 / 自动串联 / HAR 转 Mock 全链路入口。

#### Fixed
- 领域上下文注入后 `eval-llm` `ticketing` 场景缺陷召回率由 `0.50` 提升至 `1.00`（`+50%`）、F3 终态越权 2xx 精确归因为 `real_bug` 禁修，全场景 `overall_score=1.00`、健康版误报率 `0.0%`。
- 修复录制代理开放代理与 HTTPS 隧道风险（强制回环监听、`CONNECT 501`）；修复 `post_vars` 敏感值、`_resp_*` 元变量与自愈补丁的越权/明文回显风险。

### Phase 26（2026-12-27）历史条目

#### Added
- **全站前端设计系统升级与全局命令面板**：引入 `tokens.css` 浅/深双主题精密工程令牌、`PageHeader` / `HttpMethodBadge` / `EmptyState` 高复用基础组件及 `Ctrl+K` / `Cmd+K` 全局命令面板（支持跨页面、项目、环境与快捷操作检索及 IME 防误触）。
- **声明式用例卫生规则管线（`services/hygiene/`）**：显式注册全部 19 条卫生规则（`H1`~`H19`）的 `id`、`stage: pre|post`、`order`、`scope: batch|case` 与适用条件，并补齐规则顺序与不变量契约单测。
- **全栈审计回归安全网**：新增后端全栈审计回归套件 `tests/test_audit_remediation_regressions.py` 与浏览器 E2E 回归 `frontend/e2e/audit_remediation.spec.ts`，纳入 CI PostgreSQL 16 回归流水线。
- **开源发布最小完备包**：补齐 `LICENSE`（Apache-2.0）、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`、`docs/ARCHITECTURE.md`（含 Mermaid 总体部署、AI 自愈管线与安全纵深图）及中英双语 `README.md` / `README_EN.md`。

#### Changed
- **核心巨石文件绞杀者拆包（100% 保持外部符号与测试兼容）**：
  - `src/api_pilot/services/case_hygiene.py`（原 2274 行）拆包为 `src/api_pilot/services/hygiene/{helpers,auth_rules,assertion_rules,payload_rules,structure_rules,pipeline}.py`，原文件保留薄 Facade 重导出。
  - `src/api_pilot/engine/test_executor.py`（原 2283 行）抽离 `case_runner.py`（单用例与 DDT/`for_each`/`repeat`/`poll_until` 迭代编排）与 `suite_runner.py`（套件依赖调度与无状态并发循环），主入口瘦身至 266 行并保持 `monkeypatch` 穿透与只读 `-B` 双入口兼容。
  - `src/api_pilot/cli.py`（原 1450 行）按子命令域拆为 `src/api_pilot/cli/{common,run_cmd,yaml_cmd,ops_cmd,__init__,__main__}.py`。
  - `frontend/src/components/layout/AppShell.vue`（原 1181 行）抽离 `AppEnvSwitcher.vue`、`AppUserMenu.vue`、`AppSidebar.vue` 三个高内聚子组件。
- **全站 16 个前端视图与信息架构重构**：统一 4 大测试生命周期侧边栏分组、重构 `LoginView` 与 `DiagnosisCard`、增补项目广场实时检索与响应式吸右列守卫。

#### Fixed
- **全栈安全、并发状态机与 CI/运维加固**：
  - 拦截 PostgreSQL 嵌套块注释词法脱同步攻击并强制 `prepare_threshold=0` Extended Query；修复深层 YAML/JSON 递归、有界嵌套量词 ReDoS 与 SIIT/NAT64 IPv6 嵌入地址 SSRF；
  - 修复嵌入式调度器线程池派发竞态、完善 `TestRun` / `AiGenerationJob` 终态 CAS 防复活与孤儿 Worker 写回护栏；
  - 修复前端冷启动 `/login?oidc_code=...` 闪现、尾页删空自动回退有效末页与筛选重置防双发；
  - 加固 `release.yml` 最小权限与发版前安全审计、消除 `llm-eval.yml` 表达式注入、对齐容器只读根文件系统冒烟与 Alembic `0001` 离线基线 SQL。

---

## [1.0.0] - 2026-12-26

首个生产可用企业级正式版（Tag: `v1.0.0`，数据库迁移收敛至纯 Alembic 单轨 `V014`）。

### Added
- **分布式架构与数据库双引擎（`V008` ~ `V014`）**：
  - 支持 PostgreSQL 16（`JSONB` + `SELECT ... FOR UPDATE SKIP LOCKED`）与 SQLite 3.x 双引擎；用例与 DDT 数据文件收敛为数据库单一事实源（DB SSOT）；
  - 独立 `api-pilot worker` 分布式执行与定时调度进程池、Redis 7 Lua 滑动窗口限流/分布式锁/Pub-Sub 取消广播、NDJSON 字节偏移流式增量入库、增量续跑（`rerun-incomplete`）与无状态并发执行；
  - 持久化异步 AI 生成与批量失败诊断任务中心（`ai_generation_jobs`）、模型级推理治理参数（`timeout_seconds`、`reasoning_effort`、`max_tokens`、`temperature`）与跨请求 LLM 断路器。
- **专业 QA 核心能力与极致调试工作台**：
  - 断言体系扩展至 **33 类**（含列表/集合/正则/类型/二进制 SHA-256/重放一致/`jsonpath_in`）；提取扩展至 6 源与 4 种匹配模式；内置 10 个零新依赖企业级加密/签名函数（AES-CBC、SM3、SM4-CBC、RSA-OAEP/PSS/PKCS1、JWT、`$canonical_json`）与纯 AST `$calc`；
  - 多角色身份槽位 `auth_profiles`（惰性握手、并发单飞 401 刷新、并行零串权与自动角色推断绑定）；
  - 声明式只读 PostgreSQL / SQLite / Redis 数据校验器 `data_checks`；
  - HAR 1.2 流量导入、多文件 OpenAPI `.zip` 跨文件 `$ref` 合并、CSV/Excel `.xlsx` 表格化 DDT 导入导出、项目级无状态契约 Mock 网关（`/mock/{pid}/...` + 可轮转持久化 Mock Token）；
  - 防代码注入的独立 `pytest + httpx` ZIP 代码包导出（`api-pilot export-pytest`）；
  - 交互式单用例双栏试跑、响应 JSON 树点选提取/断言、独立多 Tab 快速调试工作台（`/projects/:pid/debug`）、飞书/钉钉/企业微信机器人通知卡片与多级模块目录树。
- **AI 反幻觉质量体系与双版本差分评测**：
  - 上线隔离实测响应探测（`response_probe`）、逐条校验定向局部修复、Prompt 专用巨型 Schema 智能裁剪器、三态鉴权姿态判定与 **19 条确定性卫生护栏（H1 ~ H19）**；
  - 高危破坏性写操作识别 SSOT（R1/R2/R3）与全入口审批 HTTP `409` 防线；
  - 套件级 `setup_failure_policy`（`fail_fast | dependents_only` 精准变量依赖传递闭包）与默认鉴权槽位故障隔离；
  - 多场景双版本差分黄金评测基准 `api-pilot eval-llm`（覆盖 `ecommerce`、`ticketing`、`rbac`、`all` 及 `--report-md` 中文报告）。
- **企业级安全、OIDC SSO 与集群可观测运维**：
  - OIDC / OAuth2 + PKCE 单点登录（一次性 `oidc_code` 交换 + Cookie 防 Login CSRF）；
  - 建连期 `httpcore` IP Pinning SSRF 防护、全链路响应/报错/LLM/导出脱敏、POSIX 子进程 `RLIMIT` 资源边界与压测防 OOM 工作池；
  - `/metrics?scope=process|cluster|all` 分域指标与预置 Grafana 监控大盘模板；跨方言逻辑快照与 PG `--single-transaction` 灾备恢复；完整 Docker Compose、Kubernetes 清单、Playwright 黄金路径安全网与生产运维手册（`docs/PRODUCTION_RUNBOOK.md`）。

### Changed
- `V008+` 彻底收敛为纯 Alembic 单轨迁移，并启用 `transaction_per_migration=True`、PG 咨询锁与不可假降级前向护栏。
- 统一 Swagger 2.0 单文件上传解析路径与 URL/ZIP/Diff 保持一致。
- 生产态默认开启 `AUTH_ENABLED=true`、`ALLOW_PRIVATE_NETWORK_URLS=false` 与完整启动基线 Fail-Fast 门禁。

---

## [0.8.0-single-node] - 2026-12-08

单机生产基线版本（Tag: `v0.8.0-single-node`，涵盖 MVP 至 Phase 7 全部核心能力）。

### Added
- **核心引擎与多源资产**：OpenAPI 3.x / Swagger 2.0 / cURL / Postman 导入与字段级契约 Diff 影响分析；八大要素标准化 `TestCaseSpec`；Pytest 隔离子进程执行引擎、安全白名单动态函数、5 源变量提取与 `setup`/`main`/`teardown` 阶段编排；深层 Schema 遍历 + IPOG Pairwise DDT 与 7 态双指标覆盖率。
- **AI 闭环**：动态云端 `llm_configs`（兼容 DeepSeek 等 OpenAI 协议）与离线 `LLM_MODE=mock`；7 类根因 AI 诊断（`real_bug` 硬锁禁修）与受控增量修复提案（Unified Diff + 隔离前置回放验证 + `case_revisions` 一键回滚）。
- **单机生产化与前端工作台**：Vue 3 + TypeScript + Naive UI 完整工作台；多用户认证、JWT `token_version` 即时吊销、项目级 RBAC、CI API Token 与不可变审计日志；AES-256-GCM（`enc:v2:`）静态加密与 `rotate-key`；SQLite 在线热备与 `restore-backup` 恢复闭环；单机 5 段 Cron 定时回归、趋势/Flaky 雷达、无头 CLI（`run`/`run-yaml`/`run-bundle`/`trigger`）、JUnit XML/离线 HTML 报告与多阶段 `Dockerfile`。

### Fixed
- 修复 Windows `ProactorEventLoop` 子进程传输关闭告警并启用 `PytestUnraisableExceptionWarning` 报错门禁。

[Unreleased]: https://github.com/dh-7/api-pilot/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/dh-7/api-pilot/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/dh-7/api-pilot/compare/v0.8.0-single-node...v1.0.0
[0.8.0-single-node]: https://github.com/dh-7/api-pilot/releases/tag/v0.8.0-single-node
