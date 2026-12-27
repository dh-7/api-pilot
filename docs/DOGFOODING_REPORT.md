# ApiPilot 阶段二真实实战验证报告（DOGFOODING_REPORT）

> **验证日期**：2026-12-19
> **基线 Commit**：`9e03a54`（远程 `ApiPilot CI` 运行 ID `50470449940` **5/5 Job 全绿**，含 PG16+Redis7 与 Docker+Trivy）
> **数据库版本**：`V011`（零 Schema 变更）
> **验证性质**：隔离临时环境（独立 SQLite / `cases/` / `runs/`）+ **真实云端 LLM** + **33 操作多域 REST 业务靶标**（零 Mock 冒充、零污染仓库 `api_pilot.db`）

---

## 1. 测试环境、真实 LLM 与靶标矩阵

| 维度 | 实际配置 |
|---|---|
| **LLM 服务商 / 模型** | `opencode` / `deepseek-v4.1-flash`（`https://opencode.ai/inference/go/openai/v1`，`LLM_TIMEOUT_SECONDS=120`） |
| **Token 预算硬护栏** | `LLM_DAILY_TOKEN_QUOTA=500000` |
| **安全默认边界** | `AUTH_ENABLED=true`、`ALLOW_PRIVATE_NETWORK_URLS=false`（初期未配白名单验证拦截体验，后配 `ALLOWED_TARGET_HOSTS`） |
| **靶标 A（标准多域 REST）** | `WorkFlowHub` 工单与审批协同服务：**25 路径 / 33 操作**（鉴权/用户、项目、工单状态机与幂等键、评论/标签、附件/表单/审批、统计导出），内置 `admin`/`alice`/`bob` 三账号，OpenAPI 3.1 文档完全中性无剧透 |
| **靶标 B（非标准导入）** | HAR 1.2 浏览器抓包文件（含 JS/PNG 静态资源噪音、HTTP/2 伪头、`Authorization`/`Cookie` 敏感头、URL-encoded 表单）、复杂 cURL 命令、`multipart/form-data` 上传与 SHA-256 校验 |
| **靶标 C（5 类注入故障 + V2 变更）** | `F1` 创建工单未校验 `estimated_hours <= 0`；`F2` 普通用户 `bob` 越权读取 `alice` 私密工单（IDOR）；`F3` `closed` 工单非法跃迁回 `in_progress`；`F4` 搜索触发 HTTP 500 与 `Traceback` 堆栈泄露；`F5` V2 契约将 `GET /api/stats/summary` 字段 `open_tickets` 改名为 `open_count` 并为 `POST /api/tickets` 新增必填 `department_code` |

---

## 2. 七项强制量化指标汇总

| # | 评估指标 | 实测值 | 参考基线 | 结论与说明 |
|---|---|---|---|---|
| 1 | **TTFU（配好白名单到跑通首条用例）** | **3.80 s** | — | 导入 33 操作 OpenAPI + `test-auth` 鉴权自检（281ms）+ 首条 `POST /cases/debug` 一次通过；但**默认未放行白名单时直接被 SSRF 拦截**（见摩擦点 #1） |
| 2 | **AI 首次生成可执行率** | **100.0%（30 / 30）** | >= 80% | **超预期达标**。5 核心接口各 5 条 + 1 条 5 步串联流，0 条 `dropped_cases`、0 条 `error`、0 条未解析占位符；30/30 全部按门禁落为 `draft` 草稿 |
| 3 | **健康版误报率（False Positive Rate）** | **26.7%（8 / 30）** | <= 10% | **未达标**。深入拆解后：**4 条**源于 `env.auth_config` 自动注入误伤未授权安全用例、**3 条**源于单环境无法切换 `admin` 角色、仅 **1 条**源于路径参数缺约束猜测（详见第 3 节） |
| 4 | **缺陷检出能力** | 基准集 **4/4（100%）**；AI `fast` 独立生成集 **`true_det=0`** | — | 6 条确定性业务用例在健康版 6/6 全过、故障版精确命中 F1~F4；但 `fast` 档位（每接口 5 条）未深入生成负数工时/跨用户 IDOR/状态机终态回退/崩溃关键词用例 |
| 5 | **AI 根因诊断与自愈闭环** | 诊断准确 **4/5（80%）**；`F5` 自愈 **全闭环成功** | — | `F1`/`F2`/`F4` 均精确判为 `real_bug` 且被硬护栏 **`400` 禁修**；`F3` 被误判为 `invalid_test_data` 并放行 `repair_proposal`（`201`）；`F5` 精确判为 `contract_change` → 生成未放宽 Diff（`$.open_tickets`→`$.open_count`）→ 沙箱隔离 `verify` 通过 → `apply` 入库 → 留存 2 版快照 → `rollback/1` 回滚成功 |
| 6 | **人工审核草稿估算耗时** | **约 8~12 分钟 / 20 条** | — | `draft` 条目结构清晰（3 条由 H3 自动补齐 `json_schema`），但需人工核对“是否缺 `Authorization: ""`”与“角色权限前提”，单条约 25~35 秒 |
| 7 | **Token 消耗与延迟账单** | **71,255 Tokens**（13/13 成功，配额剩余 `428,745`） | <= 500k | Prompt `38,558` + Completion `32,697`；按常见 DeepSeek Flash 单价（约 ¥1~4 / 百万 Token）估算本轮总成本 **不足 ¥0.3**。但单次 `repair` 平均耗时高达 **120.2 秒**（见下表） |

### 分操作类型 LLM 账单明细

| 操作类型 | 调用次数 | Prompt Tokens | Completion Tokens | Total Tokens | 平均耗时 |
|---|---:|---:|---:|---:|---:|
| `generate_cases` | 5 | 19,881 | 15,744 | 35,625 | **34.3 s** |
| `generate_flow` | 1 | 5,396 | 2,900 | 8,296 | **29.2 s** |
| `diagnose` | 5 | 10,610 | 4,693 | 15,303 | **14.4 s** |
| `repair` | 2 | 2,671 | 9,360 | 12,031 | **120.2 s** |
| **合计** | **13** | **38,558** | **32,697** | **71,255** | **39.5 s** |

### 靶标 B（非标准导入与二进制）验证结果
- **HAR 1.2 导入（`HTTP 201`）**：完美过滤 JS/PNG 静态资源、剥离 HTTP/2 `:method`/`:path`/`:authority` 伪头与 `Cookie`、将真实 `Authorization: Bearer eyJ...` 脱敏替换为 `{{access_token}}`，自动生成 2 条带 JSONPath 断言的用例（`TC_HAR_001` 等）并建测试集。
- **cURL 导入（`HTTP 201`）**：传入 `{"command": "..."}` 一次性成功创建端点与用例（注：接口键名为 `command` 而非 `curl_command`）。
- **Multipart 调试**：首次调用失败（`422`）源于调用侧误按嵌套 `{"files": {"file": ...}}` 传参；查阅 `_build_multipart_payload`（[test_executor.py](file:///d:/Projects/api-pilot/src/api_pilot/engine/test_executor.py#L188-L219)）确认协议为扁平键名 `{"file": {"filename": ..., "content_base64": ...}}`。

---

## 3. 健康版 8 条误报深度归因（真刀真枪挖出的核心问题）

| 归因类别 | 条数 | 占比（占全部 30 条） | 代表失败现象 | 真实根因 |
|---|---:|---:|---|---|
| **A. 自动鉴权头覆盖未授权安全用例** | **4** | **13.3%** | `创建/查询/详情/流转-未携带认证凭据被拦截` 预期 `[401, 403]`，实际返回 `201/200/200/409` | `_EnvAuthManager` 虽支持用例显式传 `Authorization: ""` 清除注入头（[test_executor.py](file:///d:/Projects/api-pilot/src/api_pilot/engine/test_executor.py#L310-L315)），但 **AI 生成未授权用例时常直接省略 `Authorization` 头**，导致执行器静默注入合法 `alice` Token，把 4 条正确安全用例跑成误报（甚至可能掩盖真实的未鉴权漏洞！） |
| **B. 单环境鉴权无法承载多角色 RBAC** | **3** | **10.0%** | `审批决策-管理员通过/缺字段/aid=0` 预期 `200/422/[200,422]`，实际全返回 `403` | 环境 `auth_config` 只能配置单个账号（本轮配 `alice` 普通成员），涉及管理员 `admin` 鉴权的接口全部撞上 403 |
| **C. 契约未声明边界导致的合理猜测** | **1** | **3.3%** | `获取单条工单详情-tid为零值边界` 预期 `[200, 422]`，实际返回 `404` | OpenAPI 未声明 `tid >= 1`，模型在 `[200, 422]` 与 `404` 之间猜偏 |

> 若仅消除归因 A（AI 生成未授权用例自动补 `Authorization: ""` + 提示词强约束），本轮误报率立刻从 **26.7% → 13.3%**；再配合多角色变量约定，理论误报率可压低至 **3.3%（1/30）**。

---

## 4. 实战暴露的 Top 5 真实工程/测试摩擦点（按痛感排序）

1. **[P0 体验 & 配额 Bug] 本地代理 Fake-IP（`198.18.0.0/15`）误拦云端 LLM，且拦截前仍虚耗配额记账**
   - 首轮运行本机 Clash/TUN Fake-IP 代理时，`opencode.ai` 被解析到 `198.18.0.84`，`llm_client` 报 `Blocked LLM base_url: resolved to blocked non-global/private IP 198.18.0.84`；
   - **更隐蔽的 Bug**：被 SSRF 拦截且根本没发出的 5 次生成 + 1 次串联 + 5 次诊断，依然往 `llm_usage_logs` 写入了 **`31,841` `prompt_tokens`**（`completion_tokens=0`），虚耗每日 Token 配额！建议阶段 4 将 SSRF 预检前置到配额预占之前（或在拦截失败时回滚/清零预占 `prompt_tokens`）。
2. **[P1 安全用例失真] AI 生成的未授权用例默认被 `env.auth_config` 注入合法 Token**
   - 直接贡献了本轮 **50%（4/8）的健康版误报**。建议阶段 4 在 `case_hygiene.py` / `ai_generator.py` 增加确定性卫生规则（**H5**）：凡标题/覆盖点含未授权/未登录语义或期望 `[401]`/`[401,403]` 且未显式声明 `Authorization` 头的用例，自动注入 `Authorization: ""`（并适配自定义 `inject_header`）以显式禁用环境自动鉴权。
3. **[P1 性能体感] `repair` 单次自愈平均耗时 120.2 秒（输出 9,360 Token）**
   - 对交互式点击「生成修复提案」的测试人员而言，等待 2 分钟无阶段进度非常劝退；且 `reasoning`/输出预算明显偏重。建议阶段 4 为 `repair` 限制合理 `max_tokens` / `reasoning_effort`（或提供轻量异步提案轮询态）。
4. **[P1 契约精度] HAR 导入覆写了已有 OpenAPI 接口的 `summary`/`tags`，且 `openapi/diff` 缺 `breaking` 语义标记**
   - 导入 HAR 后 `GET /api/stats/summary` 与 `POST /api/feedback/form` 的 `summary`/`tags` 被更新，导致后续 `openapi/diff` 产生噪声；且 V2 为 `POST /api/tickets` 新增必填字段 `department_code` 时，返回的 `changed` 项中无顶层 `breaking: true` 布尔字段、`impacted_cases` 列表为空（需核对 `contract_impact` 字段结构对齐）。
5. **[P2 归因边界] 复杂状态机故障 `F3` 被诊断为 `invalid_test_data` 并放行修复**
   - 当真实业务规则未完全写入 OpenAPI（仅在自然语言 `description` 中）时，LLM 有概率把后端状态机 Bug 误判为测试数据无效，本轮准确率 `4/5 = 80%`。这**强有力地印证了项目现有设计原则：必须保留人工审核 Diff 与沙箱验证，绝不能无人值守自动合并修复提案！**

> 顺带印证的体验亮点：`TTFU=3.8s`、33 接口导入流畅、HAR 脱敏与自动断言惊艳、H3 自动补 `json_schema` 非常实用、`F5` 契约漂移端到端自愈与一键回滚一次跑通。

---

## 5. 对阶段三（3A / 3B）与阶段四的优先级校准建议

1. **原计划高度被实测印证、必须照做**：
   - **阶段 3A**：SSRF 中文排障提示（首轮确实直接撞上 `Outbound IP rejected (blocked non-global/private IP 127.0.0.1)`！）、飞书/钉钉/企微通知卡片、多级目录树（`dogfood/faults` 已体现价值）、Playwright 4 条黄金路径安全网。
   - **阶段 3B**：拆解 `CaseFormDrawer.vue` 并默认折叠次级文案、前置「请求与提取」。
2. **根据本轮真实数据新增至阶段四的 Top 4 攻坚项（直接写进 `eval-llm` 新场景）**：
   - **H5 卫生规则**：自动为未授权安全用例补 `headers[inject_header] = ""`，把误报率从 `26.7%` 压回 `<= 13%`；
   - **配额计费修复**：SSRF 校验失败前不扣减 / 失败即清零 `llm_usage_logs` 的 `prompt_tokens`；
   - **`repair` 提速控量**：为 `ai_repairer` 收紧默认推理/输出预算，目标把单次提案耗时从 `120s` 降至 `< 25s`；
   - **HAR 与 OpenAPI 冲突保护 + 多角色 Prompt 模板**：HAR 导入更新既有 OpenAPI 端点时默认保留非空 `summary`/`tags`/`schema`；将 `WorkFlowHub` 风格的多角色 + 状态机 + 契约漂移场景纳入 `api-pilot eval-llm` 黄金评测集。

---

## 6. `V017` 演进后复测与领域上下文消融对比（2026-12-28）

> **验证基线**：数据库 `V017`（Phase 18~34 全部收口：多角色 `auth_profiles` + H1~H20 卫生管线 + 持久化 `domain_context` + 只读仓库扫描器 `api-pilot sync-context` + 5 槽位模型分层路由 + 异步自愈 + 安全草稿试跑分流）。
> **复测命令**：`uv run api-pilot eval-llm --scenario all --llm-mode mock --domain-context-mode compare --min-score 0.90`

| 评估维度 | `V011` 历史实战痛点 | `V017` 演进后机制与复测结果 |
| --- | --- | --- |
| **健康版误报率（FPR）** | `26.7%`（4 条未授权覆盖 + 3 条单角色 403） | 通过 `H5` / `H12` / `H19` 与多角色 `auth_profiles` 自动绑定，全场景（`ecommerce` / `ticketing` / `rbac`）差分基准 **`false_positive_rate = 0.0%`**（22/22 可执行） |
| **复杂状态机缺陷召回（F3）** | 仅黑盒 OpenAPI 时漏测终态跃迁，且诊断将 `F3` 误判为 `invalid_test_data` | `ticketing` 领域上下文消融对比：**`defect_recall` 由 `0.50 → 1.00`（`+0.50`）**，精准检出 `T2_ticket_closed_transition`；F3 状态机归因由 `invalid_test_data` 确定性收敛至 **`real_bug`**（禁自修），`overall_score` 达 **`1.00`**（`+0.125`） |
| **领域规则维护成本** | 需手工撰写状态机与错误码上下文 | 新增纯静态 `api-pilot sync-context --repo <path>`（Python AST + TS/Java/Go 通用扫描器，绝不执行目标代码）与 MCP Tool `sync_domain_context`，自动提取路由、状态机守卫、鉴权依赖与错误码并推送同步 |
| **自愈等待阻塞与草稿审核成本** | `repair` 同步卡等 120s；20 条草稿需逐条人工核查 8~12 分钟 | 5 槽位 `llm_task_routes` 独立控量 + `POST /repair-proposals/async` 异步化接入任务中心 + `POST /cases/triage-trial` 安全草稿分流（R1~R3 高危零发包隔离，`ready_to_approve` 一键批量通过） |
| **协议与无脚本定制边界** | 仅同步 REST；响应私有加密难断言 | 扩展至 45 类断言（原生 SSE / GraphQL / WebSocket + 可选 gRPC）、`pre_vars` + `post_vars` + 44 项纯函数 + `api-pilot init-helper` 本地 Helper 脚手架 + 导出 `hooks.py` 代码逃生舱 |
