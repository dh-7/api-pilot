# ApiPilot 需求规格与架构边界（SPEC.md）

## 1. 项目定位与 GitHub 参考借鉴
`ApiPilot` 是基于大语言模型的自动化接口测试生成、执行、故障诊断与受控自愈平台（包含 FastAPI 后端核心引擎、Vue 3 可视化工作台与无头 CI/CD CLI）。

架构设计借鉴自以下 GitHub 开源实践：
1. **Schemathesis (`specs/` 分层思想)**：将 OpenAPI 3.x / Swagger 2.0 解析、`$ref` 展开与深层 Schema 递归遍历隔离在 `src/api_pilot/specs/` 层，输出统一的内部契约模型与 `contract_hash`，解耦协议格式与执行引擎。
2. **HttpRunner (步骤化 DSL 思想)**：使用声明式 YAML/JSON 用例模型描述 `request`、`extract`（6 源变量提取）、`assertions`（45 类断言）与执行控制原语（`phase`、`depends_on`、`retry`、`poll_until`、`pre_vars`、`post_vars`），支持多接口串联时共享上下文变量 `{{var_name}}` 与 44 项安全白名单动态函数。
3. **TestPilotAI (生成-运行-诊断-受控自愈闭环)**：结合“Pydantic 结构化校验自动重试修复（生成期）”、“7 类多维证据 AI 根因诊断 + `real_bug` 硬护栏（诊断期）”与“Unified Diff + 隔离前置回放验证 + 版本快照一键回滚（自愈期）”，提升用例可用率与维护效率。

## 2. 标准化测试用例中间协议（`TestCaseSpec`）与 YAML 存储
系统唯一真理来源（AI 生成、YAML 文件存储、数据库索引、Pytest 执行均严格遵循此结构），并在原可执行字段基础上完整包含“测试用例八大要素”（用例编号 `case_code`、所属模块 `module`、用例标题 `name`、优先级 `priority`、前置条件 `preconditions`、测试步骤 `steps`、测试数据 `test_data`、预期结果 `expected_result`）：

```yaml
case_code: TC_ORDER_001
module: orders
name: 创建订单-正常下单
case_type: positive
priority: P0
preconditions:
  - 目标环境已就绪且存在可用商品 product_id=1
  - 已通过登录获取有效 {{auth_token}}
steps:
  - 构造包含 product_id=1 与 quantity=2 的下单请求体
  - 携带 Authorization Bearer Token 发送 POST /api/orders 请求
  - 提取 $.data.id 至 order_id 并验证业务状态码与响应时间
test_data:
  headers:
    Authorization: "Bearer {{auth_token}}"
  query: {}
  json_body:
    product_id: 1
    quantity: 2
expected_result: 接口返回 HTTP 200，$.code 为 0 且返回有效订单 $.data.id，响应耗时小于 1000ms
request:
  method: POST
  path: /api/orders
  headers:
    Authorization: "Bearer {{auth_token}}"
  query: {}
  json_body:
    product_id: 1
    quantity: 2
extract:
  - var_name: order_id
    jsonpath: $.data.id
assertions:
  - type: status_code
    target: ""
    expected: 200
  - type: jsonpath_eq
    target: $.code
    expected: 0
  - type: jsonpath_exists
    target: $.data.id
    expected: true
  - type: response_time_lt
    target: ""
    expected: 1000
```
* `case_type`: `"positive" | "boundary" | "negative" | "security" | "performance" | "idempotency"`
* `priority`: `"P0" | "P1" | "P2" | "P3"`
* `phase`: 可选执行阶段 `"setup" | "main" | "teardown"`（默认 `"main"`；`setup` 失败触发 `main` Fail-Fast 跳过，且即使 `main` 阶段用例失败，`teardown` 阶段清理用例仍保证执行）。
* `depends_on`: 可选上游依赖 `case_code` 列表；当任一上游依赖失败或跳过时，当前用例自动标记为 `skipped`。
* `coverage_points`: 可选显式覆盖点标识列表（`list[str]`），贯穿用例、YAML 与执行结果，用于精准计算 7 态覆盖率与双指标（`design_coverage_rate` / `coverage_rate` 与 `verified_pass_rate`）。
* `load_profile`: 可选并发压测配置 `{ concurrency: 1~200, total_requests: 1~5000, timeout_seconds: 1.0~300.0 }`；配置后执行引擎在隔离 Pytest 子进程内以异步协程并发施压并输出 `load_metrics`。
* `request`: 除 `method`、`path`、`headers`、`cookies`（显式请求 Cookie，保持跨用例零 Cookie 污染）、`query`、`json_body` 外，支持互斥可选体 `form_body`（表单键值）、`multipart_body`（声明式表单与内联文件 `{filename, content|content_base64, content_type}`）、`raw_body`（原始文本/畸形 JSON 协议探测报文）与 `graphql`（声明式 GraphQL `{query, variables, operation_name}`，强制 `POST`）、流式配置 `stream_mode: "sse"`（配 `max_events`、`stream_timeout_ms`、`stop_on_data`，与 `load_profile`/`for_each`/`poll_until`/`repeat > 1` 互斥）、单用例 `timeout_ms`（100~300000ms）、重放次数 `repeat`（1~50，默认 1）与 `repeat_rerender`、前置等待 `delay_before_ms`（0~60000ms）、非幂等保护指数退避重试 `retry`（`RetryPolicy`，默认拦截 `POST`/`PATCH` 自动重试并记录 `attempts`）以及异步状态轮询 `poll_until`（`PollConfig`，与 `repeat > 1` 互斥）。
* `extract`: 支持 6 源变量提取 `source`（`"json" | "header" | "cookie" | "regex" | "text" | "binary"`，默认 `"json"`，兼容 `jsonpath`/`expression` 别名；SSE 场景支持 `source="text", expression="sse_concat"` 提取聚合文本及 `source="json"` 提取末帧 JSON）与 `required`、`default`、`sensitive` 选项。
* `assertions[].type`: 支持 **45 类**标准断言，涵盖状态码与响应结构、数值/数组/类型/正则、Header/Body/Binary、压测与重放一致性、5 类 SSE 流式断言、4 类 WebSocket 断言与 3 类变量断言（`var_eq`、`var_contains`、`var_jsonpath_eq`）；其中 `json_schema` 缺省 `expected` 时自动复用关联 `api_endpoints.response_schema` 且支持按 `error_responses` 匹配非 2xx 错误体，`body_not_contains` 防敏感/堆栈泄露。
* 动态占位符与安全白名单函数（零 `eval`/`exec`，平衡大括号扫描器支持嵌套变量，共 **44 项**）：涵盖随机/时间/UUID、编码与哈希、AES-CBC/GCM、SM3/SM4-CBC、RSA-OAEP/PSS/PKCS1、JWT、`$canonical_json`、`$calc` 纯 AST 四则表达式与 ReDoS 安全正则提取 `$regex_extract`（完整注册表见 `src/api_pilot/engine/functions.py` 与 `frontend/src/utils/templateCatalog.ts`）。
* **参数化 / 数据驱动（DDT）**：用例支持可选 `parameters`（内联参数行列表 `list[dict]`）与 `data_file`（相对 `{CASES_DIR}/project_{project_id}/` 的 YAML 数据集路径，如 `data/orders.yaml`）；运行期按行展开执行（变量优先级：`行参数 row_vars` > `提取上下文 context_vars` > `环境 global_vars`），支持 `assertions[].expected` / `target` 使用 `{{var}}` 动态渲染；`exhaustive` 模式可基于深层 Schema 遍历与 IPOG Pairwise 算法自动合成涵盖 Header/Cookie/Query/Body/Form/Multipart 与嵌套字段变异的 DDT 矩阵。
* **YAML 持久化路径与原子写入**：单条用例以独立 `.yaml` 文件存储于 `{CASES_DIR}/project_{project_id}/{case_code}_{id}.yaml`（默认 `CASES_DIR=./cases`，同项目 `case_code` 冲突自动递增后缀消歧）；项目数据文件位于 `{CASES_DIR}/project_{project_id}/data/*.yaml`；环境、测试集与展开契约快照同步至 `environments.yaml`、`suites.yaml` 与 `contracts.yaml`。所有 YAML/DDT 文件采用同目录临时文件 + `os.replace` 原子写入。

## 3. 数据库表设计（SQLite / PostgreSQL 16 + SQLAlchemy 2.0，当前 Alembic 单轨基线 `V018`，最新前向迁移 `0012_v018_audit_remediation_hardening.py`）
> 以下为核心业务基础 11 表；生产认证/RBAC/审计/用量/DDT/异步 AI 任务/契约 Mock/任务级 LLM 路由等企业扩展表见第 4 节与 `alembic/versions/`（总计 V001~V018）。
1. `projects`: `id`, `name`, `description`, `created_at`
2. `environments`: `id`, `project_id`(FK), `name`, `base_url`, `global_vars`(JSON), `created_at`
3. `llm_configs`: `id`, `name`, `provider`, `base_url`, `api_key`, `model`, `is_default`, `created_at`（支持动态配置 DeepSeek/通义/OpenAI 等云端 API；查询接口返回脱敏后的 `api_key_masked`）
4. `api_endpoints`: `id`, `project_id`(FK), `method`, `path`, `summary`, `description`(Text 可空，不参与 `contract_hash`), `tags`(JSON), `request_schema`(JSON), `response_schema`(JSON), `is_deprecated`(bool), `is_spec_deprecated`(bool), `contract_hash`, `contract_version`, `created_at`；唯一约束 `(project_id, method, path)`
5. `test_cases`: `id`, `project_id`(FK), `endpoint_id`(FK), `case_code`, `module`, `name`, `case_type`, `priority`, `phase`(`setup|main|teardown`), `preconditions`(JSON), `steps`(JSON), `test_data`(JSON), `expected_result`, `parameters`(JSON), `data_file`, `load_profile`(JSON 可空), `coverage_points`(JSON), `depends_on`(JSON), `version`(int), `contract_fingerprint`, `yaml_path`, `request_data`(JSON), `extract_rules`(JSON), `assertions`(JSON), `is_ai_generated`(bool), `updated_at`（作为索引与外键关联表，并与磁盘 `.yaml` 文件双向同步）
6. `test_suites`: `id`, `project_id`(FK), `name`, `case_ids`(JSON 有序列表), `created_at`
7. `test_runs`: `id`, `suite_id`(FK), `env_id`(FK), `status`(`pending|running|completed|failed|cancelled|timed_out|interrupted`), `total`, `passed`, `failed`, `skipped`, `duration_ms`, `trigger_source`(`manual|webhook|schedule|cli`), `schedule_id`(FK 可空), `started_at`, `finished_at`（满足 `total == passed + failed + skipped` 四态对齐口径）
8. `case_results`: `id`, `run_id`(FK), `case_id`(FK), `case_name`, `status`(`passed|failed|error|skipped`), `duration_ms`, `actual_request`(JSON), `actual_response`(JSON), `assertion_results`(JSON), `coverage_points`(JSON), `attempts`(int), `dataset_row_index`(int 可空), `error_msg`, `ai_diagnosis`, `diagnosis_category`
9. `case_revisions`: `id`, `case_id`(FK CASCADE), `version`, `snapshot_json`(JSON), `change_summary`, `source`, `created_at`（测试用例历史版本快照，用于审计追踪与一键回滚）
10. `case_repair_proposals`: `id`, `case_result_id`(FK CASCADE), `case_id`(FK CASCADE), `diagnosis_category`, `status`(`draft|verified|verification_failed|applied|rejected`), `target_scope`(`case_spec|data_file`), `dataset_row_index`(int 可空), `summary`, `patch_json`(JSON), `unified_diff`, `verification_result`(JSON 可空), `audit_log`(JSON), `created_at`, `updated_at`（受控 AI 自愈提案与审核验证审计记录）
11. `regression_schedules`: `id`, `project_id`(FK CASCADE), `suite_id`(FK CASCADE), `env_id`(FK CASCADE), `name`, `cron_expr`, `enabled`(bool), `notify_webhook_url`, `last_run_id`, `last_triggered_at`, `next_run_at`, `created_at`（轻量单机 5 段 Cron 定时回归配置）

### 3.1 表字段约束与外键语义补充
- **主键与时间戳**：11 张表统一使用自增整型 `id`；`created_at` / `updated_at` 统一存储 UTC 时间。
- **JSON 字段默认值**：`global_vars`、`request_schema`、`response_schema`、`actual_request`、`actual_response`、`snapshot_json`、`patch_json` 默认 `{}`；`tags`、`extract_rules`、`assertions`、`case_ids`、`assertion_results`、`coverage_points`、`depends_on`、`audit_log` 默认 `[]`。
- **外键与级联策略**：
  - 属于 `projects` 的子资源（`environments`、`api_endpoints`、`test_cases`、`test_suites`、`regression_schedules`）配置 `ON DELETE CASCADE`。
  - `test_cases.endpoint_id` 可空（`ON DELETE SET NULL`），允许存在未绑定接口资产的自定义用例；`case_revisions.case_id`、`case_repair_proposals.case_id` 与 `case_repair_proposals.case_result_id` 配置 `ON DELETE CASCADE`。
  - `test_runs.suite_id` 配置 `ON DELETE CASCADE`；`test_runs.env_id` 与 `test_runs.schedule_id` 可空（`ON DELETE SET NULL`），避免删除环境或定时任务破坏历史批次记录（`regression_schedules.last_run_id` 不设外键以避免循环 FK）。
  - `case_results.run_id` 配置 `ON DELETE CASCADE`；`case_results.case_id` 可空（`ON DELETE SET NULL`），保留 `case_name` 与请求/响应快照。
- **默认 LLM 配置互斥与脱敏**：
  - `llm_configs.is_default` 在同一时间最多允许一条为 `true`（新增或更新为默认时，在同一事务内将其他记录置为 `false`）。
  - `api_key_masked` 规则：长度 `>= 8` 时保留前 3 位与后 4 位（如 `sk-****1234`），否则统一返回 `****`。

## 4. 后端 REST API 契约（前缀 `/api/v1`）
* `GET /health`: 健康检查（根路径保留 `/health` 根路由）
* `GET/POST /api/v1/projects`, `GET/PUT/DELETE /api/v1/projects/{pid}`, `GET /api/v1/projects/{pid}/export-bundle`, `POST /api/v1/projects/import-bundle`: 项目管理与整项目契约自包含 YAML Bundle v2.0 迁移（含 `contracts` 与 `contract_key` 关联，100% 向下兼容 v1.0）
* `GET/POST /api/v1/projects/{pid}/environments`, `PUT/DELETE /api/v1/projects/{pid}/environments/{eid}`, `GET /api/v1/projects/{pid}/environments/export-yaml`, `POST /api/v1/projects/{pid}/environments/import-yaml`: 测试环境管理与 YAML 导入导出
* `GET/POST /api/v1/llm-configs`, `PUT/DELETE /api/v1/llm-configs/{cid}`, `POST /api/v1/llm-configs/{cid}/test`: 动态 LLM 云端配置管理（含连通性检查、默认项切换互斥，列表与详情响应仅返回脱敏 `api_key_masked`）
* `POST /api/v1/projects/{pid}/openapi/import`, `POST /api/v1/projects/{pid}/openapi/import-url`, `POST /api/v1/projects/{pid}/openapi/diff`, `POST /api/v1/projects/{pid}/openapi/diff-url`: 支持上传或通过 HTTP(S) URL 导入 OpenAPI 3.x / Swagger 2.0（含 `cookie_params`、备选 `alt_content_types`、SSRF 逐跳拦截与体积限流），以及新增/变更/废弃接口的字段级 Diff、破坏性变更标记与受影响用例影响分析
* `POST /api/v1/projects/{pid}/import/curl`, `POST /api/v1/projects/{pid}/import/postman`: 支持 cURL 命令与 Postman Collection v2.0/v2.1 快速导入为标准化用例、接口资产与测试集
* `GET /api/v1/projects/{pid}/endpoints`: 接口资产列表（支持可选 `method`、`tag`、`keyword` 查询参数）
* `GET /api/v1/projects/{pid}/coverage`, `GET /api/v1/endpoints/{eid}/coverage-preview`: 基于深层 OpenAPI 契约与显式 `coverage_points` 的 7 态覆盖率分析、双指标（`design_coverage_rate`/`coverage_rate` + `verified_pass_rate`）与缺失测试点预览
* `POST /api/v1/endpoints/{eid}/generate-cases`: 支持策略列表 `strategies`（未传时 `standard` 默认 4 类，`exhaustive` 自动启用全部 6 类 `["positive", "boundary", "negative", "security", "performance", "idempotency"]`）、覆盖级别 `coverage_level`（`standard | exhaustive`）、`use_ddt_matrix`、可选自定义 `load_profile`、可选业务上下文 `business_rules`/`role_matrix`、可选目标环境与探测开关（`env_id`、`probe`、`probe_unsafe_methods`）及可选 `llm_config_id`；逐条校验并仅定向修复不合格条目，经响应骨架反幻觉清洗与 H1~H4 用例卫生检查后入库，响应附带 `dropped_cases`、`quality_warnings` 与 `probe_observations`
* `POST /api/v1/projects/{pid}/generate-flow`: 支持 `flow_mode`（`functional | security_idor | resilience`）、`auto_order` 依赖序推荐、可选 `business_rules`/`role_matrix` 及 `env_id`/`probe`/`probe_unsafe_methods` 的多接口串联场景流生成（`resilience` 自动生成 `repeat: 2` 幂等重放与 `teardown` 清理），响应附带 `dropped_cases`、`quality_warnings` 与 `probe_observations`
* `GET/POST /api/v1/projects/{pid}/cases`, `GET/PUT/DELETE /api/v1/cases/{cid}`, `GET /api/v1/cases/{cid}/yaml`, `GET /api/v1/projects/{pid}/cases/export-yaml`, `POST /api/v1/projects/{pid}/cases/import-yaml`: 用例管理与 YAML 读写导入导出（列表支持 `endpoint_id`、`module`、`module_prefix`（精确或 `<module>/%` 路径前缀，双库 `escape="\\"`）、`ids`（逗号分隔正整数去重上限 200 且校验 PG `INT4` 范围、跨项目静默过滤）、`case_type`、`review_status`、`keyword`（转义通配符）及可选分页；`module` 写入/查询/模块聚合统一归一化并限制 `<= 100` 字符以对齐 `V011` `VARCHAR(100)`）
* `GET /api/v1/projects/{pid}/data-files`, `GET/PUT/DELETE /api/v1/projects/{pid}/data-files/{filename}`: 项目 DDT 参数化 YAML 数据文件管理
* `GET/POST /api/v1/projects/{pid}/suites`, `GET/PUT/DELETE /api/v1/suites/{sid}`, `GET /api/v1/projects/{pid}/suites/export-yaml`, `POST /api/v1/projects/{pid}/suites/import-yaml`: 测试集编排与基于 `case_code` 的 YAML 可移植导入导出
* `POST /api/v1/suites/{sid}/run`: 传入 `env_id` 异步子进程执行 Pytest（按运行期 Event Loop 并发信号量限流，支持排队取消），立即返回 `run_id` 与初始 `status`
* `GET /api/v1/runs/{rid}`, `GET /api/v1/projects/{pid}/runs`, `POST /api/v1/runs/{rid}/cancel`, `GET /api/v1/runs/{rid}/report/junit`, `GET /api/v1/runs/{rid}/report/html`: 查询执行结果详情（含 `case_results`）、历史批次、中止运行与导出 JUnit XML（过滤非法 XML 字符并规范输出四态）/ 独立 HTML 报告
* `GET /api/v1/projects/{pid}/analytics/trends`, `GET /api/v1/projects/{pid}/analytics/flaky`: 历史执行通过率/耗时趋势聚合与 Flaky 不稳定用例排行榜（基于状态翻转率与重试恢复率）
* `POST /api/v1/webhooks/trigger`: CI/CD Webhook 触发测试集执行（支持 `WEBHOOK_SECRET` 鉴权、`wait` 同步等待与 SSRF 校验的 `callback_url` 完成回调）
* `POST /api/v1/case-results/{crid}/diagnose`, `POST /api/v1/runs/{rid}/diagnose-failed`: 聚合契约变更、历史结果与执行轨迹触发单条或批量失败用例 AI 诊断，输出 7 类归因枚举（`real_bug | outdated_case | invalid_test_data | env_issue | network_error | contract_change | indeterminate`）并持久化 `ai_diagnosis` 与 `diagnosis_category`
* `POST /api/v1/case-results/{crid}/repair-proposals`, `GET /api/v1/cases/{cid}/repair-proposals`, `GET /api/v1/repair-proposals/{pid}`, `POST /api/v1/repair-proposals/{pid}/verify`, `POST /api/v1/repair-proposals/{pid}/apply`, `POST /api/v1/repair-proposals/{pid}/reject`, `GET /api/v1/cases/{cid}/revisions`, `POST /api/v1/cases/{cid}/rollback/{version}`: 受控 AI 增量修复提案（`real_bug`/`env_issue`/`network_error`/`indeterminate` 强制禁修）、Unified Diff、反放宽校验、带前置链路回放的隔离沙箱验证、人工审核应用/拒绝、历史版本快照查询与一键回滚
* `GET/POST /api/v1/projects/{pid}/schedules`, `PUT/DELETE /api/v1/schedules/{sid}`, `POST /api/v1/schedules/{sid}/trigger-now`, `POST /api/v1/projects/{pid}/schedules/test-notify`: 单机轻量 5 段 Cron 定时回归调度管理与立即触发（SQLite 原子条件更新防重入 + SSRF 安全通知，零迁移支持飞书/钉钉/企微域名自动识别与 `#format=...&on=fail` 白名单 fragment、流式 64 KiB 响应上限与 `max_redirects=0`、HTTP 200 业务码识别；`GET /schedules` 对 `viewer` 脱敏 URL 凭证尾段并保留 fragment；`test-notify` 强制 `maintainer+`、独立 `10 次/分` 限流、`Cache-Control: no-store`、跨项目 `404` 防 IDOR 与脱敏审计；可选 `PUBLIC_BASE_URL` 仅接受安全 `http(s)` 基址并拼接前端 SPA 报告路由，空值省略按钮）

### 4.1 错误状态码与特殊接口约定
- **统一状态码**：`200/201/202`（成功/创建/异步受理）、`400`（非法 OpenAPI 文件、SSRF 拦截或无效业务状态）、`404`（资源不存在或跨项目越权引用）、`413`（上传文件或远程拉取体积超出 `MAX_UPLOAD_BYTES` 上限）、`422`（请求参数/Schema 校验失败）、`502`（上游 LLM 服务调用异常或自修复耗尽）。错误响应统一沿用 FastAPI `{"detail": "..."}`。
- **更新 LLM 配置密钥策略**：`PUT /api/v1/llm-configs/{cid}` 中 `api_key` 为可选字段；未传或传空时保留原密钥不覆盖。
- **跨项目校验**：创建/更新 `test_suites` 时校验 `case_ids` 均属于当前 `project_id`；触发 `suites/{sid}/run` 或创建/更新 `regression_schedules` 时校验 `env_id` 与 `suite_id` 属于同一 `project_id`。
- **请求头安全脱敏**：默认开启 `MASK_REQUEST_HEADERS=true`，在未解析占位符检查之后对持久化 `actual_request.headers` 中的敏感认证头进行脱敏（保留未解析 `{{var}}` 诊断线索且不破坏响应 JSON）。

### 4.2 执行引擎子进程通信、CLI 与占位符协议
- **子进程输入/输出文件（`RUNS_DIR`）**：
  - 每次执行在 `{RUNS_DIR}/{run_id}/` 下生成 `input.json`（含 `run_id`、`base_url`、`global_vars`、按 `suite.case_ids` 排序的用例列表及契约上下文）并期望子进程输出 `result.json`（含统计汇总与逐条 `CaseExecutionResult`）。
  - 主进程通过环境变量 `APIPILOT_RUN_INPUT` 与 `APIPILOT_RUN_OUTPUT` 传递文件路径给 `pytest` 子进程运行 `src/api_pilot/engine/test_executor.py`。
  - 自动化测试需覆盖 `RUNS_DIR` 指向 Pytest `tmp_path`，禁止在工作区残留临时目录。
- **无头 CLI 协议**：`api-pilot` 提供 `run`、`run-yaml`（自动排除 `contracts.yaml` 并注入契约执行 `json_schema` 断言）、`run-bundle`（直接运行 Bundle v2.0/v1.0）与 `trigger`，支持 `--var key=value` 与 `--timeout` 隔离子进程超时控制，统一退出码：`0`（全通过）、`1`（用例失败/异常）、`2`（参数/配置/文件错误）、`3`（超时/中止）。
- **变量与路径参数替换优先级**：
  - 变量来源优先级：`DDT 行参数 row_vars` > `当前运行提取上下文 vars` > `环境 global_vars`。
  - 通过平衡大括号扫描器支持嵌套变量与白名单动态函数（如 `{{$hmac_sha256({{secret}}, {{payload}})}}`）；针对 `request.path` 中 OpenAPI 风格的 `{var_name}` 路径参数，若上下文或环境变量存在同名键则一并替换。

### 4.3 Phase 6 生产级新增数据表、接口与安全基线（ADR-018）
- **新增 5 张核心表与版本化迁移追踪（`V001`~`V006`，`schema_migrations`）**：
  12. `users`: `id`, `username`(unique), `email`, `password_hash`(scrypt), `is_superadmin`, `is_active`, `last_login_at`, `created_at`
  13. `project_members`: `id`, `project_id`(FK CASCADE), `user_id`(FK CASCADE), `role`(`admin|maintainer|viewer`), `created_at`（联合唯一 `(project_id, user_id)`）
  14. `api_tokens`: `id`, `project_id`(FK CASCADE 可空), `user_id`(FK CASCADE), `name`, `token_prefix`, `token_hash`(SHA-256 unique), `role`, `expires_at`, `last_used_at`, `created_at`
  15. `audit_logs`: `id`, `project_id`(FK SET NULL), `actor_user_id`(FK SET NULL), `actor_username`, `action`, `resource_type`, `resource_id`, `detail`(JSON), `ip_address`, `request_id`, `created_at`
  16. `llm_usage_logs`: `id`, `project_id`(FK SET NULL), `user_id`(FK SET NULL), `llm_config_id`(FK SET NULL), `provider`, `model`, `operation_type`, `prompt_tokens`, `completion_tokens`, `total_tokens`, `latency_ms`, `status`, `error_msg`, `created_at`
  - 同时为 `environments` 新增 `secret_vars`(JSON，入库加密为 `enc:v1:...` 密文，API 仅返回 `secret_vars_masked` 与 `secret_keys`，磁盘 YAML 不落明文，运行结束后自动擦除 `runs/{rid}/input.json` 密钥)；`llm_configs.api_key` 入库强制加密为 `enc:v1:...`。
- **新增 REST 接口与运维端点**：
  - 认证与用户：`GET /api/v1/auth/status`、`POST /api/v1/auth/login`、`GET /api/v1/auth/me`、`POST /api/v1/auth/change-password`、`GET/POST/PUT/DELETE /api/v1/users`
  - 项目协作与治理：`GET/POST/PUT/DELETE /api/v1/projects/{pid}/members`、`GET/POST/DELETE /api/v1/projects/{pid}/tokens`、`GET /api/v1/projects/{pid}/audit-logs`、`GET /api/v1/projects/{pid}/llm-usage`
  - 系统运维（超管）：`GET /api/v1/admin/migrations`、`GET/POST /api/v1/admin/backups`、`GET /api/v1/admin/backups/{filename}`、`POST /api/v1/admin/retention/cleanup`、`GET /api/v1/admin/audit-logs`、`GET /api/v1/admin/llm-usage`
  - 可观测性：`GET /health/ready`（深度就绪探针）、`GET /metrics`（Prometheus 指标）与全链路 `X-Request-ID` 响应头。
  - 配额与限流：触发每日 Token 配额（`LLM_DAILY_TOKEN_QUOTA`）或滑动窗口速率限制时返回 HTTP `429`。

### 4.4 Phase 7 生产级安全加固与长期运维契约（ADR-019）
- **版本化迁移 `V007`**：为 `users` 表新增 `token_version`（默认 `1`）与 `must_change_password`（默认 `false`），并新增复合索引 `ix_test_runs_status_finished_at`、`ix_audit_logs_project_created_at`、`ix_llm_usage_logs_project_created_at`。
- **认证吊销与生产启动门禁**：
  - 新增 `POST /api/v1/auth/logout` 递增用户 `token_version` 即时吊销所有存量 JWT；`POST /api/v1/auth/change-password` 同步递增 `token_version` 并返回新 `access_token` 替换当前会话。
  - `APP_ENV=prod` 时对默认/短 `APIPILOT_SECRET_KEY`、`AUTH_ENABLED=false` 或首次引导默认密码执行 Fail-Fast 阻断启动，生产态隐藏 `/docs`/`/redoc`/`/openapi.json` 并附带安全响应头；仅当直连对端命中 `TRUSTED_PROXY_IPS` 时解析 `X-Forwarded-For`。
- **加密升级、密钥分离与指标鉴权**：
  - 静态加密升级为 AES-256-GCM（`enc:v2:`，兼容解密 `enc:v1:`），支持独立 `APIPILOT_ENCRYPTION_KEY` 及 `api-pilot rotate-key` CLI。
  - `/metrics` 使用 FastAPI 路由模板低基数标签并内置 5 秒 DB 查询缓存；`AUTH_ENABLED=true` 时仅允许 `METRICS_AUTH_TOKEN` 或超管访问。
- **执行器防护与可维护性**：
  - 执行器强制逐跳 SSRF 校验与流式响应体上限（`MAX_EXECUTOR_RESPONSE_BYTES`），支持 `ALLOWED_TARGET_HOSTS` 白名单，子进程仅继承最小白名单环境变量；核心列表路由（`cases`/`runs`/`endpoints`/`suites`/`users`）支持可选 `limit`/`offset` 分页与 `X-Total-Count`。
  - 新增 `api-pilot restore-backup <archive.tar.gz> [--dry-run]` 校验并恢复数据库与 `cases/`，支持 `AUTO_BACKUP_CRON`/`AUTO_RETENTION_CRON` 定时自动运维与审计/LLM 日志过期清理。

### 4.5 企业级生产集群演进契约（M0~M6，ADR-021）
- **数据库双引擎、DB 单一事实源与 Alembic `V008` 迁移体系**：
  - 支持 PostgreSQL 16（`psycopg[binary]>=3.2.0`、`JsonVariant` 自动映射 `JSONB`）与 SQLite 3.x 双引擎，`alembic/versions/0002_v008_enterprise.py` 增量引入 `project_data_files`（DDT 数据集表）、`projects.auto_approve_on_trial_pass`、`test_cases.review_status`/`reviewed_by`/`reviewed_at`、`test_suites.parallelism`/`timeout_seconds`、`test_runs.trigger_source`/`schedule_id`/`worker_id`/`lease_expires_at`/`timeout_seconds`/`allow_draft`/`parent_run_id`、`users.auth_provider`/`external_subject`。
  - 测试用例与 DDT 数据文件以数据库为唯一事实源（DB SSOT），移除隐式磁盘覆盖；YAML 仅作为 GitOps / CLI 无头执行与显式导入导出载体（含 `api-pilot import-legacy-cases` 历史迁移命令）。
- **分布式队列、Worker 租约心跳、NDJSON 流式上报与安全并发**：
  - `RUN_DISPATCH_MODE=worker` 下 API 仅持久化 `pending` 任务；独立 `api-pilot worker` 进程通过 PostgreSQL `SELECT ... FOR UPDATE SKIP LOCKED`（或 SQLite 原子条件 `UPDATE`）抢占任务并定期续约租约（`lease_expires_at`），超时孤儿任务由收割器标记 `interrupted`。
  - 基于 Redis 7 Lua 原子滑动窗口限流、分布式锁（防跨节点定时重复触发）、取消信号 Pub/Sub 与在线 Worker 心跳（无 Redis 配置时自动回退进程内协同器）。
  - 执行器输入通过脱敏 `stdin`（`APIPILOT_RUN_INPUT="-"`）注入且磁盘 `input.json` 预先擦除密钥；`APIPILOT_RUN_STREAM` NDJSON 流式增量入库并完整保留超时（`timed_out`）/中断（`interrupted`）前已完成结果；支持 `POST /api/v1/runs/{rid}/rerun-incomplete` 增量重跑与无状态独立用例安全并发（`TestSuite.parallelism`）。
- **AI 质量门禁、反幻觉护栏与回归评测集**：
  - AI 生成用例默认 `review_status="draft"`，定时回归、Webhook 与无头 CLI（默认 `allow_draft=False`）自动跳过未批准草稿；支持 `POST /api/v1/projects/{pid}/cases/batch-review` 批量审核及项目级试跑通过自动转正（`auto_approve_on_trial_pass`）；4xx/5xx 失败响应屏蔽未契约验证的深层 JSONPath 幻觉断言。
  - 新增 `api-pilot eval-llm` 黄金评测基准命令与 `.github/workflows/llm-eval.yml`。
- **企业认证、增强中文报告与集群运维**：
  - 核心配置默认强制安全边界（`auth_enabled=True`、`allow_private_network_urls=False`）；支持可选 OIDC/OAuth2 + PKCE + RS256 JWKS 单点登录（`/api/v1/auth/oidc/authorize`、`/api/v1/auth/oidc/callback`）。
  - 新增 `GET /api/v1/runs/{rid}/compare` 历史回归差异对比与升级版中文 HTML 交互报告（含七态契约覆盖率卡片与回归变化明细）。
  - `/health/ready` 增加 Redis 探活与降级 503；`/metrics` 新增 `apipilot_queued_runs`、`apipilot_running_runs`、`apipilot_online_workers`、`apipilot_draft_cases_total`；备份体系兼容 SQLite、`pg_dump`/`pg_restore` 与跨方言逻辑快照（`logical_snapshot.json`），并提供 `docker-compose.yml` 全栈编排与 `deploy/k8s/` 参考清单。

### 4.6 Phase 10 质量收敛、实测探测与双版本差分评测契约（Q0~Q5，ADR-022）
- **接口完整描述与 `V009` 迁移（经 L3 审批）**：
  - `api_endpoints` 新增可空 `description TEXT` 列（`alembic/versions/0003_v009_endpoint_description.py`），兼容 OpenAPI 3.x / Swagger 2.0 / Postman / Bundle v2.0 导入导出；`description` 不参与 `contract_hash` 计算，避免纯文案修改误报契约破坏。
  - 新增 `api-pilot migrate [--status] [--no-backup] [--database-url]` 命令行，默认在迁移前执行在线热备份。
- **Prompt 上下文补全、逐条局部修复与自动派生 `test_data`**：
  - 生成提示词注入接口 `description`、由契约合成的合法基线请求（`build_baseline_request`）及环境上下文（非密钥值 + 密钥键名，不解密密钥原值）。
  - 单接口生成支持逐条校验（`parse_cases_partial`）：合格用例保留并按 `case_code` 合并，仅对失败条目发起定向局部修复，重试耗尽后返回合格子集与 `dropped_cases`（串联流保持全有或全无）。
  - `test_data` 默认由 `request` 自动派生（不再要求 LLM 重复输出），编辑 `request` 时自动同步默认 `test_data`（保留自定义摘要），批量 YAML / Bundle 导出时省略冗余默认 `test_data`、导入时自动补回。
- **隔离实测探测、成功体反幻觉与自愈沙箱加固**：
  - 抽象 `services/isolated_executor.py` 供生成前探测与 AI 自愈沙箱验证共用：统一通过 `stdin` 传参（零磁盘明文密钥）、最小白名单环境变量、SSRF 开关、目标主机白名单与响应体上限。
  - `services/response_probe.py` 默认仅探测只读方法（`GET`/`HEAD`/`OPTIONS`），写方法须显式开启 `probe_unsafe_methods=True`；提取脱敏响应骨架（最多 200 路径 / 6 层）与 2xx 契约一致性，结合 `sanitize_ungrounded_success_assertions` 剥离 2xx 臆测 JSONPath 断言并对可疑提取规则告警。
- **用例卫生规则（H1~H4）与诊断契约护栏**：
  - `services/case_hygiene.py` 执行创建类唯一字段随机化（H1）、反向/边界单变量约束检查与基线自动恢复（H2）、仅凭探测 `schema_conformance=True` 补全正向 `json_schema` 断言（H3）、弱异常断言告警与堆栈防泄露断言补齐（H4）。
  - `services/ai_diagnoser.py` 补充接口 `description` 上下文，并增设确定性护栏：当 `case.contract_fingerprint` 与 `endpoint.contract_hash` 均存在且一致时，将误判的 `contract_change` 自动修正为 `outdated_case`。
  - 修复 `runner_service.py` 流式入库 `_drain_stream` 在 `monitor_task` 取消时的偶发重复落库竞态。
- **双版本差分评测基准（`eval-llm`）**：
  - 内置靶场 `target_app` 去除 OpenAPI 文档中的缺陷剧透文案并新增 `defects_enabled` 开关（默认 `True`）；`eval-llm` 在“已修复版”与“有缺陷版”上各跑一轮，精确区分不可执行、误报（`false_positive_rate`）、真实检出（`defect_recall` / `true_detection_cases`）与双向诊断精确率（`diagnosis_real_bug_precision`、`diagnosis_false_positive_rejection`），并支持 `--report-md` 导出中文 Markdown 实验报告。

### 4.7 Phase 11 生产级异步 AI 生成引擎、控量提速与模型治理契约（`V010`，ADR-023）
- **持久化异步任务与模型调优列（`V010` + Alembic `0004`）**：
  - 新增 `ai_generation_jobs` 表（`id`、`project_id` FK CASCADE、`created_by` FK SET NULL、`job_type`（`endpoint | flow | batch_endpoints`）、`title`、`status`（`pending | running | completed | partial_completed | failed | cancelled | interrupted`）、`current_stage`（`queued | probing | generating | validating | hygiene_and_saving | done`）、`stage_message`、`progress_completed`/`progress_total`、脱敏 `request_payload`、`result_summary`、`error_msg`、分布式 `worker_id`/`claimed_at`/`heartbeat_at`/`lease_expires_at`/`cancel_requested_at` 及复合索引 `ix_ai_jobs_project_created_at`、`ix_ai_jobs_status_lease`）。
  - `llm_configs` 新增 4 个可空治理列：`timeout_seconds`（10~600）、`reasoning_effort`（`none | low | medium | high`）、`max_tokens`（256~65536）、`temperature`（0.0~2.0）；更新接口显式传 `null` 可清空重置。
- **异步任务调度、即时取消与并发隔离**：
  - 新增 6 个端点：`POST /api/v1/endpoints/{eid}/generate-cases/async`（`202`）、`POST /api/v1/projects/{pid}/generate-flow/async`（`202`）、`POST /api/v1/projects/{pid}/ai-jobs/batch-generate`（`202`）、`GET /api/v1/projects/{pid}/ai-jobs`（分页 + `X-Total-Count`）、`GET /api/v1/ai-jobs/{jid}`（非项目成员返回 `404`）、`POST /api/v1/ai-jobs/{jid}/cancel`。
  - 支持 `embedded` 进程内信号量并发与 `worker` 独立 `api-pilot worker --ai-concurrency` 队列抢占（`SKIP LOCKED` / SQLite 条件原子 `UPDATE` + 90s 租约心跳回收 + `recover_interrupted_ai_jobs` 仅作用于 `embedded` 模式）。
  - 批量任务内部受控并发（封顶 `ai_batch_endpoint_concurrency`），单接口异常隔离记入 `items` 并将部分成功终态置为 `partial_completed`；落库阶段加项目级持久化互斥锁防 `case_code` 并发冲突；取消支持通过 `CoordinatorBackend` 广播与本地句柄即时 `task.cancel()` 中断在途 LLM 请求并清理未消耗配额预占行。
- **控量提速与模型降级**：
  - `CoverageLevel` 扩展为 `fast | standard | exhaustive`；`GenerateCasesRequest` / `GenerateFlowRequest` 兼容新增可选 `max_cases`；`fast` 跳过重型 DDT 并通过 `select_fast_coverage_points` 精选核心点位，配合确定性裁剪（`enforce_single_endpoint_case_budget` / `enforce_flow_case_budget`，后者强制保护 `setup`/`teardown`/正向链与被引用 `extract` 步骤）。
  - `LLMClient` 携带 `reasoning_effort` 遇上游 `400`/`422`/`TypeError` 时自动记录 `WARNING` 并剥离原地重试一次。

### 4.8 Phase 12 生产级 P0 阻断项清零契约（ADR-024）
- **集群与调度可靠性**：
  - `recover_interrupted_runs()` 仅在 `RUN_DISPATCH_MODE=embedded` 时清理 DB 状态；新增 `AUTO_MIGRATE_ON_STARTUP`（多副本部署置 `false`，交由独立 `migrate` Job），底层迁移串行获取 PostgreSQL `pg_advisory_lock`；
  - 租约回收加分布式锁与原子条件 `UPDATE`，终态写回校验 `worker_id`；`worker` 模式跳过本地 Semaphore 二次排队；优雅停机按进程组杀死子进程并标记 `interrupted`；`RedisCoordinator` 捕获 `RedisError` 安全降级；LLM 配额锁抢锁失败 Fail-Closed 返回 `503`，过期 `pending` 预占行自动弃置。
- **安全红线与灾备前端加固**：
  - SSRF 封禁非全局 IP（含 CGNAT / `100.100.100.200` / `fd00:ec2::254` / IPv6 嵌入地址）、DNS 失败 Fail-Closed 并实施 `httpcore` 建连期 IP Pinning；项目级 API Token 联动成员移出/降权即时吊销或降级；执行快照（响应/断言/报错）与外部 LLM 上下文全链路脱敏并支持跨源重定向剥头；
  - OIDC 强制非对称算法白名单、`HttpOnly` Cookie 防 Login CSRF，回调重定向 `/login?oidc_code=...` 并通过 `POST /api/v1/auth/oidc/exchange` 原子换取 JWT；
  - `pg_dump`/`pg_restore` 使用 `PGPASSWORD` + 超时，逻辑快照开启 PG `REPEATABLE READ READ ONLY` 并支持自引用外键两阶段恢复与 `cases/` 原子切换；前端 `/auth/status` 异常 Fail-Closed，`CORS` 暴露 `X-Total-Count`/`X-Request-ID`，4 大核心列表全面启用服务端分页。

### 4.9 Phase 13 生产级 P1 问题清零契约（ADR-025）
- **Alembic 离线与异步热路径基线**：
  - 数据库 Schema 保持 `V010`，`alembic/versions/0001~0004` 支持 `alembic upgrade head --sql` 在 SQLite 与 PostgreSQL 下离线输出（零 `VALUES (NULL`），`schema_migrations` 账本按 `up_to_version` 精确同步；
  - 统一通过 `db_utc_datetime` 归一化数据库时间比较，通过 `session_factory_from_db` 安全派生会话工厂；磁盘/YAML 持久化与长耗时网络调用在无共享 `Session` 的前提下以 `asyncio.to_thread` 执行，周期维护通过 `CoordinatorBackend.renew_lock` 与分钟槽位锁实现多副本防重入与分批（200 条）清理；CLI 支持 `stdin` 传参执行并识别 `timed_out`/`interrupted`。
- **LLM 容错与只读可观测契约**：
  - `LLMClient` 按 `(EventLoop, 配置/策略)` LRU 缓存 `AsyncOpenAI` 客户端并在 `lifespan` 关闭时排干释放；提供默认阈值 `5` / 冷却 `30s` 的断路器（触发快失败抛出 `503`）、`Retry-After` + Full Jitter 退避及自修复降额（`max_retries_override=1`）；
  - `/metrics` 输出 `apipilot_http_request_duration_seconds` 直方图、单调递增 `apipilot_llm_requests_processed_total` 计数器及精确 `# TYPE` 标签；`/health/ready` 零写表校验并支持 `prod` 脱敏与 `worker` 在线数汇报。
- **纵深防 DoS、认证收敛与安全响应头**：
  - 全部 YAML 解析统一经 `safe_load_yaml_bounded` 阻断别名炸弹；`extractor` 拒绝超长与嵌套量词正则并限制模板输出 `<= 1 MiB`；执行器隔离错误 Base64、限制 `load_profile`×DDT 放大并截断超 512 KiB 落库载荷；
  - 认证实施 3 层登录限流、哑哈希防用户名枚举、`must_change_password` 仅放行 4 个认证接口、强制 `>=8` 位字母+数字密码及 JWT/项目 API Token 边界隔离，并识别 `::ffff:` 映射信任代理；生产配置校验 `APIPILOT_ENCRYPTION_KEY`、禁 `CHANGE_ME`/通配符 CORS；全站下发 CSP/HSTS 与 `/api/v1/auth/*` `Cache-Control: no-store`，HTML 测试报告以 `sandbox allow-scripts` 隔离。
- **前端韧性、只读容器运维与供应链**：
  - 前端收敛至 `0.2.0` 与后端对齐，具备单次 401 互斥防风暴守卫、`clearLocalSession()` 与 `useGlobalErrorBoundary` 全局异常兜底，扩展 Vitest 覆盖至 6 文件 48 条测试；
  - Pytest 执行子进程禁用 `-p no:cacheprovider` 兼容只读根文件系统，Worker 周期写入原子心跳文件并提供 `api-pilot worker-health` 探针，补齐 K8s `ServiceAccount`/`PDB`/`NetworkPolicy`/`ServiceMonitor`、Trivy/CI 供应链门禁与标签发布工作流。

### 4.10 Phase 14 标准 REST/HTTP+JSON 接口完备覆盖与契约 Mock 网关（`V011`，ADR-026）
- **V011 双轨迁移与结构扩展（`V011` + Alembic `0005`）**：
  - `environments` 新增 `default_headers`（JSON `{}`）、`verify_tls`（bool `True`）、`service_urls`（JSON `{}`，`@service_alias/path` 多微服务基址映射）与 `auth_config`（JSON，受 `extra="forbid"` + 密钥占位符约束的 `oauth2_client_credentials` / `http_login` 判别式配置）。
  - `test_cases` 新增 `skip_if`（`left`/`operator`/`right`/`reason` 声明式跳过）与 `for_each`（`items_var`/`item_alias`/`index_alias`/`max_iterations`，与 DDT/`load_profile` 严格互斥）；`test_suites` 新增 `setup_suite_id`（自引用外键，最大链深 `3`，成环拦截返回 `400`）与 `persist_cookies`（跨步骤 Cookie 会话保留）；`regression_schedules` 新增 `timezone`（默认 `UTC`，支持 IANA 时区与夏令时校准）。
  - 新增 `mock_stubs` 表（`id`、`project_id`、`endpoint_id`、`name`、`method`、`path_pattern`、`match_query`、`match_headers`、`status_code`、`response_headers`、`response_body`、`delay_ms`、`enabled`、`hit_count`、`created_at`/`updated_at`）。
- **断言、多模式提取与安全内置函数扩容**：
  - 断言类型扩容至 **33 类**：在原有 32 类基础上于 Phase 20 新增 `jsonpath_in`（非空候选列表语义，布尔/数值严格区分，前后端与独立 `pytest` 导出包全量同步）；原 Phase 14 新增 `jsonpath_ne`、`jsonpath_all_eq`、`jsonpath_any_eq`、`jsonpath_len_eq`、`jsonpath_len_gte`、`jsonpath_len_lte`、`jsonpath_regex`（沿用线性 ReDoS 拦截）、`jsonpath_type`、`body_contains`、`binary_sha256_eq`、`binary_size_gte`。
  - `ExtractRule` 扩展 `match_mode`（`first | all | count | last`）与第 6 提取源 `source="binary"`（`sha256 | byte_length | filename`），并支持点路径 Token 解析。
  - `functions.py` 新增 `$url_encode`、`$url_decode`、`$hmac_sha1`、`$hmac_sha512`、`$canonical_query`、`$aes_gcm_encrypt` 及零 `eval/exec` 纯 AST 四则表达式函数 `$calc`（<=500 字符、<=64 AST 节点，严格白名单 `round` 与基础算术）。
- **执行闭环、并发 401 刷新与多源资产导入**：
  - `test_executor.py` 支持 `@service_alias` 路由、同字段多文件上传、`default_headers` 合并、`_EnvAuthManager`（启动前握手 + 并发单飞 401 刷新锁 + 预期 401/静态覆盖豁免）、`persist_cookies`、`skip_if` 与 `for_each`（单条目聚合保留 `TestRun.total == stream_lines` 四态流式不变量）；CLI / `runner_service` / `rerun-incomplete` / `ai_repairer` / `isolated_executor` / `portable_yaml` 全入口透传对齐。
  - 新增 `POST /api/v1/projects/{pid}/import/har`（HAR 1.2 静态资源过滤、HTTP/2 伪头与 `Cookie` 剥离、`Authorization`/请求敏感字段占位符化脱敏，以及轻量响应契约推演）；`openapi/import` 与 `openapi/diff` 支持 `.zip` 多文件跨文件相对 `$ref` 合并解析与流式 20MB Zip Bomb / 节点预算 / 路径穿越 / 符号链接阻断。
- **项目级契约 Mock 网关与生产 Ops 加固**：
  - 新增 `/api/v1/projects/{pid}/mocks` CRUD、`/api/v1/projects/{pid}/mocks/token`（`viewer+`，`Cache-Control: no-store`）与无状态运行时网关 `/mock/{pid}/...`（挂载于 SPA 路由之前；`AUTH_ENABLED=true` 且 `MOCK_GATEWAY_ALLOW_ANONYMOUS=false` 时强制校验项目 HMAC Mock Token 或项目 `viewer+` Bearer；短事务释放 DB 后异步 `delay_ms`；采用单遍无递归平衡模板渲染防 SSTI 并剥离 `Set-Cookie`/`Location`/`Refresh`/CORS 等危险头；未命中 Stub 回退 OpenAPI `response_schema` 示例合成；严禁读取/泄露 `Environment.secret_vars`；强制 `Content-Security-Policy: sandbox`、`X-Content-Type-Options: nosniff` 及 HTML/SVG/XML/JS 响应降级 `text/plain`）。
  - 加固 SSRF Fail-Closed 与双栈多安全 IP 建连回退、`RedisCoordinator` `ephemeral` 故障本地回退、`oidc_service` Discovery/JWKS 300s TTL 缓存 + 未知 `kid` 强制刷新、`docker-compose.yml` `--workers 1` 指标对齐与 `networkpolicy.yaml` 双栈 `ipBlock` 屏蔽云元数据；同步升级前端 32 类断言表单、HAR/ZIP/Mock UI 及 52 条 Vitest 用例。

### 4.11 Phase 15 极致测试 UX 工作台（零 Schema 变更，ADR-027）
- **交互式单用例调试与环境鉴权自检底座（100% 隔离子进程）**：
  - 保持数据库 `V011` 表结构与依赖零变更，[isolated_executor.py](../src/api_pilot/services/isolated_executor.py) 新增纯字典 `build_raw_env_execution_payload`（在 `db.rollback()` 归还连接池前提取 ORM 属性），[debug_service.py](../src/api_pilot/services/debug_service.py) 使用 `WeakKeyDictionary[AbstractEventLoop, ...]` 按事件循环隔离并发信号量并复用 `enforce_debug_rate_limit_async`（`RATE_LIMIT_DEBUG_PER_MINUTE=60`）。
  - 新增 `POST /api/v1/projects/{pid}/cases/debug`（`maintainer+`，`Cache-Control: no-store`）：支持已存用例或未保存草稿、0~5 条前置链路串跑（强行归置 `setup -> main` + 哨兵 `case_id=-1` 防 `phase` 乱序）、`persist_cookies`、单行 `dataset_row_index` DDT 调试；前置与目标全量拦截 `load_profile`（`422`）并封顶 `repeat <= 5`、`retry <= 2`、`delay_before_ms <= 5000`、`timeout_ms <= 30000`、`poll_until <= 30000`、`for_each <= 10`；`test_executor.py` 通过可选 `include_extracted_vars` 回传 4 重强制脱敏提取变量预览（含 `<4` 字符敏感提取与 `for_each` 全迭代合并），并返回基于脱敏快照生成的 POSIX cURL。
  - 新增 `POST /api/v1/projects/{pid}/environments/test-auth`（`maintainer+`，`Cache-Control: no-store`）：支持未入库草稿或已存环境合并测试，保留 `secret_vars_masked` 对应的库内密文、按运行时 `ALLOW_PRIVATE_NETWORK_URLS` / `ALLOWED_TARGET_HOSTS` 执行 `base_url`/`service_urls`/`@alias` SSRF 静态预检，走 `test_executor.py` `mode="test_auth"`（20s 客户端 / 30s 子进程超时）仅返回 `status_code`、`duration_ms` 与 `token_preview: "*** (len=N)"`（绝不泄露明文 Token）。
- **模块目录树与一键克隆**：
  - `GET /api/v1/projects/{pid}/cases` 新增精确 `module` 过滤参数；新增 `GET /api/v1/projects/{pid}/cases/modules`（`viewer+`）按模块聚合总条数与 `draft`/`approved`/`rejected` 分布。
  - 新增 `POST /api/v1/cases/{cid}/clone`（`maintainer+`，`201`）：深拷贝全量字段并将 `yaml_path` 置 `None`（防覆盖原用例磁盘 YAML）、`version=1`、`contract_fingerprint=None`、`review_status="draft"`，自动生成唯一 `case_code` 与独立 YAML 并写入 `case.clone` 审计日志。
- **前端一体化调试与可视化工作台**：
  - 全局上下文：`project.ts` 按项目维度记忆 `activeEnvId`（登出/401 自动清理），`AppShell.vue` 顶栏内置环境切换器与环境变量速览 Popover（点击一键复制 `{{var}}` / `@alias/`）。
  - 双栏即时试跑与点选：[CaseFormDrawer.vue](../frontend/src/components/cases/CaseFormDrawer.vue) 与 [EndpointsView.vue](../frontend/src/views/EndpointsView.vue) 集成 [ResponseInspector.vue](../frontend/src/components/cases/ResponseInspector.vue) 与 [JsonTreePicker.vue](../frontend/src/components/common/JsonTreePicker.vue)，支持 `Ctrl+Enter` 试跑、悬停响应 JSON/Header 一键 `+ 提取` / `+ 断言`（对 `jsonpath_*` 混合断言中的纯数字字符串通过双引号字面量保持类型无损，同时零污染纯字符串断言）、YAML 模式同步调试与回写；新增 [AuthConfigEditor.vue](../frontend/src/components/environments/AuthConfigEditor.vue)、[MultipartBodyEditor.vue](../frontend/src/components/cases/MultipartBodyEditor.vue)、[CaseAdvancedPanel.vue](../frontend/src/components/cases/CaseAdvancedPanel.vue)、动态函数助手 [TemplateInsertPopover.vue](../frontend/src/components/common/TemplateInsertPopover.vue) 及 [CasesView.vue](../frontend/src/views/CasesView.vue) 左树右表/一键克隆/批量加入测试集。

### 4.12 Phase 16 生产收口、通知与工作台升级、多场景评测与后端首批拆包（零 Schema 变更，ADR-028/029）
- **阶段一（分页止血）**：`GET /api/v1/projects/{pid}/cases` 增补 `ids`（去重上限 200、`INT4` 校验、跨项目静默过滤）与 `module_prefix`（双库 `escape="\\"`），`module` 归一化限制 `<= 100` 字符；`SuitesView`/`SuiteCaseSorter`/`ProjectOverviewView` 消除全量无分页拉取。
- **阶段二（真实实战验证）**：修复 Linux `strftime` 非法指令跨平台校验并产出 [DOGFOODING_REPORT.md](archive/DOGFOODING_REPORT.md)。
- **阶段三（3A 留存安全网 + 3B 抽屉拆包）**：零迁移支持飞书/钉钉/企微卡片（流式 `64 KiB` 截断、`max_redirects=0`、识别 HTTP 200 业务码、`PUBLIC_BASE_URL` 校验）、`POST /api/v1/projects/{pid}/schedules/test-notify`（`maintainer+`、`10 次/分` 限流、`no-store`、跨项目 IDOR 404、`viewer` 脱敏）；新增 `NTree` 多级目录树、空项目 3 步引导、全通道幂等 SSRF 中文排障提示与跨平台 Playwright 4 条黄金路径 CI；并入修复 SSRF/断路器拦截零虚耗配额与 H5 未授权头保护；`CaseFormDrawer.vue` 受控拆包精简至 `539` 行。
- **阶段四（`eval-llm` 扩容、AI/HAR 调优与后端首批绞杀者拆包）**：
  - `upsert_parsed_endpoints` 新增 `preserve_existing_metadata: bool = False`，`import_har_to_project` 显式传 `True`，仅填空缺字段绝不覆写既有 OpenAPI 权威 `summary`/`description`/`tags`/`request_schema`/`response_schema`/`contract_hash`。
  - `ai_generator._SYSTEM_PROMPT` 强化未授权用例显式置空认证头与无约束路径 ID 兼容状态码；`ai_repairer` 限制 `max_tokens=4096` 并要求简洁 JSON。
  - `api-pilot eval-llm` 新增可选 `--scenario ecommerce|ticketing|all`（默认 `ecommerce` 100% 向后兼容），内置双模式工单靶标 `services/eval_scenarios/ticketing.py`（`T1_ticket_estimated_hours`、`T2_ticket_closed_transition`）并补齐离线确定性 Mock。
  - 只读容器子进程加固（`_SUBPROCESS_ENV_ALLOWLIST` 增加 `PYTHONDONTWRITEBYTECODE` 且两处子进程命令显式加 `-B`），并完成首批低耦合拆包：`engine/load_runner.py`（动态注入客户端工厂保 `monkeypatch` 穿透）与 `services/coverage/{models,evaluator}.py`（回调注入维持无环 DAG 与 Facade 兼容）。

### 4.13 Phase 17 ~ 19 生产稳定性、专业 QA 核心能力与工程收敛（`V012` ~ `V013`，ADR-031/032/033）
- **Phase 17（`V012`）**：
  - 纯 Alembic 单轨托管（`V008+`），移除手写 DDL 双轨漂移；新增 `project_mock_tokens` 表与 `ix_case_results_run_status_id` 复合索引。
  - 执行器 NDJSON 流式回传采用 `"rb"` + `seek()` + `readline()` 字节偏移增量读（拆分 `stream_byte_offset` 与 `ingested_count`）；`GET /runs/{rid}` 支持 `include_results=false`，新增服务端分页 `GET /runs/{rid}/case-results`（默认列投影跳过大 JSON 列）与 `GET /case-results/{crid}`（RBAC 防越权 `403`）。
  - 持久化可轮转/吊销项目 Mock Token（`POST /mocks/token/rotate`、`DELETE /mocks/token`），`/mock/{pid}/...` 移除 `?mock_token=` Query 明文接收并采用 60s 节流 + 条件原子更新 `last_used_at`。
  - `/metrics?scope=process|cluster|all` 分离无 DB/Redis 依赖进程指标；复用 `ai_generation_jobs` 新增异步批量诊断 `POST /runs/{rid}/diagnose-failed/async`（`202`，防重 `409`）；`APP_ENV=prod` + `RUN_DISPATCH_MODE=worker` 禁止 SQLite。
- **Phase 18（`V013`）**：
  - `environments` 新增 `auth_profiles` 与 `data_sources`；`test_cases` 新增 `auth_profile` 与 `data_checks`。
  - 多角色身份槽位 `_MultiProfileAuthRegistry`（默认槽位按需握手、命名槽位惰性单飞初始化、并行零串权、`auth_profile="none"` 跳过鉴权）。
  - `engine/functions.py` 重构为静态 `_FUNCTION_REGISTRY`（括号/引号平衡 `_split_args`、异常零密钥回显）并零新依赖新增 10 个企业加密/签名函数：`$aes_cbc_encrypt`/`decrypt`、`$sm3`、`$sm4_cbc_encrypt`/`decrypt`（省略 IV 强制随机 `os.urandom(16)`）、`$rsa_oaep_encrypt`、`$rsa_pss_sign`、`$rsa_pkcs1_sign`、`$jwt_sign`（禁 `none`）、`$canonical_json`。
  - 新增 `engine/data_checker.py` 只读 PG/SQLite/Redis 数据校验器（IP Pinning、PG `READ ONLY` + 词法强只读 + 危险函数黑名单 + DSN 参数白名单、SQLite `DATA_SOURCE_SQLITE_ROOT` 根目录隔离 + 禁平台自身 DB 及 `-wal`/`-shm` + `set_authorizer()`、Redis 9 只读命令白名单与体积上限）；自愈强制禁止修改 `data_checks`；调试默认 `run_data_checks=false`。
  - 引入 `openpyxl>=3.1.5` 支持 `.csv`（UTF-8/BOM/GBK）/ `.xlsx`（`read_only=True` 防 Zip Bomb）DDT 导入导出（导出防公式注入）；新增防代码注入纯数据驱动独立 `pytest + httpx` ZIP 代码包导出（`GET /suites/{sid}/export-pytest`、`POST /projects/{pid}/cases/export-pytest`、`api-pilot export-pytest`）。
  - 新增 `POST /projects/{pid}/cases/batch-delete`（`with_for_update()` 清理套件引用）与 `POST /projects/{pid}/cases/batch-update`（基线与更新后 `CaseRevision` 快照 `source="batch_update"`）；正式套件 Pytest 启用 `-c os.devnull -o addopts= -p no:cacheprovider -p no:anyio -p no:faker -p no:asyncio`；新增独立多 Tab 快速调试工作台 `/projects/:pid/debug`（`sessionStorage` 全字段脱敏）。
- **Phase 19（零新增表）**：
  - `specs/schema_utils.py` 新增 `prune_schema_for_prompt` 与 `serialize_bounded_json` 替换 4 处 Prompt 无上限序列化锚点（绝不篡改原始 Schema / `mock_context`）。
  - 剩余 4 个后端巨石文件（`security.py`、`extractor.py`、`ai_generator.py`、`runner_service.py`）与 2 个前端视图（`EndpointsView.vue`、`CasesView.vue`）完成绞杀者拆包。
  - 清零 `SlidingWindowRateLimiter`/`rate_limiter` 死代码与 `hydrate_case_from_yaml` 空壳（`GET /projects/{pid}/cases` 仍宽容忽略旧客户端可选的 `hydrate_yaml` 查询参数）。

### 4.14 Phase 20 AI 生成卫生加固与 33 类断言（零新增表，ADR-034）
- **三态鉴权姿态 (`services/ai_gen/auth_posture.py`)**：通过 `ApiEndpoint.request_schema["security"].as_string().is_not(None)`（SQLite/PG 双库兼容）判断项目是否存在安全声明，结合单接口 `security`、`401/403` 响应与鉴权头参数返回 `protected | public | unknown`。
- **前置卫生规则 `apply_pre_grounding_hygiene`（`H7 → H9 → H10 → H8`）**：仅作用于非参数化 LLM 用例并在每次 `model_copy` 后经 `TestCaseSpec.model_validate` 复核（失败回滚告警）：
  - **H7（`single` 模式）**：禁止单接口产出全局 `phase="setup"`，降级为 `main` 并按提取变量自动补充局部 `depends_on` 与稳定前移重排；配套 `prepare_cases_yaml_batch` 两遍重映射批内撞码引用与 `enforce_single_endpoint_case_budget` 生产者-消费者依赖闭包。
  - **H9（`public` 姿态）**：将公开接口上“缺失凭据须返回 401/403”改写为 `2xx` 匿名校验并显式置空注入头；将“无效/过期 Token”改写为 `[2xx..., 401, 403]` 健壮性检查；同步剥离残留错误体 JSONPath 断言。
  - **H10**：基于 2xx Schema 类型映射与探测骨架，将标量字段上误用 `jsonpath_eq` 传入候选列表的断言转为 `jsonpath_in`（`array` 或未知非布尔类型、及 `jsonpath_ne` 列表仅告警）。
  - **H8**：缺失 `load_profile` 的负载断言（`p95_latency_lt`/`p99_latency_lt`/`error_rate_lt`/`rps_gt`/`success_count_lte`）在兼容的 `performance`/`idempotency` 用例上自动补齐默认档位，否则剥离并保底 `status_code`。
- **错误体接地清洗增强（`sanitize_ungrounded_error_assertions`）与 H4 修复**：新增共享 `extract_error_response_schema` 同时兼容 `OpenAPIParser` 包裹结构与扁平结构；覆盖全部 16 类 body JSONPath 断言、保留 `jsonpath_exists: false`、支持含 `>=400` 混合期望码双向接地检查。
- **巨型 Schema 智能压缩与隐式预算**：`Settings` 新增 `AI_GIANT_SCHEMA_CHARS`（默认 `24000`）与 `AI_GIANT_SCHEMA_MAX_CASES`（默认 `12`）；`prune_schema_for_prompt` 新增 `aggressive`/`compact`/`drop_read_only` 与 `$sameAs` 重复子树折叠；`format_baseline_request_for_prompt` 超 2000 字符时改用 `serialize_bounded_json` 保证合法 JSON；巨型接口未显式传入 `max_cases` 时启用隐式 LLM 用例上限（`exhaustive=12`/`standard=min(10, 上限)`，不影响确定性补充用例）并产出 `G1_giant_schema_compaction` 信息性告警。

### 4.15 Phase 21 重放断言对齐、DDT 环境鉴权继承与无消息体保护（零新增表，ADR-035）
- **环境鉴权头统一解析 (`services/ai_gen/auth_posture.py`)**：`resolve_env_managed_auth_headers` 汇总 `auth_config.inject_header` 与非空 `default_headers`（不含命名 `auth_profiles`）；`resolve_primary_auth_header` 为 H5/H9 确定待置空主认证头；`strip_managed_auth_placeholders` 仅剔除命中环境托管头的默认 `{{auth_token}}`/`{{api_key}}` 占位符。
- **DDT / 合成用例 / 探测全链路继承**：`synthesize_ddt_matrices` 与 `synthesize_protocol_and_non_functional_cases` 支持 `env_managed_auth_headers`，`SEC_DDT` 基于 OpenAPI `security` 全部备选头构造 `missing_auth`（显式置空 `""` 且不误清业务头）与 `invalid_token`/`expired_jwt`；`response_probe.probe_endpoints` 同步剥离环境已托管占位符；`format_environment_context` 输出 `default_headers` 非空键名（不泄值）。
- **卫生规则 H11 / H12 / H13 与 H3 / H8 协同**：
  - **H11**：展开 `repeat_statuses_eq` 误写的标量/单元素/互异候选集、对齐 `request.repeat`（多条长度矛盾仅告警）、剥离 `load_profile`/`poll_until` 互斥或非法期望；`idempotency` 含 `repeat_*` 时 H8 让位 H11。
  - **H12**：后置剥离环境已托管的冗余 `{{auth_token}}`/`{{api_key}}` 头，并将非 `Basic` 拼接篡改头（如 `Bearer {{auth_token}}tampered`）中的未定义占位符固化为静态伪造串（跳过 DDT、`auth_profile` 及 `extracted_vars` 中变量，`flow` 按序累积上游提取变量）。
  - **H13 / H3 / `PW_DDT`**：`HEAD` 或期望码含 `204`/`205`/`304` 时，H13 剥离 `json_schema` 与正体 JSONPath（保留 `jsonpath_exists: false`，纯无体另剥离 `body_contains`/`repeat_consistent_jsonpath`，不误伤期望纯 `200` 的 `If-None-Match` 用例）；H3 禁止向 `HEAD`/无体/非纯 2xx 用例追加 `json_schema`；`PW_DDT` 对 `HEAD`/`204`/`205` 不追加 `json_schema`。
- **重放 `304` 兼容**：`evaluate_assertions` 的 `repeat_consistent_jsonpath` 非 `strict` 模式认可 `{304, 400, 409, 422}`；`IDEM_REPLAY` 对 `PUT`/`PATCH` 第 2 次重放期望纳入 `304`。

### 4.16 Phase 22 `exists` 空值规范、路径采样与 H14~H16（零新增表，ADR-036）
- **`exists` 断言空值语义统一**：`assertions.py`、`pytest_exporter.py`、`build_default_expected_result` 与前置规则 **H14** 统一遵循 `_parse_exists_expected`（`None`/`""`/`"true"`/`"1"`/`"yes"` → `True`，`False`/`0`/`"false"`/`"0"`/`"no"` → `False`；H14 跳过 DDT 模板占位符）。
- **路径参数非空枚举与可用变量优先绑定**：`sample_valid_value` 跳过空/纯空白枚举首项；`build_baseline_request` 与 `coverage_planner` 通过 `_sample_non_empty_path_segment` / `_render_path_with_override` 优先绑定 `available_vars` 并确保多参数路径变异不产出空路径段或残留裸 `{param}`。
- **卫生规则 H15 / H16**：
  - **H15（后置，H4 后）**：仅当用例预期允许 2xx 时，移除或裁剪与 2xx 响应 Schema/探测对象属性名子串冲突（长度 ≥ 3）的 `body_not_contains` 项（绝不削弱纯 4xx/5xx 负向用例）。
  - **H16（前置，H14 后）**：基于 `engine/functions.py` 导出的 `KNOWN_DYNAMIC_FUNCTION_NAMES` 单一事实源，为带括号函数调用形态占位符（如 `{{random_str(6)}}`）补齐缺失 `$` 前缀；未知函数仅告警不强改；无括号变量名（如 `{{uuid}}`）原样保留。

### 4.17 Phase 23 多角色自动绑定、高危写操作防护与套件容错隔离（`V014`，ADR-037）
- **多角色自动推断与全链路绑定**：
  - `services/ai_gen/auth_posture.py`：`infer_endpoint_auth_profile` 遵循「显式 `default_auth_profile` 优先 → 认证/登录端点硬排除 → `public` 硬排除 → L1 静态路径段 / L2 OpenAPI `tags` / L3 排他角色声明（排除联合放行与 403/禁止语境）」三层匹配，单层多槽位歧义返回 `None`。
  - `GenerateCasesRequest` 与 `BatchGenerateEndpointsRequest` 新增可选 `default_auth_profile`，三入口（单接口同步/异步、批量异步）统一校验并返回 HTTP `400`。
  - `coverage_planner.py`（DDT/协议/SEC/PERF/IDEM）、`response_probe.py`（启用命名槽位时剥离基线默认 `authorization`/`x-api-key` 占位符并注入 `auth_profile`）、`single_endpoint.py`、`flow.py`、`prompts.py` 全链路联动；`env_auth.should_refresh_for_case` 依据渲染后 `status_code` 预期值与渲染后请求头判定 401 自动续期。
- **高危破坏性写操作识别与审批 `409` 防线**：
  - `services/case_risk.py` 为单一事实源（R1 改密/凭据轮转、R2 删改账号/权限/启停、R3 无前置删种子/批量清空），支持纯内存与 DB 批量上下文双层路径识别（`parameters`/`name`/`data_file`/`endpoint.path`/`rows_json`）、有界递归嵌套体键名收集、静态 UUID 路径识别与 8 位无效 ID 哨兵，排除登录/令牌签发类 `POST` 上游变量并仅依据路径变量豁免 R2/R3；不因业务负向 `400`/`422` 豁免 R1/R2。
  - `case_hygiene.py` 新增 `H17_high_risk_mutation`（`auto_fixed=False`）；用例列表/详情/创建/更新/导入统一注入 DB 上下文精确 `risk_level` 与 `risk_reasons`。
  - `POST /projects/{pid}/cases`（`review_status="approved"`）、`POST /projects/{pid}/cases/batch-review`、`PUT /cases/{cid}`（跃迁至 `approved` 或已通过用例从安全变异为高危）与 `POST /projects/{pid}/cases/batch-update`（已通过用例从安全升级为高危）命中高危且未传 `acknowledge_high_risk=True` 时均返回 HTTP `409 Conflict`（`detail.code = "HIGH_RISK_CASES_REQUIRE_ACK"`）；`import-yaml` 未确认高危自动降级为 `draft`；AI 预览保存显式落 `draft`；`auto_approve_on_trial_pass` 跳过高危草稿；前端 `CaseFormDrawer`/`CasesView` 全链路弹窗确认。
- **生产安全止血与静态托管加固（Phase 23.1）**：
  - `data_checker.py` 拒绝 PostgreSQL `E'...'` / `U&` 扩展字面量、强制连接级 `default_transaction_read_only=on` + `standard_conforming_strings=on` + `conn.read_only=True`、新增 SQLite `set_progress_handler` 超时中断并禁止指向平台自身 PG/Redis 实例；
  - `templates.py` 与 `redact.py` 禁止嵌套动态函数失败保留已展开明文并强制擦除 `actual_request.unresolved_vars` 中的敏感密钥；
  - `tabular_ddt.py` 接入 `safe_load_yaml_bounded` 与流式 `.xlsx` ZIP 防爆预检，`import_data_file` 改同步路由免阻塞事件循环；
  - `WEBHOOK_SECRET` 纳入生产基线校验并补齐 `/webhooks/trigger` 限流与同步等待并发保护；`serve_spa_frontend` 对缺失静态资源返 `404` 并下发分域 `Cache-Control`（前端监听 `vite:preloadError` 单次刷新）；`configure_logging` 生产模式显式设 `INFO` 级保障 Worker 运维日志可见。
- **鉴权槽位故障隔离与 `TestSuite.setup_failure_policy`（`V014`）**：
  - `test_suites` 新增列 `setup_failure_policy VARCHAR(32) NOT NULL DEFAULT 'fail_fast'`（合法值：`fail_fast | dependents_only`）。
  - 默认 `auth_config` 握手失败在锁内缓存 `_init_error`，仅影响 `uses_default_profile` 用例（首条 `error`、其余 `skipped`），`auth_profile="none"` 与健康命名槽位照常执行并并发；命名槽位 DDT 首行握手失败后其余行折叠为 `skipped`。
  - `dependents_only` 基于精准 `_extract_referenced_vars`（`{{var}}` / `{var}` / `for_each.items_var` / `skip_if.left`）维护显式 `depends_on` 与隐式缺失 `extract` 变量的双重传递闭包，`teardown` 阶段始终执行；能力全链路透传至 REST API、`context_builder`、`isolated_executor`、`ai_repairer`、`portable_yaml`、`cli`（同步补 `auth_profile` 与 `data_checks`）、`pytest_exporter` 及前端 `SuitesView.vue`。

### 4.18 Phase 24 零迁移生产稳定性与安全收尾（ADR-038）
- **Worker 韧性与停机契约**：启动先同步落盘首次健康文件与 Redis 心跳，心跳/巡检/调度独立协程运行且维护单飞；优雅停机按「停派发 → 带心跳排干 → 维护短超时收尾 → 停心跳」执行；自动维护槽位锁在执行异常或 `exec` 互斥时释放。
- **压测与子进程资源边界**：`load_runner` 固定并发工作池、显式连接池上限、首胜回调流式丢弃非样本响应体并输出 Top-5 `error_breakdown`；POSIX 子进程通过白名单环境变量在入口处施加 `RLIMIT_CPU`/`RLIMIT_AS`（仅 `>=256MB`）/`RLIMIT_NOFILE`，禁用 `preexec_fn`。
- **CAS 状态机与灾备原子化**：`TestRun` 取消走条件 `UPDATE`（先 CAS 再广播取消），流式入库校验 `status == "running"` 与 `worker_id`；优雅停机将 Run/AI Job 统一置 `interrupted`；`pg_dump`/`pg_restore` 双端启用 `--no-comments` 且恢复启用 `--single-transaction --exit-on-error`；手工备份复用带自动续期的分布式互斥锁（冲突返 `409`）。
- **异步 DNS、安全基线与前后端收尾**：全库 `async def` 出站校验经工作线程卸载（`oidc_service` 保持模块符号兼容）；AI 自愈三阶段统一锁定高敏字段/方法并阻断未确认高危升级；SSRF 禁用 `trust_env` 与代理环境变量、禁止普通/泛域名豁免回环 IP；导出前后端默认 `mask_secrets=true` 且 `viewer` 强制脱敏、`pytest_exporter` 与 `portable_yaml` 覆盖连字符头/Cookie/Redis DSN/`auth_config`/`auth_profiles`；`ApiToken` 禁止治理操作且生产禁永不过期/超 365 天；生产启动基线补齐 4 项 Fail-Fast；Alembic 全链前向不可假降级且 `/health/ready` 只读校验双账本；前端完善登出/401/跨 Tab 清场、`quickDebugStorage` 分级脱敏、`useAiJobsStore` 链式轮询退避熔断并显式锁定 `@codemirror/commands`。

### 4.19 Phase 25 Gotify 实战暴露短板加固与修复上下文对齐（零迁移，ADR-039）
- **Swagger 2.0 单文件上传路径统一**：`import_openapi_for_project` 非 ZIP 分支与 ZIP/URL/Diff 路径对齐，统一调用 `parse_swagger_or_openapi_bytes`（支持 OpenAPI 3.x 与 Swagger 2.0 JSON/YAML 自动转换）；底层 `parse_openapi_bytes`/`parse_openapi_json` 仍严格限定 OpenAPI 3.x。
- **非正主键边界诊断护栏与修复根因透传**：`ai_diagnoser._detect_non_positive_id_2xx_anomaly` 在无未解析占位符、主键路径段 `<= 0`、期望全 `4xx` 且实得 `2xx` 时触发确定性护栏——命中零值对象逃逸（`id == 0` 或 `0001-01-01` 时间前缀）强制改判 `real_bug` 并禁自修；契约显式声明 `404` 且未注明幂等删除的 `boundary`/`negative` 用例返 `200` 时将 `outdated_case` 改判为 `indeterminate` 并禁自修；`ai_repairer.generate_repair_proposal` 仅透传脱敏限长的 `root_cause`/`suggestion` 作为只读参考背景，不放松任何字段锁定与防断言放宽护栏。
- **前置卫生规则 H18 / H19**：`apply_pre_grounding_hygiene` 按 `H7 -> H19 -> H9 -> H10 -> H8 -> H11 -> H13 -> H14 -> H18 -> H16` 执行：
  - **H18**：对 `body_not_contains` / `body_contains`，在 `expected` 为空且 `target` 非空时自动归位 `target -> expected`，清洗列表空项并移除双空无效规则；
  - **H19**：传入目标环境 `valid_auth_profiles` 时归一化 `'default' -> None`、`'NONE' -> 'none'`、大小写偏差唯一对齐，并对未声明槽位按未授权意图/`recommended_auth_profile`/默认鉴权安全回退并留痕告警。
- **基线与只读探测托管鉴权占位符剥离**：`auth_posture.resolve_baseline_strip_auth_headers` 在默认 `auth_config` 或命名 `auth_profiles` 托管自动鉴权时，统一将 `authorization`、`x-api-key` 及端点 `apiKey` 安全头纳入基线剥离集，消除 `response_probe` 与 Prompt `baseline` 误报 `api_key` 缺失；对 `profile_name="none"` 与无托管鉴权环境不做额外剥离。

### 4.20 Phase 26 核心巨石文件绞杀者拆包与开源社区化完备包（零迁移，ADR-040）
- **声明式用例卫生管线（`src/api_pilot/services/hygiene/`）**：`case_hygiene.py` 收缩为薄 Facade，`HYGIENE_RULES` 统一声明全部 19 条规则（`H1`~`H19`）的 `id`、`stage: pre|post`、`order`、`scope: batch|case`、`requires_endpoint` 与 `modes`，按 `helpers` / `auth_rules` / `assertion_rules` / `payload_rules` / `structure_rules` / `pipeline` 模块化组织并保持与历史行为及告警顺序 100% 等价。
- **执行引擎与 CLI/前端布局瘦身**：`engine/test_executor.py` 拆离 `engine/case_runner.py`（DDT / `for_each` / `repeat` / `poll_until` / `load_profile` / `skip_if` / 脱敏提取预览）与 `engine/suite_runner.py`（阶段编排、依赖传递闭包、槽位隔离与无状态并发循环），主入口瘦身至 `< 300` 行且零相对导入，保持 `monkeypatch` 穿透与只读 `-B` 双入口兼容；`cli.py` 拆为 `src/api_pilot/cli/` 子命令包（含 `__main__.py` 支持 `python -m api_pilot.cli`）；`AppShell.vue` 拆出 `AppEnvSwitcher.vue`、`AppUserMenu.vue` 与 `AppSidebar.vue`。
- **开源治理与双语文档完备包**：根目录新增 Apache-2.0 `LICENSE`、`SECURITY.md`、`CONTRIBUTING.md`、`CHANGELOG.md`、`README_EN.md` 及 `docs/ARCHITECTURE.md`（含 Mermaid 总体部署、AI 自愈与纵深安全防御图），重写 `README.md` 突出 4 大差异化能力、同类项目对比与 3 分钟 `target_app` 快速体验。

### 4.21 Phase 27 原生薄层 MCP Server 与轻量无侵入 HTTP 录制代理（零迁移，ADR-041）
- **CLI 入口与薄层原生 MCP Server（`api-pilot mcp`，`src/api_pilot/mcp_server/`）**：
  - 基于官方 `mcp>=2.0.0,<3.0.0`（`MCPServer`）提供默认 `stdio` 传输（日志强制走 `stderr`）与可选 `streamable-http`（默认绑定 `127.0.0.1:8090`、`stateless_http=True`、`json_response=True` + `TransportSecuritySettings` DNS Rebinding `Host`/`Origin` 校验，非回环绑定须显式 `--allow-remote-bind`）。
  - 强制作为 **Thin HTTP Wrapper**（禁止导入 `sqlalchemy` 与 DB/ORM 层），通过 `--server`/`APIPILOT_SERVER_URL` 与项目级 `ap_live_` API Token（`--api-token`/`APIPILOT_API_TOKEN`，默认 Fail-Fast，仅显式 `--allow-anonymous` 允许本地开发）调用 `/api/v1/*`，全链路复用服务端 RBAC、审计、限流、SSRF 与隔离子进程；出站校验合法基址、永久封禁云元数据、`follow_redirects=False` + `trust_env=False`、有界响应读、结构化错误映射与全量 Token/环境密钥零回显脱敏。
  - 首批暴露 8 个工具：`list_project_resources`、`list_project_endpoints`、`import_or_diff_openapi`（默认 `diff`、仅接受 `spec_content`/`spec_url` 防 LFI、禁 `remove_deprecated`）、`debug_case`、`run_suite`、`get_run_summary`、`diagnose_case_result`、`propose_and_verify_repair`（客户端+服务端双重阻断 `real_bug`/非可自修归因，绝不自动 `apply`，显式输出 `unified_diff` 与高危警告供人工审阅）。
- **轻量无侵入 HTTP 录制代理与访问日志导入（`api-pilot record`，`src/api_pilot/recorder/`）**：
  - 纯用户态零新增依赖（`starlette` + `uvicorn` + `httpx`），绝不引入 eBPF 或特权容器依赖；`--listen` 强制仅允许本机回环地址（`127.0.0.1`/`localhost`/`::1`），`--target` 封禁云元数据与转发自环；透传时不破坏业务请求，录制环节复用 `har_parser.py` 与 `redact.py` 过滤静态资源、剥离危险头（`Cookie`/`Set-Cookie`/`X-CSRF-Token`/`Proxy-Authorization`）、双端脱敏请求与响应敏感凭据，并按 `(method, normalized_path)`（自动归一化整数 ID/UUID/长十六进制 ID）择优保留 `2xx JSON` 代表样本。
  - 支持原子 `0o600` 导出标准 HAR 1.2（`--har-out`）、通过 API Token 安全推送至 `POST /api/v1/projects/{pid}/import/har`（自动受服务端 `preserve_existing_metadata=True` 保护，绝不覆盖权威 OpenAPI 契约），以及可选 `--from-access-log` 线性无回溯解析 Nginx Combined 与 JSON Lines 访问日志。
  - 配套集成文档见 [docs/MCP_INTEGRATION.md](MCP_INTEGRATION.md)。

### 4.22 Phase 28 持久化领域业务上下文、任务级模型分层路由与安全草稿试跑分流（`V015`，ADR-042）
- **数据库增量迁移（`V015`）**：
  - `projects` 与 `api_endpoints` 新增列 `domain_context`（PostgreSQL `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='{}'`）。
  - 新增表 `llm_task_routes`（`task_type VARCHAR(32) UNIQUE`、`llm_config_id INTEGER FK llm_configs.id ON DELETE SET NULL`、`timeout_seconds`/`reasoning_effort`/`max_tokens`/`temperature`、`updated_at`）。
- **持久化领域业务上下文（Domain Knowledge Context）**：
  - 结构化 Schema `DomainContextSpec` 包含 `business_rules`（≤40）、`state_machines`（≤10，含 `entity`/`states`/`transitions`/`forbidden_transitions`/`notes`）、`error_codes`（≤40，含 `code`/`http_status`/`meaning`/`when`）、`role_matrix`（≤30）与可选只读 `code_summary`（≤4,000 字符），总序列化硬上限 16,000 字符，服务端写前与注入前自动执行凭据脱敏。
  - REST API：`GET/PUT /api/v1/projects/{pid}/domain-context`（`viewer+` / `maintainer+`）与 `GET/PUT /api/v1/endpoints/{eid}/domain-context`（`viewer+` / `maintainer+`，附三环节合并预算预览 `budget_preview`，绝不修改 `contract_hash` 且在 OpenAPI 重导时自动保留）；`POST/PUT /api/v1/projects` 同步支持可选 `domain_context`；Portable YAML Bundle v2.0 与 `contracts.yaml` 全链路保真。
  - 三环节自动合并注入（`请求级临时参数 > 端点级 > 项目级`，100% 向下兼容既有请求级 `business_rules`/`role_matrix`）：
    1) **AI 用例生成（单接口/串联流）**：字符预算 4,500，裁剪时发出 `D1_domain_context_truncated` 质量提示；
    2) **AI 根因诊断（`ai_diagnoser`）**：字符预算 3,500，内置确定性 F3 终态越权护栏（当持久化 `forbidden_transitions` 声明的禁止流转实得 `2xx` 且期望为 `4xx` 时，强制改判 `real_bug` 并置 `is_repairable_by_case_update=False`）；
    3) **受控自愈（`ai_repairer`）**：字符预算 2,500，作为只读业务约束背景防止误改合法状态机断言。
- **任务级 LLM 分层路由与异步受控自愈**：
  - 支持 5 个任务槽位：`generate_fast`、`generate_standard`、`generate_flow`、`diagnose`、`repair`；解析优先级 `显式 llm_config_id > llm_task_routes[task_type] > 全局默认 llm_config > .env 默认值`，删除被绑定的 `LLMConfig` 时通过 `ON DELETE SET NULL` 自动回退。
  - REST API：`GET /api/v1/llm-configs/task-routes`（任意登录用户只读查询含有效回退来源）与 `PUT /api/v1/llm-configs/task-routes`（`superadmin` 批量更新并记审计日志）。
  - 复用 `ai_generation_jobs` 异步任务中心扩展 `job_type="repair_proposal"` 与 `stage="repairing"`，新增 `POST /api/v1/case-results/{crid}/repair-proposals/async`（`maintainer+`、返回 `202 Accepted`、活跃同 `crid` 去重返 `409 Conflict`、`real_bug`/未诊断 Fail-Fast 返 `400`），同步保留原 `POST /api/v1/case-results/{crid}/repair-proposals`（`201`）向后兼容。
- **安全草稿试跑分流工作流（Safe Draft Triage）**：
  - 新增 `POST /api/v1/projects/{pid}/cases/triage-trial`（`maintainer+`、调试限流、`Cache-Control: no-store`），复用 `isolated_executor.py` 隔离子进程试跑与只读 `services/hygiene/` 复检，默认**严格跳过 R1~R3 高危写操作（零出站发包）**，返回三类分流视图：
    1) `ready_to_approve`：低风险 + 试跑通过 + 无严重 H 告警（支持前端一键批准）；
    2) `needs_review`：试跑失败/异常/跳过、存在严重 H 告警或压测跳过（高亮断言差异、错误与告警供人工重点核查）；
    3) `high_risk_manual`：R1~R3 高危写操作，始终跳过自动试跑并继续受 `409 HIGH_RISK_CASES_REQUIRE_ACK` 强制人工二次确认。
- **评测与前端同步**：
  - `api-pilot eval-llm` 新增 `--domain-context-mode none|persisted|compare`（含 `ticketing` 极简契约与持久化领域规则对照及 F3 状态机诊断消融指标），`LLM_MODE=mock` 离线全绿；
  - 前端同步上线项目/端点 `DomainContextEditor` 抽屉、LLM 配置中心任务级分层路由面板、报告页异步受控自愈进度与任务中心联动，以及用例库安全草稿试跑分流筛选面板 `DraftTriagePanel`。

### 4.23 Phase 29 声明式变量预处理管道（`pre_vars`）、受控外部 HTTP Helper Hook 与代码逃生舱（`V016`，ADR-043）
- **数据库增量迁移（`V016`）**：
  - `environments` 新增列 `pre_var_presets`（PostgreSQL `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='{}'`）与 `helper_hooks`（PG `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='{}'`，其中 `*.secret_headers` 采用 AES-256-GCM 静态加密存储并纳入 `rotate_encrypted_secrets` 密钥轮转）。
  - `test_cases` 新增列 `pre_vars`（PG `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='[]'`）。
- **声明式变量预处理管道（`pre_vars` / `pre_var_presets`）**：
  - `TestCaseSpec.pre_vars` 支持有序步骤列表，每步为三态之一：
    1) `kind="expr"`（可省略 `kind`，兼容 `[{name, expr, sensitive?}]`）：按序求值并写入当次请求作用域，后续步骤可直接引用前序变量及自动注入的 `_req_method` / `_req_path`；
    2) `kind="preset"`：引用环境 `pre_var_presets[preset]`（支持 `auto_apply=True` 按键名排序自动前置注入，严禁预设内再嵌套 `preset`）；
    3) `kind="helper"`：引用环境 `helper_hooks[helper]`，仅允许相对 `path`（以 `/` 开头，禁绝对 URL / `@` / `..`）、`query`、`json_body` 与 `extract` 规则（支持 `json`/`regex`/`header`/`text` 及步骤/提取项 `sensitive` 标记）。
  - 白名单动态函数库 `engine/functions.py` 扩展至 37 项（新增 `$json_get`、`$join`、`$lower`、`$upper`、`$substr`、`$hex_to_base64`），严格零 `eval()` / `exec()` 且异常零原文/密钥回显；`engine/extraction/templates.py` 与 `engine/pre_vars.py` 强制实施防 DoS 硬护栏（模板嵌套深度 `<= 6`、展开轮数 `<= 8`、容器递归 `<= 16`、展开后总步数 `<= 40`、单用例 Helper 调用 `<= 5`）。
  - 敏感全链路脱敏：任意 `sensitive=True` 产出值立即并入执行器敏感词表，在 `actual_request`、`actual_response`、`extracted_vars`（标注 `source="pre_var"` / `"helper_hook"` 与 `masked=True`）及失败 `error_msg` 中强制脱敏。
- **受控外部 HTTP Helper Hook 与安全红线**：
  - 集中配置于 `Environment.helper_hooks[name]`（`url`、`method: GET|POST`、`headers` 禁止写敏感键、`secret_headers` 强制 AES-256-GCM 加密、`timeout_seconds <= 10.0`、`max_response_bytes <= 262144`）。
  - 写接口执行 URL 静态 SSRF 预检、`PUT` 掩码原值保留库内密文、`viewer` 角色读取环境强制脱敏 URL 查询凭据并禁止调用连通性自检；新增 `POST /api/v1/projects/{pid}/environments/test-helper`（`maintainer+`、走隔离子进程 `mode="test_helper"`）。
  - 运行期 100% 走 `core/sec/ssrf.py` 逐跳 SSRF + IP Pinning + `ALLOWED_TARGET_HOSTS` + 跨源剥头，流式截断拦截 `> 256 KiB` 响应体，超时/非 2xx 明确报错且绝不回显 `secret_headers` 与环境密文；含 Helper 步骤用例在套件并发调度中保守串行。
  - `ai_repairer.py` 在 Prompt 及生成/验证/应用三阶段强制锁定 `TestCase.pre_vars`，彻底防范提示词注入篡改外部 Hook 配置。
- **全入口透传、代码逃生舱与前端可视化编排**：
  - 完整透传至 REST API（环境/用例 CRUD、克隆、`/cases/debug`）、Runner、`debug_service`、`isolated_executor`、`portable_yaml`（默认严格脱敏、`secret_headers` 永不写明文、重导入保原密文与 SSRF 校验）、无头 CLI（`run` / `run-yaml` / `run-bundle`）与 `pytest_exporter`。
  - 独立导出 `pytest + httpx` ZIP 包通过 `ast.parse` 门禁保证纯数据驱动无代码注入，`.env.example` 仅输出 `HELPER_<NAME>_<HEADER>` 占位符，并预留标准本地扩展钩子 `hooks.py`（`register_custom_functions`、`before_case`、`before_request`、`after_response`）供用户本地扩展非标签名与自定义逻辑。
  - 前端提供 `PreVarsEditor.vue`（编排 + 只读预览）、`PreVarPresetsEditor.vue`、`HelperHooksEditor.vue`（含连通性自检），接入环境管理 4 分区 Tab、用例表单/详情只读抽屉与快速调试台（`sessionStorage` 脱敏保存），并修复嵌套占位符变量依赖分析。

### 4.24 Phase 30 协议边界克制扩展——原生 SSE 流式 HTTP 与轻量 GraphQL 支持（零迁移，ADR-044）
- **零数据库迁移、零新增第三方依赖**：复用既有 `TestCase.request_data`、`ApiEndpoint.request_schema` 与 `CaseResult.actual_response` JSON 列，数据库保持纯 Alembic 单轨基线 `V016`（当阶段基线，未新增迁移）。
- **阶段 A — SSE（Server-Sent Events / 流式 HTTP）原生支持**：
  - `RequestSpec` 扩展 `stream_mode: "sse"`、`max_events`（1~500，默认 100）、`stream_timeout_ms`（200~300000，默认 30000）、`stop_on_data`（如 `[DONE]`）；未设 `stream_mode="sse"` 禁止设置子参数；在 `RequestSpec`、`TestCaseSpec`、`CaseDebugDraft` 统一拦截与 `load_profile` / `for_each` / `poll_until` / `repeat > 1` 互斥。
  - `engine/http_transport.py` 基于 `httpx.stream()` 实现增量 UTF-8 按行 SSE 帧解析器 `_SseFrameDecoder`（标准 `event`/`data`/`id`、忽略注释行、零无界缓存），在逐跳 SSRF IP Pinning、跨源剥头与 `max_response_bytes` 字节上限内准确采集 `ttfb_ms`、`first_event_ms`、`event_count`、`bytes_read`、`stopped_by_sentinel`、`truncated_reason`（`max_events` / `timeout`）、聚合文本与末帧 JSON；支持 401 刷新重连与 `stream_timeout_ms` 超时优雅截断。
  - `AssertionType` 扩至 38 类（原有 33 类零改动），新增 5 类流式断言：`ttfb_lt`、`sse_event_count_gte`、`sse_any_data_contains`、`sse_concat_contains`、`sse_last_jsonpath_eq`；支持 `source="text", expression="sse_concat"` 提取聚合文本与 `source="json"` 提取末帧 JSON；`actual_response["sse"]` 限制前 50 帧 / 单帧 2048 字符 / 聚合 16384 字符，且对内嵌 JSON 字符串帧、`concat_text` 与 `text` 预览执行全链路敏感脱敏。
  - 同步适配 `debug_service`（调试封顶 `max_events <= 50`、`stream_timeout_ms <= 15s`、脱敏 cURL 追加 `-N`）、`pytest_exporter`（内置流式消费与 5 类 SSE 断言可离线运行）、`ai_repairer`（权重登记 + 锁定 `stream_mode`）与 `H3`/`H8` 自动跳过 SSE；内置 `target_app` 新增 `include_in_schema=False` 的 `/events/stream` 与 JWT 鉴权 `/events/secure-stream`。
- **阶段 B — GraphQL 轻量契约、声明式执行与 `H20` 护栏**：
  - 零依赖解析器 `specs/graphql_parser.py` 支持标准 Introspection JSON 与常见 SDL（`schema`/`type`/`extend type`/`input`/`enum`/`scalar`/`interface`/`union`/`@deprecated`/循环引用与深度防 DoS，明确忽略 Subscription），将每个 Query/Mutation 映射为独立 `ApiEndpoint`（`method="POST"`、`path="<endpoint_path>#<query|mutation>.<field_name>"`），无缝复用 `contract_hash` 与字段级 Diff 影响分析（`contract_impact.py` 扫描 `request.graphql.variables`）。
  - 新增 REST 契约入口：`POST /api/v1/projects/{pid}/graphql/import`（文件）、`import-text`、`import-url`（SSRF IP Pinning + 限流 + 体积上限）、`diff`（文件）、`diff-text`。
  - `RequestSpec` 新增声明式 `graphql: {query, variables, operation_name}`（强制 `POST` 且与其余 4 种请求体互斥），执行期渲染 `{{var}}` 模板、自动剥离路径 `#fragment` 并复用 `POST` + JSON 底座；`portable_yaml` 与 `pytest_exporter` 对 `graphql.variables` 敏感键强制脱敏。
  - 声明式卫生管线 `HYGIENE_RULES` 扩至 20 条（原 `H1~H19` 不变），新增 **`H20_graphql_errors_guard`**（`post`, `order=95`）：正向 GraphQL 用例自动补齐 `jsonpath_exists($.errors, false)`，负向/边界/安全允许 200 用例缺失 `$.errors` 校验时告警；`sanitizer.py` 放行 `jsonpath_exists(..., false)` 与 GraphQL 标准 `$.errors` 路径防误删，`mock_llm.py` 支持离线生成 4 策略 GraphQL 用例；内置 `target_app` 新增 `include_in_schema=False` 的 `/graphql` 演示端点。
  - 前端同步提供资产导入「GraphQL 契约」Tab（URL / 文本 / 文件 + Diff 预览）、用例编辑器与快速调试台 GraphQL Query/Variables 编辑与 SSE 配置、`SseTimelineViewer` 事件时间线与一键加断言（接入调试台与运行报告抽屉），以及 `sessionStorage` GraphQL 敏感变量脱敏。

### 4.25 Phase 31 核心千行巨石文件二次绞杀者拆包（零迁移，ADR-045）
- **零数据库迁移、零新增依赖、零外部符号破坏**：保持纯 Alembic 单轨既有基线不变；所有拆分子模块采用扁平绝对导入，原入口保留薄 Facade 重导出全部既有公开/私有符号。
- **三大巨石拆包边界**：
  - `services/ai_job_service.py` → `services/ai_jobs/{__init__,exceptions,locks,lifecycle,submitters,executors}.py`；
  - `engine/case_runner.py` → 抽离 `engine/case_helpers.py` 与 `engine/case_loops.py`；
  - `services/pytest_exporter.py` → `services/pytest_export/{__init__,templates,sanitizer,packager}.py`。
- **契约回归与防回潮门禁**：`tests/test_phase31_strangler_contracts.py` 校验门面符号对象身份、引擎模块零相对导入、内嵌导出模板 `ast.parse` 合法，并强制行数预算：`ai_job_service.py < 250`、`case_runner.py < 800`、`pytest_exporter.py < 120`。

### 4.26 Phase 32 原生 WebSocket 全链路与可选 gRPC Unary 适配器（零迁移，ADR-046）
- **零数据库迁移**：复用既有 `TestCase.request_data` / `ApiEndpoint.request_schema` / `CaseResult.actual_response` JSON 列，不引入新迁移（当时基线 `V016`）。
- **原生 WebSocket 契约与执行**：
  - `RequestSpec` 新增 `websocket: WebSocketSpec`，强制 `method="GET"`，与 4 种请求体、`stream_mode`、`poll_until`、`repeat > 1` 严格互斥；步骤模型 `WebSocketStepSpec` 支持 `send_text`、`send_json`、`recv`、`wait_ms`，并约束步骤数 `<= 50`、`max_messages <= 200`、`max_message_bytes <= 1 MiB`、子协议 token 白名单、连接/接收超时（`connect_timeout_ms` 200~60000ms）。
  - `engine/ws_transport.py` 基于 `websockets 17.4` 同步客户端，100% 复用 `core/sec/ssrf.py` 逐跳 SSRF 校验与建连期 IP Pinning，强制 `proxy=None`、禁止跟随 3xx 重定向（作为握手失败结果记录并脱敏）。
  - 新增 4 类 WebSocket 断言：`ws_message_count_gte`、`ws_any_message_contains`、`ws_last_jsonpath_eq`、`ws_close_code_eq`，断言总数由 38 扩展至 **42 类**；同步打通调试（脱敏配置与 cURL）、`pytest_exporter`、`ai_repairer` 高敏字段锁定、`H3`/`H8` 自动跳过与前端时间线查看器。
- **可选依赖组 `api-pilot[grpc]`**：`pyproject.toml` 新增可选依赖组 `grpc = ["grpcio>=1.68.0", "grpcio-reflection>=1.68.0", "protobuf>=5.28.0"]`；`specs/grpc_reflection.py` 支持 Proto Descriptor JSON 解析与可选 Server Reflection 拉取，明确仅映射 Unary 方法并忽略流式 RPC；`engine/grpc_transport.py` 提供 Unary 调用适配、目标地址 SSRF 校验、metadata 脱敏与结构化错误返回（未安装可选依赖时返回 `GRPC_OPTIONAL_DEPENDENCY_MISSING` 提示）。

### 4.27 Phase 33 无侵入流量录制增强与 MCP 协同闭环（零迁移，ADR-047）
- **零数据库迁移、零新增依赖**：录制代理、串联合成与 ASGI 中间件均复用 `starlette` + `uvicorn` + `httpx`；数据库保持当时基线 `V016`。
- **正向多目标代理与安全边界**：`api-pilot record --mode forward` 强制仅监听本机回环地址，仅接受明文 HTTP 绝对请求 URI；目标主机默认仅允许回环，其他主机须通过 `--allow-host`（host / `host:port` / 通配域名 / CIDR）显式放行，永久封禁云元数据主机与转发自环；`CONNECT` 方法统一返回 `501 Not Implemented`，不生成/劫持自签 CA 证书。
- **跨请求自动串联与 ASGI 中间件**：`recorder/flow_synthesizer.py` 从前序 `2xx JSON` 响应识别动态令牌/主键并生成带 `ExtractRule` 与 `depends_on` 的依赖链用例，CLI 支持 `--synthesize-flow [output.json]`；`recorder/asgi_middleware.py` 提供 `ApiPilotRecorderMiddleware`（`sample_rate`、`exclude_paths`、`max_body_bytes`、`har_out` 原子导出与共享 `TrafficRecorderStore`）。
- **HAR 一键转 Mock API 契约**：新增 `POST /api/v1/projects/{pid}/import/har-to-mocks`（`201 Created`、`maintainer+`，支持 `multipart/form-data file` 或 `application/json` 的 `har_text`；缺必要字段返回 `422`、非法 Content-Type 返回 `415`、非法 HAR 返回 `400`）。最多处理 500 条记录，仅保留 `2xx` 响应，动态路径段归一化为 `{id}`/`{uuid}`，响应头按安全白名单过滤，按 `(method, path_pattern)` 幂等 upsert 并写入审计日志；响应体 `{created, updated, skipped, stubs}`。`api-pilot record --as-mock` 直接推送该接口；MCP 第 9 个工具 `import_recorded_har` 支持 `target="cases"|"mocks"` 并强制 `preserve_existing_metadata=True`。

### 4.28 Phase 34 响应后置管道 `post_vars`（`V017`）、`init-helper` 与只读仓库上下文同步（`V017`，ADR-048）
- **数据库增量迁移（`V017`）**：新增 `0011_v017_case_post_vars.py`（`down_revision="V016"`，前向不可假回滚），向 `test_cases` 新增 `post_vars`（PostgreSQL `JSONB` / SQLite `JSON`，`NOT NULL`，`server_default='[]'`）；`0001_v007_baseline.py` 同步裁剪后置列，保证双库离线 `alembic upgrade head --sql` 零错误且无 `VALUES (NULL`。
- **响应后置声明式管道（`post_vars`）**：
  - 复用 `PreVarStep` 三态联合（`expr` / `preset` / `helper`）与 `when` 条件（`left` + 白名单操作符 `eq|ne|empty|not_empty|contains|not_contains`），在响应返回后按序求值并写入当次/后续上下文；注入只读元变量 `_resp_status`、`_resp_text`、`_resp_headers_json`，禁止步骤名占用保留前缀 `_resp_`；不自动注入环境 `auto_apply` 预设；单用例与有效展开步数上限 `30 / 40`，单用例 Helper 调用 `<= 5`。
  - 敏感值（`sensitive=True` 或敏感键名/密文键）全链路脱敏，`post_vars` 纳入 AI 自愈三阶段锁定字段；完整透传 REST API、YAML/Bundle 导出、CLI、调试与独立 `pytest` 导出。
- **断言与纯函数扩展**：新增 3 类变量断言 `var_eq`、`var_contains`、`var_jsonpath_eq`（`target` 格式 `var_name:$.a.b`），断言总数扩展至 **45 类**；`engine/functions.py` 补齐 `$b64_decode`、`$json_dumps`、`$regex_extract`、`$aes_cbc_decrypt`、`$aes_gcm_decrypt`、`$sm4_cbc_decrypt`、`$hmac_sha256_b64` 共 7 项，白名单纯函数总计 **44 项**（零 `eval`/`exec`）。
- **CLI 扩展**：
  - `api-pilot init-helper [--out ./apipilot_helper] [--name custom_signer] [--port 8099] [--force]`：生成 `helper_app.py`、`test_helper_app.py`、`helper_hook_config.json` 与 `README.md`，模板零硬编码密钥、Bearer 恒定时间校验并执行 `ast.parse` 语法门禁。
  - `api-pilot sync-context --repo <dir> [--dry-run] [--out <json>] [--server <url>] [--project-id <id>] [--api-token <token>]`：纯静态只读扫描（Python AST + TS/JS/Java/Go 线性正则，单文件 `<= 512 KiB`、默认最多 500 文件、跳过依赖与测试目录，绝不 import/exec/eval 目标代码），输出脱敏后的项目级/端点级 `DomainContextSpec`，并通过 `PUT /api/v1/projects/{pid}/domain-context` 与 `PUT /api/v1/endpoints/{eid}/domain-context` 幂等同步。
  - `api-pilot record --mode forward --synthesize-flow [out.json] --as-mock`：组合正向多目标代理录制、跨请求串联与 HAR 转 Mock 推送。
- **MCP 10 Tools 边界**：工具集收敛为 10 个核心工具（`list_project_resources`、`list_project_endpoints`、`import_or_diff_openapi`、`import_recorded_har`、`sync_domain_context`、`debug_case`、`run_suite`、`get_run_summary`、`diagnose_case_result`、`propose_and_verify_repair`）；严格 Thin HTTP Wrapper（禁止导入 DB/ORM/Service 模块）、项目级 `ap_live_` Token/可选本地匿名豁免、复用服务端 RBAC/审计/限流/SSRF/隔离执行；仍严禁暴露删除操作、服务端文件路径与自动 `apply` 修复。

### 4.29 `v1.1.0` 生产高可用加固与开源分发契约（零迁移，ADR-049）
- **子进程凭据隔离与防自查增强**：`strip_dsn_credentials` 在构建执行器载荷时剥离平台 PG/Redis 明文凭据（兼容 libpq 多主机与 Redis `?db=N`，并预先解析相对 SQLite 路径）；`engine/data_checker.py` 对 IPv4-mapped IPv6 与完整 `127.0.0.0/8` 回环段做归一化并按整实例 `(host, port)` 禁止自查平台库与平台 Redis。
- **PostgreSQL 连接池与超时治理**：新增 `DB_POOL_TIMEOUT_SECONDS`（默认 30）、`DB_CONNECT_TIMEOUT_SECONDS`（默认 10）、`DB_STATEMENT_TIMEOUT_MS`（默认 30000）、`DB_IDLE_IN_TRANSACTION_TIMEOUT_MS`（默认 60000）；Alembic 迁移、在线热备/恢复及 500 行分批清理豁免语句超时并在 `tar.gz` 压缩或扫盘前释放事务；API Token `last_used_at` 采用 60 秒内存节流与标量提取防回滚懒加载。
- **无 RWX 多副本防分裂与第 17 个 CLI 子命令**：新增 `BACKUP_STORAGE_SHARED`（默认 `true`）；在 `RUN_DISPATCH_MODE=worker` 且 `BACKUP_STORAGE_SHARED=false` 时，Web 备份接口统一返回 HTTP `503`、`MaintenanceTicker` 跳过本机定时备份、改由独立 K8s `CronJob`（`deploy/k8s/backup-cronjob.example.yaml`）运行 `api-pilot backup` 写向专属 RWO PVC；每个 Worker 节点独立周期清理本机 `/data/runs` 孤儿目录；`YAML_MIRROR_ENABLED=false` 时 `portable_yaml.py` 零本地写盘且 `/health/ready` 豁免 `cases_dir`。
- **PEP 517 发行与前端双语底座**：`pyproject.toml` 使用 `hatchling>=1.27.0` + PEP 639 元数据，Wheel 内嵌 `api_pilot/_alembic_assets/` 实现脱离源码树运行 CLI 与迁移（前端完整 Web UI 随 Docker 镜像或源码构建交付）；CLI 顶层支持 `-V`/`--version`；前端补齐 44 项动态函数并接入 `vue-i18n` 实现登录页、核心导航壳层、环境切换器、AI 任务抽屉与项目广场中英双语实时切换。

### 4.30 V018 审计加固前向迁移与安全基线收敛（V018，ADR-050）
- **前向单轨迁移**：新增 `0012_v018_audit_remediation_hardening.py`（`down_revision="V017"`，前向不可假回滚），为当前最新前向迁移基线 `V018`，双库离线 `--sql` 与在线升级均保持幂等可重放；PostgreSQL 执行列宽扩宽，SQLite 依赖动态类型并跳过 `ALTER COLUMN`。
- **列宽与唯一索引演进**：同步 `users.username`/`email` 与审计、配置、回调字段的列宽契约（`audit_logs.resource_id` 扩宽至 `VARCHAR(512)`、`llm_configs.api_key` 扩宽至 `VARCHAR(1024)`、`test_runs.callback_url` 扩宽至 `VARCHAR(2000)`）；新增 `uq_case_revisions_case_id_version`（`case_revisions(case_id, version)`）、`uq_test_cases_project_case_code`（`test_cases(project_id, case_code)` 非空部分唯一索引，豁免 `case_code = ''`）与 `uq_llm_configs_single_default`（`llm_configs` 单一默认配置部分唯一索引 `WHERE is_default`，SQLite `is_default = 1` / PostgreSQL `is_default IS TRUE`）。
- **脏库幂等去重与 JSON 语义清洗**：在线升级建索引前幂等收敛同项目重复非空 `case_code`（保留一条并以 `__dup_<id>` 截断至 64 字符）、重复 `case_revisions(case_id, version)`（保留最大 `id`）与多条 `llm_configs.is_default`（仅最大 `id` 保持默认）；`JsonVariant(none_as_null=True)` 全模型启用，清洗历史 `JSON 'null'`：可空列还原 SQL `NULL`，非空列表列回填 `'[]'`，非空字典列回填 `'{}'`。离线模式仅输出 DDL，不执行数据回填。
- **安全基线收敛**：高危写操作继续强制 `409 HIGH_RISK_CASES_REQUIRE_ACK` 人工二次确认门禁；项目资源查询对不存在资源与非项目成员统一返回防枚举 `404`，不泄露资源是否存在或归属信息。

## 5. Non-Goals 与安全边界
- 严禁让大模型直接生成 Python 代码并执行 `eval()` / `exec()`。
- 不包含前端 UI 自动化（Playwright / Selenium / Appium）。
- 明确不覆盖重量级与异构非目标场景：**GraphQL Subscriptions / Dubbo / Kafka / 分布式压测** 保持为 Non-Goal；原生 SSE、轻量 GraphQL、原生 WebSocket 与可选 gRPC Unary 已按 4.24 / 4.26 的受限边界纳入协议范围。
- SAML / 企业 AD-LDAP 若无 OIDC 网关暂不直接原生内置，推荐通过 Keycloak / Dex / Auth0 暴露标准 OIDC Discovery 接入。
