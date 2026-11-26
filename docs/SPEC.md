# ApiPilot 需求规格与架构边界（SPEC.md）

## 1. 项目定位与 GitHub 参考借鉴
`ApiPilot` 是基于大语言模型的自动化接口测试生成、执行与故障诊断平台（MVP 阶段仅实现后端核心引擎与 REST API）。

架构设计借鉴自以下 GitHub 开源实践：
1. **Schemathesis (`specs/` 分层思想)**：将 OpenAPI 文档解析与 `$ref` 展开隔离在 `src/api_pilot/specs/` 层，输出统一的内部契约模型，解耦协议格式与执行引擎。
2. **HttpRunner (步骤化 DSL 思想)**：使用声明式 JSON 用例模型描述 `request`、`extract`（JSONPath 变量提取）与 `assertions`（多维度断言），支持多接口串联时共享上下文变量 `{{var_name}}`。
3. **TestPilotAI (生成-运行-自修复闭环)**：结合“Pydantic 结构化校验自动重试修复（生成期）”与“AI 失败根因诊断（执行期）”，提升用例可用率与定位效率。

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
* `case_type`: `"positive" | "boundary" | "negative" | "security"`
* `priority`: `"P0" | "P1" | "P2" | "P3"`
* `phase`: 可选执行阶段 `"setup" | "main" | "teardown"`（默认 `"main"`；即使 `main` 阶段用例失败，`teardown` 阶段清理用例仍保证执行）。
* `load_profile`: 可选并发压测配置 `{ concurrency: 1~200, total_requests: 1~5000, timeout_seconds: 1.0~300.0 }`；配置后执行引擎在隔离 Pytest 子进程内以异步协程并发施压并输出 `load_metrics`。
* `request`: 除 `method`、`path`、`headers`、`query`、`json_body` 外，支持互斥可选体 `form_body`（表单键值）与 `multipart_body`（声明式表单与内联文件 `{filename, content|content_base64, content_type}`）、单用例 `timeout_ms`（100~300000ms）、重放次数 `repeat`（1~50，默认 1）与前置等待 `delay_before_ms`（0~60000ms）。
* `assertions[].type`: `"status_code" | "jsonpath_eq" | "jsonpath_contains" | "jsonpath_exists" | "response_time_lt" | "json_schema" | "header_eq" | "jsonpath_gt" | "jsonpath_gte" | "jsonpath_lt" | "jsonpath_lte" | "p95_latency_lt" | "p99_latency_lt" | "error_rate_lt" | "rps_gt" | "success_count_lte"`（其中 `json_schema` 缺省 `expected` 时自动复用关联 `api_endpoints.response_schema`，且支持按 `error_responses` 匹配非 2xx 错误体）。
* 动态占位符：`{{var_name}}`（上下文/环境变量/DDT 行参数）、`{{$random_phone}}`、`{{$random_email}}`、`{{$random_str}}`。
* **参数化 / 数据驱动（DDT）**：用例支持可选 `parameters`（内联参数行列表 `list[dict]`）与 `data_file`（相对 `{CASES_DIR}/project_{project_id}/` 的 YAML 数据集路径，如 `data/orders.yaml`）；运行期按行展开执行（变量优先级：`行参数 row_vars` > `提取上下文 context_vars` > `环境 global_vars`），支持 `assertions[].expected` / `target` 使用 `{{var}}` 动态渲染。
* **YAML 持久化路径**：单条用例以独立 `.yaml` 文件存储于 `{CASES_DIR}/project_{project_id}/{case_code}_{id}.yaml`（默认 `CASES_DIR=./cases`）；项目数据文件位于 `{CASES_DIR}/project_{project_id}/data/*.yaml`；环境与测试集快照同步至 `environments.yaml` 与 `suites.yaml`。

## 3. 数据库表设计（SQLite / SQLAlchemy 2.0）
1. `projects`: `id`, `name`, `description`, `created_at`
2. `environments`: `id`, `project_id`(FK), `name`, `base_url`, `global_vars`(JSON), `created_at`
3. `llm_configs`: `id`, `name`, `provider`, `base_url`, `api_key`, `model`, `is_default`, `created_at`（支持后续前端动态配置 DeepSeek/通义/OpenAI 等云端 API；查询接口返回脱敏后的 `api_key_masked`）
4. `api_endpoints`: `id`, `project_id`(FK), `method`, `path`, `summary`, `tags`(JSON), `request_schema`(JSON), `response_schema`(JSON), `is_deprecated`(bool), `created_at`；唯一约束 `(project_id, method, path)`
5. `test_cases`: `id`, `project_id`(FK), `endpoint_id`(FK), `case_code`, `module`, `name`, `case_type`, `priority`, `phase`(`setup|main|teardown`), `preconditions`(JSON), `steps`(JSON), `test_data`(JSON), `expected_result`, `parameters`(JSON), `data_file`, `load_profile`(JSON 可空), `yaml_path`, `request_data`(JSON), `extract_rules`(JSON), `assertions`(JSON), `is_ai_generated`(bool), `updated_at`（作为索引与外键关联表，并与磁盘 `.yaml` 文件双向同步）
6. `test_suites`: `id`, `project_id`(FK), `name`, `case_ids`(JSON 有序列表), `created_at`
7. `test_runs`: `id`, `suite_id`(FK), `env_id`(FK), `status`(`pending|running|completed|failed|cancelled`), `total`, `passed`, `failed`, `duration_ms`, `started_at`, `finished_at`
8. `case_results`: `id`, `run_id`(FK), `case_id`(FK), `case_name`, `status`(`passed|failed|error`), `duration_ms`, `actual_request`(JSON), `actual_response`(JSON), `assertion_results`(JSON), `error_msg`, `ai_diagnosis`

### 3.1 表字段约束与外键语义补充
- **主键与时间戳**：8 张表统一使用自增整型 `id`；`created_at` / `updated_at` 统一存储 UTC 时间。
- **JSON 字段默认值**：`global_vars`、`request_schema`、`response_schema`、`actual_request`、`actual_response` 默认 `{}`；`tags`、`extract_rules`、`assertions`、`case_ids`、`assertion_results` 默认 `[]`。
- **外键与级联策略**：
  - 属于 `projects` 的子资源（`environments`、`api_endpoints`、`test_cases`、`test_suites`）配置 `ON DELETE CASCADE`。
  - `test_cases.endpoint_id` 可空（`ON DELETE SET NULL`），允许存在未绑定接口资产的自定义用例。
  - `test_runs.suite_id` 配置 `ON DELETE CASCADE`；`test_runs.env_id` 可空（`ON DELETE SET NULL`），避免删除环境破坏历史批次记录。
  - `case_results.run_id` 配置 `ON DELETE CASCADE`；`case_results.case_id` 可空（`ON DELETE SET NULL`），保留 `case_name` 与请求/响应快照。
- **默认 LLM 配置互斥与脱敏**：
  - `llm_configs.is_default` 在同一时间最多允许一条为 `true`（新增或更新为默认时，在同一事务内将其他记录置为 `false`）。
  - `api_key_masked` 规则：长度 `>= 8` 时保留前 3 位与后 4 位（如 `sk-****1234`），否则统一返回 `****`。

## 4. 后端 REST API 契约（前缀 `/api/v1`）
* `GET /health`: 健康检查（根路径或 `/api/v1/health` 均保留 `/health` 根路由）
* `GET/POST /api/v1/projects`, `GET/PUT/DELETE /api/v1/projects/{pid}`, `GET /api/v1/projects/{pid}/export-bundle`, `POST /api/v1/projects/import-bundle`: 项目管理与整项目可移植 YAML Bundle 迁移
* `GET/POST /api/v1/projects/{pid}/environments`, `PUT/DELETE /api/v1/projects/{pid}/environments/{eid}`, `GET /api/v1/projects/{pid}/environments/export-yaml`, `POST /api/v1/projects/{pid}/environments/import-yaml`: 测试环境管理与 YAML 导入导出
* `GET/POST /api/v1/llm-configs`, `PUT/DELETE /api/v1/llm-configs/{cid}`, `POST /api/v1/llm-configs/{cid}/test`: 动态 LLM 云端配置管理（含连通性检查、默认项切换互斥，列表与详情响应仅返回脱敏 `api_key_masked`）
* `POST /api/v1/projects/{pid}/openapi/import`, `POST /api/v1/projects/{pid}/openapi/import-url`, `POST /api/v1/projects/{pid}/openapi/diff`, `POST /api/v1/projects/{pid}/openapi/diff-url`: 支持上传或通过 HTTP(S) URL 导入 OpenAPI 3.x / Swagger 2.0，以及新增/变更/废弃接口差量对比与同步
* `POST /api/v1/projects/{pid}/import/curl`, `POST /api/v1/projects/{pid}/import/postman`: 支持 cURL 命令与 Postman Collection v2.0/v2.1 快速导入为标准化用例、接口资产与测试集
* `GET /api/v1/projects/{pid}/endpoints`: 接口资产列表（支持可选 `method`、`tag`、`keyword` 查询参数）
* `GET /api/v1/projects/{pid}/coverage`, `GET /api/v1/endpoints/{eid}/coverage-preview`: 基于 OpenAPI 契约与现有用例资产的多维度覆盖率分析与缺失测试点预览
* `POST /api/v1/endpoints/{eid}/generate-cases`: 传入策略列表 `strategies`（默认 `["positive", "boundary", "negative", "security"]`）、覆盖级别 `coverage_level`（`standard | exhaustive`）、`use_ddt_matrix` 及可选 `llm_config_id`，AI 生成用例与 DDT 参数矩阵校验后入库
* `POST /api/v1/projects/{pid}/generate-flow`: 支持 `flow_mode`（`functional | security_idor | resilience`）与 `auto_order` 依赖序推荐的多接口串联场景流生成
* `GET/POST /api/v1/projects/{pid}/cases`, `GET/PUT/DELETE /api/v1/cases/{cid}`, `GET /api/v1/cases/{cid}/yaml`, `GET /api/v1/projects/{pid}/cases/export-yaml`, `POST /api/v1/projects/{pid}/cases/import-yaml`: 用例管理与 YAML 读写导入导出（列表支持可选 `endpoint_id` 过滤）
* `GET /api/v1/projects/{pid}/data-files`, `GET/PUT/DELETE /api/v1/projects/{pid}/data-files/{filename}`: 项目 DDT 参数化 YAML 数据文件管理
* `GET/POST /api/v1/projects/{pid}/suites`, `GET/PUT/DELETE /api/v1/suites/{sid}`, `GET /api/v1/projects/{pid}/suites/export-yaml`, `POST /api/v1/projects/{pid}/suites/import-yaml`: 测试集编排与基于 `case_code` 的 YAML 可移植导入导出
* `POST /api/v1/suites/{sid}/run`: 传入 `env_id` 异步子进程执行 Pytest，立即返回 `run_id` 与初始 `status`
* `GET /api/v1/runs/{rid}`, `GET /api/v1/projects/{pid}/runs`, `POST /api/v1/runs/{rid}/cancel`, `GET /api/v1/runs/{rid}/report/junit`, `GET /api/v1/runs/{rid}/report/html`: 查询执行结果详情（含 `case_results`）、历史批次、中止运行与导出 JUnit XML / 独立 HTML 报告
* `POST /api/v1/webhooks/trigger`: CI/CD Webhook 触发测试集执行（支持 `WEBHOOK_SECRET` 鉴权、`wait` 同步等待与 `callback_url` 完成回调）
* `POST /api/v1/case-results/{crid}/diagnose`, `POST /api/v1/runs/{rid}/diagnose-failed`: 传入可选 `llm_config_id`，触发单条失败用例或整批失败用例一键 AI 诊断并持久化 `ai_diagnosis`

### 4.1 错误状态码与特殊接口约定
- **统一状态码**：`200/201/202`（成功/创建/异步受理）、`400`（非法 OpenAPI 文件或无效业务状态）、`404`（资源不存在或跨项目越权引用）、`422`（请求参数/Schema 校验失败）、`502`（上游 LLM 服务调用异常或自修复耗尽）。错误响应统一沿用 FastAPI `{"detail": "..."}`。
- **更新 LLM 配置密钥策略**：`PUT /api/v1/llm-configs/{cid}` 中 `api_key` 为可选字段；未传或传空时保留原密钥不覆盖。
- **跨项目校验**：创建/更新 `test_suites` 时校验 `case_ids` 均属于当前 `project_id`；触发 `suites/{sid}/run` 时校验 `env_id` 与 `suite` 属于同一 `project_id`。

### 4.2 执行引擎子进程通信与占位符协议
- **子进程输入/输出文件（`RUNS_DIR`）**：
  - 每次执行在 `{RUNS_DIR}/{run_id}/` 下生成 `input.json`（含 `run_id`、`base_url`、`global_vars`、按 `suite.case_ids` 排序的用例列表）并期望子进程输出 `result.json`（含统计汇总与逐条 `CaseExecutionResult`）。
  - 主进程通过环境变量 `APIPILOT_RUN_INPUT` 与 `APIPILOT_RUN_OUTPUT` 传递文件路径给 `pytest` 子进程运行 `src/api_pilot/engine/test_executor.py`。
  - 自动化测试需覆盖 `RUNS_DIR` 指向 Pytest `tmp_path`，禁止在工作区残留临时目录。
- **变量与路径参数替换优先级**：
  - 变量来源优先级：`当前运行提取上下文 vars` > `环境 global_vars`。
  - 依次替换 `{{$random_phone}}`、`{{$random_email}}`、`{{$random_str}}` 与 `{{var_name}}`；针对 `request.path` 中 OpenAPI 风格的 `{var_name}` 路径参数，若上下文或环境变量存在同名键则一并替换。

## 5. Non-Goals（MVP 阶段明确不做）
- 不包含前端 UI 代码（Vue/React 等在后端 MVP 闭环完成后的 Phase 2 再引入）。
- 不包含用户注册/登录与 RBAC 权限体系。
- 不包含 UI 自动化（Playwright/Selenium）与分布式任务队列（Celery/Redis）。
- 严禁让大模型直接生成 Python 代码并 `eval`/`exec`。
