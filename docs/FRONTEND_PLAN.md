# ApiPilot 前端架构与分阶段搭建方案（FRONTEND_PLAN）

> **状态**：设计定稿（暂未执行，待确认技术选型与边界后按四阶段依次生成）  
> **依据**：严格对齐后端当前代码实现（FastAPI + SQLAlchemy 2.0 + Pydantic v2 + YAML/DDT 存储 + Pytest 隔离执行引擎）以及 `AGENTS.md`、`docs/SPEC.md`、`docs/DECISIONS.md`。

---

## 1. 后端现状盘点

### 1.1 框架与运行特征
- **Web 框架**：FastAPI + Uvicorn（`src/api_pilot/main.py`），业务路由统一挂载于 `/api/v1`（`src/api_pilot/api/router.py`），健康检查 `GET /health` 位于根路径。
- **数据与存储**：
  - **SQLite + SQLAlchemy 2.0**（启用 `WAL` 模式与 `PRAGMA foreign_keys=ON`），共 8 张核心表。
  - **YAML 主存储 + DB 轻量索引**（`ADR-010` / `ADR-011`）：单条测试用例持久化为 `{CASES_DIR}/project_{pid}/{case_code}_{id}.yaml`，DDT 数据集位于 `{CASES_DIR}/project_{pid}/data/*.yaml`，环境与测试集快照同步至 `environments.yaml` 与 `suites.yaml`。
- **异步执行与 AI 机制**：
  - **子进程隔离执行**：`POST /api/v1/suites/{sid}/run` 返回 `202 Accepted` 与 `run_id`，后端异步拉起 `pytest` 子进程执行；前端通过**轮询 `GET /api/v1/runs/{rid}`** 获取 `pending` → `running` → `completed` / `failed` 状态更新。
  - **AI 生成与自修复**：支持单端点生成（`POST /api/v1/endpoints/{eid}/generate-cases`）与多端点串联生成（`POST /api/v1/projects/{pid}/generate-flow`），校验不通过时后端自动重试自修复最多 2 次。
  - **双模式 LLM**：`GET /health` 返回当前 `llm_mode`（`mock` / `openai_compatible`），并支持全局多套云端 LLM 配置（`llm_configs`）动态切换与连通性测试。
- **错误响应约定**：统一返回 FastAPI `{"detail": "..."}`，状态码涵盖 `200/201/202`、`400`（非法 OpenAPI/YAML 或无效业务状态）、`404`（资源不存在或跨项目越权）、`422`（Schema 校验失败）、`502`（上游 LLM 异常或自修复耗尽）。

### 1.2 数据库模型与表结构（8 张核心表）

```mermaid
erDiagram
    projects ||--o{ environments : "CASCADE"
    projects ||--o{ api_endpoints : "CASCADE"
    projects ||--o{ test_cases : "CASCADE"
    projects ||--o{ test_suites : "CASCADE"
    api_endpoints |o--o{ test_cases : "SET NULL"
    test_suites ||--o{ test_runs : "CASCADE"
    environments |o--o{ test_runs : "SET NULL"
    test_runs ||--o{ case_results : "CASCADE"
    test_cases |o--o{ case_results : "SET NULL"
```

| 表名 | 核心字段 | 前端设计关键约束 |
| :--- | :--- | :--- |
| `projects` | `id`, `name`, `description`, `created_at` | 当前接口支持列表、详情、创建、删除与整项目 Bundle 导入/导出（无 `PUT` 编辑接口） |
| `environments` | `id`, `project_id`, `name`, `base_url`, `global_vars`(JSON), `created_at` | `global_vars` 为键值字典；导出 YAML 支持 `mask_secrets` 对密钥类键名脱敏 |
| `llm_configs` | `id`, `name`, `provider`, `base_url`, `api_key`, `model`, `is_default`, `created_at` | **全局共享**（不绑定项目）；列表/详情仅返回 `api_key_masked`；更新时 `api_key` 留空保留原值；`is_default` 全局唯一 |
| `api_endpoints` | `id`, `project_id`, `method`, `path`, `summary`, `tags`, `request_schema`, `response_schema`, `created_at` | `(project_id, method, path)` 唯一；`request_schema` 含已展开的参数、请求体与 `security` |
| `test_cases` | `id`, `project_id`, `endpoint_id`, `case_code`, `module`, `name`, `case_type`, `priority`, `preconditions`, `steps`, `test_data`, `expected_result`, `parameters`, `data_file`, `yaml_path`, `request_data`, `extract_rules`, `assertions`, `is_ai_generated`, `updated_at` | 完整包含 **QA 八大要素 + 可执行 HTTP 块 + DDT 参数化**；读取接口自动从磁盘 `.yaml` 水合同步最新修改 |
| `test_suites` | `id`, `project_id`, `name`, `case_ids`(有序整数数组), `created_at` | `case_ids` 顺序决定串联变量上下文的执行顺序；导出 YAML 时转为 `case_codes` 保证跨环境可移植 |
| `test_runs` | `id`, `suite_id`, `env_id`, `status`, `total`, `passed`, `failed`, `duration_ms`, `started_at`, `finished_at` | `status` 枚举：`pending` / `running` / `completed` / `failed` |
| `case_results` | `id`, `run_id`, `case_id`, `case_name`, `status`, `duration_ms`, `actual_request`, `actual_response`, `assertion_results`, `error_msg`, `ai_diagnosis` | `status` 枚举：`passed` / `failed` / `error`；仅 `failed`/`error` 可触发 AI 诊断；DDT 用例按行展开为多条 `CaseResult` |

### 1.3 后端 REST API 结构全览（35 个路由）

| 资源域 | 路由清单 | 关键交互与契约细节 |
| :--- | :--- | :--- |
| **系统健康** | `GET /health` | 返回 `status`, `app`, `env`, `llm_mode` |
| **项目管理** | `GET /api/v1/projects`<br>`POST /api/v1/projects`<br>`GET /api/v1/projects/{pid}`<br>`DELETE /api/v1/projects/{pid}`<br>`GET /api/v1/projects/{pid}/export-bundle?mask_secrets=false`<br>`POST /api/v1/projects/import-bundle` | Bundle 导入为 `multipart/form-data`（字段 `file`），自动创建新项目并返回各资产导入数量 |
| **环境管理** | `GET /api/v1/projects/{pid}/environments`<br>`POST /api/v1/projects/{pid}/environments`<br>`PUT /api/v1/projects/{pid}/environments/{eid}`<br>`DELETE /api/v1/projects/{pid}/environments/{eid}`<br>`GET /api/v1/projects/{pid}/environments/export-yaml?mask_secrets=false`<br>`POST /api/v1/projects/{pid}/environments/import-yaml` | 写操作自动同步 `environments.yaml`；YAML 导入按环境名称 upsert |
| **LLM 配置** | `GET /api/v1/llm-configs`<br>`POST /api/v1/llm-configs`<br>`GET /api/v1/llm-configs/{cid}`<br>`PUT /api/v1/llm-configs/{cid}`<br>`DELETE /api/v1/llm-configs/{cid}`<br>`POST /api/v1/llm-configs/{cid}/test` | `test` 接口失败返回 `502` + `detail` |
| **接口资产与 AI 生成** | `POST /api/v1/projects/{pid}/openapi/import`<br>`GET /api/v1/projects/{pid}/endpoints?method=&tag=&keyword=`<br>`POST /api/v1/endpoints/{eid}/generate-cases`<br>`POST /api/v1/projects/{pid}/generate-flow` | OpenAPI 支持 `.json`/`.yaml`/`.yml`；AI 生成支持 `save=false` 先预览后保存 |
| **测试用例与 YAML** | `GET /api/v1/projects/{pid}/cases?endpoint_id=`<br>`POST /api/v1/projects/{pid}/cases`<br>`PUT /api/v1/cases/{cid}`<br>`DELETE /api/v1/cases/{cid}`<br>`GET /api/v1/cases/{cid}/yaml`<br>`GET /api/v1/projects/{pid}/cases/export-yaml`<br>`POST /api/v1/projects/{pid}/cases/import-yaml` | `TestCaseRead` 输出字段名映射为 `request` 与 `extract`；当前无单条 `GET /cases/{cid}` 路由 |
| **DDT 数据文件** | `GET /api/v1/projects/{pid}/data-files`<br>`GET /api/v1/projects/{pid}/data-files/{filename}`<br>`PUT /api/v1/projects/{pid}/data-files/{filename}`<br>`DELETE /api/v1/projects/{pid}/data-files/{filename}` | 沙箱限定 `data/*.yaml` / `*.yml`；`rows` 至少 1 行字典列表 |
| **测试集与运行** | `GET /api/v1/projects/{pid}/suites`<br>`POST /api/v1/projects/{pid}/suites`<br>`PUT /api/v1/suites/{sid}`<br>`DELETE /api/v1/suites/{sid}`<br>`GET /api/v1/projects/{pid}/suites/export-yaml`<br>`POST /api/v1/projects/{pid}/suites/import-yaml`<br>`POST /api/v1/suites/{sid}/run` | `run` 接收 `{"env_id": int}`，返回 `202` + `run_id`；当前无单条 `GET /suites/{sid}` 路由 |
| **结果与诊断** | `GET /api/v1/projects/{pid}/runs`<br>`GET /api/v1/runs/{rid}`<br>`POST /api/v1/case-results/{crid}/diagnose` | `ai_diagnosis` 约定为含 `root_cause` / `evidence` / `suggestion` 的 JSON 字符串（可能降级为文本） |

---

## 2. 用户角色与核心业务功能

### 2.1 用户角色（无登录单工作台下的三类操作视角）
当前系统按 `docs/SPEC.md` 第 5 节暂不实现用户注册与 RBAC，前端直入工作台并预留鉴权拦截器扩展位，功能设计主要面向以下三类使用者视角：
1. **测试工程师 / QA（核心高频用户）**：负责 OpenAPI 导入、环境与全局变量维护、AI 单接口与多接口流用例生成、八大要素与 YAML/DDT 精修、有序测试集编排、回归执行与项目迁移。
2. **后端研发工程师（自测与排障视角）**：负责查看展开后的接口契约、一键运行测试集回归接口改动、针对失败用例点击 **AI 根因诊断** 并对比契约 vs 实际请求响应定位服务端 Bug。
3. **团队/平台管理员（全局配置视角）**：负责配置与切换 DeepSeek / OpenAI 兼容模型、测试模型连通性、确认全局 `llm_mode`、维护多项目生命周期。

### 2.2 核心业务功能模块清单
1. **全局工作台与 LLM 配置**：系统健康/模式监测、多云端模型配置 CRUD、脱敏展示、默认项切换与连通性验证。
2. **项目与资产迁移**：项目创建/删除/切换、整项目 YAML Bundle 一键导出（支持脱敏）与导入重建。
3. **测试环境管理**：多环境（开发/测试/预发）`base_url` 与 `global_vars` 维护、环境 YAML 导入导出。
4. **OpenAPI 资产中心**：JSON/YAML 规范导入（幂等 upsert）、接口多条件检索、Schema 与安全方案查看。
5. **AI 用例生成中心**：单端点多策略生成（`positive` / `boundary` / `negative` / `security`）、多端点场景串联生成（支持缺陷探测与自动生成有序 Suite）。
6. **标准化用例与 DDT 工作台**：八大要素表单/YAML 双模编辑、请求参数/JSONPath 提取/5 种断言构造器、内联 `parameters` 与 `data/*.yaml` 数据驱动文件管理。
7. **测试集编排与执行监控**：拖拽调整用例执行链路顺序、触发异步执行、状态轮询与历史批次追溯。
8. **测试报告与 AI 根因诊断**：汇总 KPI、实际请求/响应快照（含 `unresolved_vars` 预警）、5 维断言结果明细、失败用例一键 AI 诊断。

---

## 3. 前端技术选型与目录结构

### 3.1 技术栈选型
- **框架与构建**：Vue 3（`<script setup>`）+ TypeScript + Vite
- **UI 组件库**：Naive UI（TS 类型严谨、支持主题令牌定制与亮/暗模式，备选 Element Plus）
- **状态与服务端数据**：Pinia（当前项目/全局健康状态）+ `@tanstack/vue-query`（数据缓存、自动失效刷新与 `TestRun` 轮询）+ Axios
- **路由与图标**：Vue Router 4 + `lucide-vue-next`
- **专业编辑器与排序**：CodeMirror 6（YAML/JSON 编辑预览）+ `js-yaml`（前端语法预校验）+ SortableJS（测试集 `case_ids` 拖拽排序）

### 3.2 目录结构（仓库根目录 `frontend/`）

```text
api-pilot/
├── src/api_pilot/               # 现有 FastAPI 后端（保持解耦）
└── frontend/                    # 新增前端独立工程
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts           # server.proxy 转发 /api 与 /health 至 127.0.0.1:8000
    └── src/
        ├── main.ts
        ├── App.vue
        ├── styles/              # 全局样式变量、Naive UI ThemeOverrides、响应式断点
        ├── router/              # 路由定义与页面标题守卫
        ├── api/                 # Axios 实例 + TS Schema + 分模块 API 封装
        ├── stores/              # Pinia Stores（projectStore, appStore）
        ├── composables/         # useRunPolling, useYamlTransfer, useDiagnosisParser
        ├── components/          # 布局组件、通用组件、业务复合组件
        └── views/               # 列表页、详情页、全局设置页
```

---

## 4. 四阶段分步生成计划

> 严格按以下四个阶段依次推进，每个阶段结束均需确保 `vue-tsc --noEmit` 与 `vite build` 通过，并与后端实测验证。

### 第一阶段：项目骨架 + 路由 + 布局
**目标**：建立可运行、强类型、路由结构完整、具备基础导航与健康状态感知的前端底座。

1. **工程脚手架初始化**：
   - 在 `frontend/` 初始化 Vite + Vue 3 + TypeScript 项目，配置路径别名 `@/*`、ESLint/Prettier 及 `typecheck` 脚本。
   - 安装依赖：`vue-router`、`pinia`、`@tanstack/vue-query`、`axios`、`naive-ui`、`lucide-vue-next`。
   - 配置 `vite.config.ts` 开发代理：`/api` 与 `/health` 代理至 `http://127.0.0.1:8000`。
2. **API 基础设施与类型契约**：
   - 编写 `src/api/types.ts`：完整映射后端 `schemas/` 中所有接口模型（`ProjectRead`、`EnvironmentRead`、`LLMConfigRead`、`EndpointRead`、`TestCaseRead`、`TestCaseSpec`、`DataFileRead`、`TestSuiteRead`、`TestRunRead`、`TestRunDetailRead`、`CaseResultRead` 等）。
   - 编写 `src/api/client.ts`：Axios 实例、统一错误解析（提取 FastAPI `detail` 字符串并友好弹窗提示 `400/404/422/502`）、预留 Auth Token 拦截器占位。
   - 编写 `src/stores/app.ts`（拉取并缓存 `GET /health`）与 `src/stores/project.ts`（持久化当前选中 `activeProjectId` 与项目列表）。
3. **全局路由表（`src/router/index.ts`）**：
   - `/projects`：项目广场与迁移入口（默认落地页）
   - `/projects/:pid/overview`：项目概览
   - `/projects/:pid/endpoints`：接口资产与 AI 生成
   - `/projects/:pid/cases`：测试用例库
   - `/projects/:pid/data-files`：DDT 数据文件管理
   - `/projects/:pid/suites`：测试集编排
   - `/projects/:pid/runs`：运行历史列表
   - `/projects/:pid/runs/:rid`：运行结果与 AI 诊断详情
   - `/projects/:pid/environments`：测试环境配置
   - `/settings/llm`：全局 LLM 配置中心
   - `/:pathMatch(.*)*`：404 兜底页
4. **应用外壳布局（`AppShell`）**：
   - **顶部 Header**：平台名称 `ApiPilot`、项目切换下拉框（仅项目内视图或全局快速跳转）、`/health` 在线状态灯 + 当前 `llm_mode`（`mock` / `openai_compatible`）徽标、全局 `LLM 配置` 快捷入口。
   - **左侧 Sidebar**：在 `/projects/:pid/*` 路由下展示 7 项核心功能导航菜单并支持折叠。
   - **主内容区**：路由视图容器 + 统一面包屑。
5. **阶段验收标准**：`npm run dev` 正常启动，顶部健康灯能实时读取后端 `/health`，各占位路由跳转与菜单高亮无误，`vue-tsc` 零报错。

---

### 第二阶段：核心页面（列表页、详情页、表单页）
**目标**：打通后端全部 35 个 API 路由的 CRUD 与业务操作闭环，先完成标准表单、列表与详情呈现。

1. **API Client 模块全量实现（`src/api/*.ts`）**：
   - 分别落地 `projects.ts`、`environments.ts`、`llmConfigs.ts`、`endpoints.ts`、`cases.ts`、`dataFiles.ts`、`suites.ts`、`runs.ts`。
2. **列表页实现**：
   - **项目列表页**（`ProjectsView`）：项目列表、创建/删除、Bundle 导入弹窗与导出下载按钮。
   - **全局 LLM 配置列表页**（`LlmSettingsView`）：配置表格（展示 `api_key_masked`、默认标签）、“设为默认”与“测试连通性”操作列。
   - **环境列表页**（`EnvironmentsView`）：项目环境表格（`name`、`base_url`、变量数量）、YAML 导入/导出。
   - **接口资产列表页**（`EndpointsView`）：OpenAPI `.json`/`.yaml` 文件上传入口、`method`/`tag`/`keyword` 过滤栏、端点表格。
   - **测试用例列表页**（`CasesView`）：按 `endpoint_id` / `module` / `case_type` / `priority` 筛选、展示八大要素摘要、YAML 批量导入/导出。
   - **DDT 数据文件列表页**（`DataFilesView`）：左侧 `data/*.yaml` 文件清单 + 右侧基础行预览表。
   - **测试集列表页**（`SuitesView`）：测试集表格（显示包含用例数）、`suites.yaml` 导入/导出、触发“运行测试集”按钮。
   - **运行历史列表页**（`RunsView`）：历史批次表格（`run_id`、环境、状态、通过/失败数、总耗时、开始时间）。
3. **详情页与详情抽屉实现**：
   - **项目概览页**（`ProjectOverviewView`）：统计接口数、用例数、测试集数、最近批次通过率与快捷引导卡片。
   - **接口契约详情抽屉**（`EndpointDetailDrawer`）：展示展开后的 `request_schema`（Params / Body / Security）与 `response_schema`。
   - **用例详情/YAML 预览抽屉**（`CaseDetailDrawer`）：展示完整八大要素、HTTP 请求、提取与断言规则、以及 `GET /cases/{cid}/yaml` 原始文本。
   - **运行结果详情页**（`RunDetailView`）：汇总统计卡片、基础轮询刷新、`CaseResult` 列表及单条详情展开（`actual_request`、`actual_response`、`assertion_results`、`error_msg`、`ai_diagnosis` 文本展示 + 触发诊断按钮）。
4. **表单页 / 表单弹窗实现**：
   - 项目创建表单、LLM 配置创建/编辑表单（明确“API Key 留空不覆盖”）、环境创建/编辑表单（JSON 或简单 KV 编辑 `global_vars`）。
   - **AI 单接口生成表单弹窗**：选择策略列表、`available_vars`、LLM 配置、是否立即入库 `save`。
   - **测试用例创建/编辑表单页或全屏抽屉**：涵盖八大要素字段 + `request`（Method/Path/Headers/Query/JSON Body）+ `extract` 规则动态增删行 + `assertions` 5 种类型动态增删行 + `parameters` / `data_file` 绑定。
   - **DDT 数据文件编辑表单**、**测试集创建/编辑与运行选环境表单**。
5. **阶段验收标准**：从“配置 LLM → 创建项目 → 导入 OpenAPI → 生成/编辑用例 → 建测试集 → 触发运行 → 查看结果与 AI 诊断”全链路可在页面点通，无 Mock 假数据。

---

### 第三阶段：组件细化 + 交互优化
**目标**：将第二阶段的基础表单与文本视图升级为高效率专业测试工作台体验。

1. **专业代码与结构化编辑器组件**：
   - 引入 **CodeMirror 6 + `js-yaml`**：封装通用 `<CodeEditor language="yaml | json" />` 组件，用于用例 YAML 双视图切换、DDT 数据 YAML 源码模式、OpenAPI Schema 只读高亮、请求/响应 JSON Body 格式化与校验。
   - 封装 `<KeyValueEditor />`：支持环境 `global_vars`、请求 `headers`/`query` 的可视化增删改、批量粘贴导入及敏感键提示。
   - 封装 **DDT 类表格编辑器**（`<DdtGridEditor />`）：支持动态新增列（字段名）、增删行、单元格直接编辑及至少 1 行校验。
2. **AI 能力交互升级**：
   - **多接口串联生成向导（`<GenerateFlowWizard />`）**：
     - 步骤 1：从项目端点池多选并调整调用先后顺序；
     - 步骤 2：输入业务场景 `scenario`、开关 `include_defect_probes`、设置是否自动创建 `TestSuite` 及名称；
     - 步骤 3：直观呈现生成用例间的 `extract` → `{{var_name}}` 变量传递链路，支持一键预览 (`save=false`) 与确认保存。
   - **AI 诊断卡片结构化解析（`<DiagnosisCard />`）**：自动解析 `ai_diagnosis` 中的 JSON（`root_cause` 根因、`evidence` 证据、`suggestion` 修复建议）分块高亮展示；若模型返回非标准 JSON 则无缝降级为格式化文本/Markdown 展示。
3. **测试集拖拽编排与依赖检查**：
   - 引入 **SortableJS** 封装 `<SuiteCaseSorter />`：支持左右穿梭选择用例 + 右侧拖拽排序 `case_ids`。
   - **上下文变量链路提示**：前端扫描用例的 `extract` 产出与 `request`/`assertions` 中的 `{{var}}` 占位符，若某用例引用了未在环境 `global_vars` 或前置用例中提取的变量，显示友好黄色提示徽标。
4. **执行轮询与运行细节优化**：
   - 抽离 `useRunPolling`：基于 Vue Query 实现 `pending`/`running` 状态 1.5s 自动轮询，到达终态或离开页面自动停止。
   - `CaseResult` 详情高亮展示 `actual_request.unresolved_vars`（红色警示未解析占位符），断言明细表以绿/红徽标对齐展示 `expected` vs `actual`。
   - 统一完善加载骨架屏、空状态引导（Empty State CTA）、危险操作二次确认（删除项目/环境/用例/数据文件）与批量导出脱敏开关提醒。
5. **阶段验收标准**：CodeMirror、DDT 表格、拖拽排序、多接口串联向导、运行自动轮询及 AI 诊断结构化卡片均流畅无卡顿，常见错误输入（非法 JSON/YAML、`502` LLM 失败）均有清晰提示。

---

### 第四阶段：样式打磨 + 响应式
**目标**：统一视觉语言、打磨细节质感、适配多分辨率屏幕并完成端到端生产构建验收。

1. **视觉体系与设计令牌（`styles/theme.ts`）**：
   - 定制 Naive UI `GlobalThemeOverrides`：统一主色、圆角、间距、阴影与字体（正文系统无衬线字体；接口 Path / Case Code / JSON / YAML / 耗时统一使用等宽字体 `tabular-nums`）。
   - 语义色规范化：
     - HTTP 方法标签色：`GET`（蓝）、`POST`（绿）、`PUT/PATCH`（橙）、`DELETE`（红）。
     - 优先级徽标：`P0`（红）、`P1`（橙）、`P2`（蓝）、`P3`（灰）。
     - 执行状态徽标：`passed`（绿）、`failed`（红）、`error`（深红/紫）、`running`（蓝脉冲）、`pending`（灰）。
   - 支持 **亮色 / 暗色模式切换**（持久化于 `localStorage`，同步切换 CodeMirror 编辑器主题）。
2. **多端响应式适配**：
   - **桌面宽屏（>= 1280px）**：双栏/三栏工作区（如测试集左池右排序、用例列表+右侧详情抽屉）。
   - **常规笔记本（1024px ~ 1279px）**：左侧菜单支持自动/手动收起为图标模式，宽表格启用横向滚动并固定关键名称列与右侧操作列。
   - **平板与窄屏（< 1024px）**：左侧菜单切换为抽屉式导航，抽屉/弹窗宽度自适应 `95vw`，统计卡片与双栏对比区（请求 vs 响应）自动堆叠为单列。
3. **工程质量与端到端回归**：
   - 检查构建产物体积（CodeMirror 按语言按需引入、路由级懒加载 `() => import(...)`）。
   - 运行前端检查脚本：`npm run lint`、`npm run typecheck`（`vue-tsc --noEmit`）、`npm run build`。
   - 联合启动 `target_app`（8001）+ `api_pilot`（8000）+ `frontend`（5173），走通完整 UI 回归测试（含 `mock` 模式与真实 LLM 联调测试）。

---

## 5. 后端衔接与开工前确认事项

### 5.1 后端微调清单（均为低侵入增量）
1. **跨域支持（按部署方式决定）**：
   - 本地开发通过 Vite `server.proxy` 即可**零改动后端**联调。
   - 若需独立端口跨域访问或独立部署，需在 `src/api_pilot/main.py` 按环境变量配置 `CORSMiddleware`。
2. **3 个可选只读/编辑补全接口**（不加也能由前端列表缓存兜底，加上后单页刷新体验更佳）：
   - `GET /api/v1/cases/{cid}`
   - `GET /api/v1/suites/{sid}`
   - `PUT /api/v1/projects/{pid}`

### 5.2 开工前需人类确认的决策（`AGENTS.md` L3）
1. **UI 组件库最终确认**：主推 **Naive UI**，或改为 **Element Plus / Ant Design Vue**？
2. **部署形态确认**：开发期 Vite Proxy 联调后，生产构建采用 **FastAPI 静态托管 `frontend/dist`**，还是 **前后端分离部署（Nginx + CORS）**？
3. **可选后端 3 接口**：是否在第一阶段同步补齐 `GET /cases/{cid}`、`GET /suites/{sid}`、`PUT /projects/{pid}`？
