# ApiPilot CI/CD 集成与无头 CLI 指南

ApiPilot 提供 **17 个无头 CLI 子命令**、**契约自包含 YAML Bundle v2.0**、**项目级 CI API Token / Webhook 触发接口**（`POST /api/v1/webhooks/trigger`）以及标准化 **JUnit XML / 独立单文件 HTML / JSON 报告**，可直接接入 GitHub Actions、GitLab CI 与 Kubernetes CronJob。

---

## 1. 统一退出码规范

所有 CLI 子命令遵循一致的退出码约定：

| 退出码 | 含义 | 适用场景 |
| --- | --- | --- |
| `0` | 全部用例通过（允许存在合理 `skipped`）或运维命令执行成功 | CI 门禁放行 |
| `1` | 存在用例失败、执行异常或健康探针不通过 | CI 门禁阻断 |
| `2` | 参数、配置文件、YAML/Bundle 校验失败或 HTTP 4xx/5xx | 流水线配置告警 |
| `3` | 执行超过 `--timeout` 时限或远端任务被取消 (`cancelled`) | 超时/中止告警 |

---

## 2. 17 个 `api-pilot` CLI 子命令全景速查

| 分类 | 子命令 | 核心用途 |
| --- | --- | --- |
| **CI 回归执行** | `run` / `run-yaml` / `run-bundle` / `trigger` | 本地 DB 执行、零库 GitOps 目录执行、单文件 Bundle v2.0 执行、远程服务触发并拉取报告 |
| **导出与代码脚手架** | `export-pytest` / `init-helper` | 一键导出脱离平台的独立 `pytest + httpx` ZIP 包；生成本地签名/解密 Helper 微服务脚手架 |
| **AI 评测与知识同步** | `eval-llm` / `sync-context` | 双版本差分黄金质量评测；纯静态只读扫描业务代码仓并同步持久化 `domain_context` |
| **AI 生态与流量录制** | `mcp` / `record` | 启动薄层原生 MCP Server（10 工具）；反向/正向 HTTP 录制、串联流与 HAR 转 Mock（详见 [MCP_INTEGRATION.md](MCP_INTEGRATION.md)） |
| **集群与生产运维** | `worker` / `worker-health` / `migrate` / `backup` / `restore-backup` / `rotate-key` / `import-legacy-cases` | 分布式 Worker 进程与健康探针、带自动热备的 Alembic 迁移、在线热备与恢复、AES-256-GCM 密钥轮转、历史目录导入（详见 [PRODUCTION_RUNBOOK.md](PRODUCTION_RUNBOOK.md)） |

---

## 3. 核心 CI/CD 执行命令示例

### 3.1 单文件零数据库 Bundle v2.0 模式（推荐用于离线/跨仓库回归）
Bundle v2.0 自包含完整展开的 `contracts`、`environments`、`data_files`、`cases` 与 `suites`，**不依赖数据库也不依赖原始 OpenAPI 文件**，支持 `json_schema` 断言与 `--var` 密钥注入：

```bash
uv run api-pilot run-bundle \
  --bundle ./project_bundle_v2.yaml \
  --suite "E2E Smoke" \
  --env "staging" \
  --var api_token="$CI_API_TOKEN" \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --json-out reports/report.json
```

### 3.2 零数据库 GitOps 目录模式
直接读取 `{CASES_DIR}/project_{pid}` 下的用例 YAML、`contracts.yaml`、`suites.yaml`、`environments.yaml` 与 `data/*.yaml`：

```bash
uv run api-pilot run-yaml \
  --project-dir ./cases/project_1 \
  --suite "E2E Smoke" \
  --base-url http://127.0.0.1:8001 \
  --var region="cn-east" \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --json-out reports/report.json
```

### 3.3 本地数据库模式
```bash
uv run api-pilot run \
  --suite-id 1 \
  --env-id 1 \
  --var api_token="$CI_API_TOKEN" \
  --timeout 300 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --json-out reports/report.json \
  --diagnose-failed \
  --llm-config-id 1
```
> 自动化门禁默认跳过未审核草稿；仅调试场景可显式追加 `--include-draft`。

### 3.4 远程服务触发模式（推荐项目级 `--api-token`）
```bash
# 生产优先使用项目级最小权限 CI API Token（亦可通过环境变量 APIPILOT_API_TOKEN 注入）
uv run api-pilot trigger \
  --server https://apipilot.example.com \
  --project-id 1 \
  --suite-name "E2E Smoke" \
  --env-name "staging" \
  --api-token "$APIPILOT_API_TOKEN" \
  --trigger-source github_actions \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --json-out reports/report.json
```
> 亦可按 ID 精准指定：`--suite-id 1 --env-id 1`。旧版全局共享 `--token "$APIPILOT_WEBHOOK_SECRET"` 仅作向后兼容保留。

### 3.5 导出独立 `pytest` 包与静态同步领域上下文
```bash
# 导出无厂商锁定的独立 pytest + httpx ZIP 工程包
uv run api-pilot export-pytest --suite-id 1 --env-id 1 --out reports/suite_pytest.zip

# 在业务仓库 CI 中纯静态只读提取路由/状态机/错误码并同步至 ApiPilot
uv run api-pilot sync-context --repo . --server https://apipilot.example.com \
  --project-id 1 --api-token "$APIPILOT_API_TOKEN"
```

---

## 4. GitHub Actions 示例

```yaml
name: API Regression (ApiPilot)
on:
  push:
    branches: [main]
  pull_request:

jobs:
  api-tests:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v7
      - uses: astral-sh/setup-uv@v10.4.2
        with:
          python-version: "3.12"
          enable-cache: true
      - name: Install dependencies
        run: uv sync --frozen
      - name: Run ApiPilot self-contained bundle
        run: |
          uv run api-pilot run-bundle \
            --bundle ./bundles/project_bundle.yaml \
            --suite "Smoke Suite" \
            --base-url "${{ vars.TARGET_BASE_URL }}" \
            --var api_key="${{ secrets.TARGET_API_KEY }}" \
            --timeout 180 \
            --junit-out artifacts/junit.xml \
            --html-out artifacts/report.html
      - name: Publish JUnit Report
        if: always()
        uses: mikepenz/action-junit-report@v5
        with:
          report_paths: "artifacts/junit.xml"
      - name: Upload HTML Report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: apipilot-html-report
          path: artifacts/report.html
```

---

## 5. GitLab CI 示例

```yaml
api_regression:
  image: python:3.12-slim
  script:
    - pip install uv==0.13.4
    - uv sync --frozen
    - uv run api-pilot run-yaml
        --project-dir ./cases/project_1
        --suite "Smoke Suite"
        --base-url "$TARGET_BASE_URL"
        --var api_token="$TARGET_API_TOKEN"
        --timeout 180
        --junit-out junit.xml
        --html-out report.html
  artifacts:
    when: always
    paths:
      - report.html
      - junit.xml
    reports:
      junit: junit.xml
```

---

## 6. Webhook 接口安全约定（`POST /api/v1/webhooks/trigger`）

- **首选项目级最小权限 CI `ApiToken`**：在项目设置中签发带明确有效期（生产强制 `<= 365` 天）的 `maintainer` 令牌并通过 `Authorization: Bearer ap_live_...` 调用，严格隔离跨项目权限并记录操作人审计。
- **全局 `WEBHOOK_SECRET` 仅作兼容保留**：生产环境建议将 `WEBHOOK_SECRET` 留空（因其绕过单项目 RBAC）；若必须使用，生产启动门禁强制长度 `>= 32` 且禁止 `CHANGE_ME` 占位符。
- `callback_url` 全程受服务端 SSRF + IP Pinning 校验（受 `ALLOW_PRIVATE_NETWORK_URLS` 与 `ALLOWED_TARGET_HOSTS` 控制）。
- 支持 `wait: false`（立即返回 `202` 与 `run_id`，完成后回调推送汇总 JSON）或 `wait: true`（阻塞等待终态并返回 `200` 及报告下载路径）。
- 自动化门禁默认仅执行已审核通过用例（`allow_draft=False`），AI 生成的未审核草稿（`draft`）与已驳回用例（`rejected`）自动跳过并记录 `pre_skip_reason`。

---

## 7. 仓库内置 CI / Release 与 AI 黄金评测流水线

- **[.github/workflows/ci.yml](../.github/workflows/ci.yml)**（6 大门禁 Job）：
  - `backend`：`ruff`、`mypy`、`pytest --cov`、PEP 517 `uv build` 与干净虚拟环境 Wheel 安装冒烟；
  - `postgres-redis-enterprise`：真实 `postgres:16-alpine` + `redis:7-alpine` 迁移与 M1~M6、Phase 17~34、v1.1.0 全量回归；
  - `frontend`：`eslint`、`vue-tsc`、`vitest`、`vite build`；
  - `security-and-manifests`：`pip-audit`、`npm audit --omit=dev`、K8s/Compose YAML 与禁 `:latest` 校验；
  - `docker-smoke`：多阶段构建、Trivy `CRITICAL/HIGH` 扫描与只读根文件系统容器运行时门禁冒烟；
  - `frontend-e2e-smoke`：Playwright 黄金路径端到端浏览器冒烟。
- **[.github/workflows/release.yml](../.github/workflows/release.yml)**：推送 `v*` Tag 自动校验版本一致、`CHANGELOG.md` 段落、应用镜像 Tag、PG16+Trivy 预发门禁、多架构（`amd64`/`arm64`）SBOM + Provenance 镜像推送、GitHub Release 产物发布及可选 PyPI OIDC Trusted Publishing。
- **[.github/workflows/llm-eval.yml](../.github/workflows/llm-eval.yml)**：支持离线 `mock` 与真实云端 LLM 差分评测（勾选 `require_real_llm=true` 防静默回退）：
  ```bash
  uv run api-pilot eval-llm \
    --scenario all \
    --domain-context-mode compare \
    --timeout 180 \
    --min-score 0.80 \
    --report-out reports/eval_report.json \
    --report-md reports/eval_report.md
  ```
