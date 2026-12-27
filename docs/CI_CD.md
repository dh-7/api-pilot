# ApiPilot CI/CD 集成指南

ApiPilot 提供 **无头 CLI**（`api-pilot run` / `api-pilot run-yaml` / `api-pilot run-bundle` / `api-pilot trigger`）、**契约自包含 YAML Bundle v2.0**、**Webhook 触发接口**（`POST /api/v1/webhooks/trigger`）以及标准化 **JUnit XML / 独立单文件 HTML 报告**，可直接接入 GitHub Actions 与 GitLab CI。

---

## 1. 统一退出码规范

所有 CLI 子命令遵循一致的退出码约定：

| 退出码 | 含义 | 适用场景 |
| --- | --- | --- |
| `0` | 全部用例通过（允许存在合理 `skipped`） | CI 门禁放行 |
| `1` | 存在用例失败或执行异常 | CI 门禁阻断 |
| `2` | 参数、配置文件、YAML/Bundle 校验失败或 HTTP 4xx/5xx | 流水线配置告警 |
| `3` | 执行超过 `--timeout` 时限或远端任务被取消 (`cancelled`) | 超时/中止告警 |

---

## 2. 无头 CLI 命令速查

### 2.1 单文件零数据库 Bundle v2.0 模式（推荐用于离线/跨仓库回归）
Bundle v2.0 自包含完整展开的 `contracts`（含 Response Schema / 错误码契约）、`environments`、`data_files`、`cases` 与 `suites`，**不依赖数据库也不依赖原始 OpenAPI 文件**，且支持 `json_schema` 断言与 `--var` 密钥注入：

```bash
uv run api-pilot run-bundle \
  --bundle ./project_bundle_v2.yaml \
  --suite "E2E Smoke" \
  --env "staging" \
  --var api_token="$CI_API_TOKEN" \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html
```

### 2.2 零数据库 GitOps 目录模式
直接读取 `{CASES_DIR}/project_{pid}` 下的用例 YAML、`contracts.yaml`、`suites.yaml`、`environments.yaml` 与 `data/*.yaml`：

```bash
uv run api-pilot run-yaml \
  --project-dir ./cases/project_1 \
  --suite "E2E Smoke" \
  --base-url http://127.0.0.1:8001 \
  --var region="cn-east" \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html
```

### 2.3 本地数据库模式
```bash
uv run api-pilot run \
  --suite-id 1 \
  --env-id 1 \
  --var api_token="$CI_API_TOKEN" \
  --timeout 300 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --diagnose-failed
```

### 2.4 远程服务 Webhook 触发模式
```bash
uv run api-pilot trigger \
  --server https://apipilot.example.com \
  --project-id 1 \
  --suite-name "E2E Smoke" \
  --env-name "staging" \
  --token "$APIPILOT_WEBHOOK_SECRET" \
  --timeout 180 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html
```

---

## 3. GitHub Actions 示例

```yaml
name: API Regression (ApiPilot)
on:
  push:
    branches: [main]
  pull_request:

jobs:
  api-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v5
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
        uses: actions/upload-artifact@v4
        with:
          name: apipilot-html-report
          path: artifacts/report.html
```

---

## 4. GitLab CI 示例

```yaml
api_regression:
  image: python:3.12-slim
  script:
    - pip install uv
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

## 5. Webhook 接口约定（`POST /api/v1/webhooks/trigger`）

- 在 `.env` 中配置 `WEBHOOK_SECRET=<your-secret>` 后，请求需携带 `X-Webhook-Token: <your-secret>` 或 `Authorization: Bearer <your-secret>`。
- `callback_url` 会受服务端 SSRF 防护校验（受 `ALLOW_PRIVATE_NETWORK_URLS` 控制）。
- 支持 `wait: false`（立即返回 `202` 与 `run_id`，执行结束后向 `callback_url` 推送汇总 JSON，含 `skipped` 与 `pass_rate`）或 `wait: true`（阻塞等待执行完成并返回 `200` 及报告下载路径）。
- 自动化门禁默认仅执行已审核通过用例（`allow_draft=False`），AI 生成的未审核草稿（`draft`）与已驳回用例（`rejected`）会被自动跳过并记录 `pre_skip_reason`；如需对 `run` 显式放行草稿可传 `--include-draft`。

---

## 6. AI 质量黄金评测（`api-pilot eval-llm`）与企业集成 CI

- `.github/workflows/ci.yml` 包含 `postgres-redis-enterprise` 集成任务：拉起 `postgres:16-alpine` 与 `redis:7-alpine` 服务容器，运行 `uv run alembic upgrade head` 并执行企业核心集成测试集。
- `.github/workflows/llm-eval.yml` 支持离线 `LLM_MODE=mock` 或触发式真实大模型黄金基准评测：
  ```bash
  uv run api-pilot eval-llm --min-score 0.80
  ```
  自动校验生成用例结构完整度、反幻觉 4xx/5xx 错误断言拦截率与 7 类根因诊断分类准确率。
