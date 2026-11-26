# ApiPilot CI/CD 集成指南

ApiPilot 提供 **无头 CLI**（`api-pilot run` / `api-pilot run-yaml` / `api-pilot trigger`）、**Webhook 触发接口**（`POST /api/v1/webhooks/trigger`）以及标准化 **JUnit XML / 独立单文件 HTML 报告**，可直接接入 GitHub Actions 与 GitLab CI。

---

## 1. 无头 CLI 命令速查

### 1.1 零数据库 GitOps 模式（推荐用于仓库内 YAML 流水线）
直接读取 `{CASES_DIR}/project_{pid}` 下的用例 YAML、`suites.yaml`、`environments.yaml` 与 `data/*.yaml`：

```bash
uv run api-pilot run-yaml \
  --project-dir ./cases/project_1 \
  --suite "E2E Smoke" \
  --base-url http://127.0.0.1:8001 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html
```

- 全量通过退出码为 `0`；存在失败/异常退出码为 `1`；参数或文件校验失败退出码为 `2`。

### 1.2 本地数据库模式
```bash
uv run api-pilot run \
  --suite-id 1 \
  --env-id 1 \
  --junit-out reports/junit.xml \
  --html-out reports/report.html \
  --diagnose-failed
```

### 1.3 远程服务 Webhook 触发模式
```bash
uv run api-pilot trigger \
  --server https://apipilot.example.com \
  --project-id 1 \
  --suite-name "E2E Smoke" \
  --env-name "staging" \
  --token "$APIPILOT_WEBHOOK_SECRET" \
  --junit-out reports/junit.xml \
  --html-out reports/report.html
```

---

## 2. GitHub Actions 示例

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
      - name: Run ApiPilot YAML suite
        run: |
          uv run api-pilot run-yaml \
            --project-dir ./cases/project_1 \
            --suite "Smoke Suite" \
            --base-url "${{ vars.TARGET_BASE_URL }}" \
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

## 3. GitLab CI 示例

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

## 4. Webhook 接口约定（`POST /api/v1/webhooks/trigger`）

- 在 `.env` 中配置 `WEBHOOK_SECRET=<your-secret>` 后，请求需携带 `X-Webhook-Token: <your-secret>` 或 `Authorization: Bearer <your-secret>`。
- 支持 `wait: false`（立即返回 `202` 与 `run_id`，执行结束后向 `callback_url` 推送汇总 JSON）或 `wait: true`（阻塞等待执行完成并返回 `200` 及通过率、报告下载路径）。
