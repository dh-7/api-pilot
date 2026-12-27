# ApiPilot

<p align="center">
  <strong>AI-Driven Enterprise API Test Generation, Isolated Execution, Root-Cause Diagnosis &amp; Controlled Self-Healing Platform</strong>
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-0D9488.svg" /></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-3776AB.svg" />
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg" />
  <img alt="Vue 3 + Naive UI" src="https://img.shields.io/badge/Frontend-Vue%203%20%2B%20Naive%20UI-42B883.svg" />
  <img alt="Zero eval/exec" src="https://img.shields.io/badge/Security-Zero%20eval%2Fexec-1E293B.svg" />
</p>

<p align="center">
  <a href="README.md">简体中文</a> | <strong>English</strong>
</p>

---

**ApiPilot** is built for production engineering and QA teams to eliminate the four biggest blockers of AI-assisted API testing: **LLM hallucinations, high false-positive rates, unsafe generated code execution, and vendor lock-in**. Powered by a strict declarative intermediate schema (`TestCaseSpec`), ApiPilot connects **OpenAPI / Swagger / HAR / Postman / cURL import → live response probing & AI test generation → 19 deterministic anti-hallucination hygiene guardrails → isolated subprocess execution & read-only DB/Redis checks → 7-class AI root-cause diagnosis → controlled self-healing with rollback → standalone `pytest` export**.

## Why ApiPilot (4 Key Differentiators)

1. **Controlled AI Self-Healing & 7-Class Root-Cause Diagnosis (Never Masks Real Bugs)**
   - Correlates contract diffs, runtime snapshots, historical runs, and response bodies into 7 structured categories (`real_bug | outdated_case | invalid_test_data | env_issue | network_error | contract_change | indeterminate`).
   - **Hard Safety Guardrails**: Automatically blocks self-repair for `real_bug` and deterministic non-positive-ID zero-value escapes (e.g. `GET /user/0` returning HTTP 200 with a zero-value object). Eligible repair proposals produce a Unified Diff with locked security fields and anti-relaxation checks, must pass an **isolated replay verification with upstream prerequisites**, require explicit human approval, and keep versioned `case_revisions` snapshots for one-click rollback.
2. **19 Declarative Anti-Hallucination Hygiene Guardrails (`H1`–`H19`) + Differential Benchmarking**
   - `services/hygiene/` runs a declarative pipeline (`pre` 10 rules → 2xx/4xx response grounding → `post` 9 rules) that systematically repairs recurring LLM defects: single-endpoint `phase="setup"` misuse, false 401/403 assertions on public endpoints, scalar candidate lists in `jsonpath_eq`, `repeat` sequence mismatches, body assertions on `HEAD`/`204`/`304`, redundant env-managed auth placeholders, unauthenticated security cases silently overridden by auto-login, misplaced `body_not_contains` targets, and undeclared `auth_profile` names.
   - Ships with `api-pilot eval-llm`, a dual-version differential benchmark (healthy target measures false-positive rate; buggy target measures true defect recall across `ecommerce`, `ticketing`, `rbac`, and `all` scenarios).
3. **Zero `eval/exec` Enterprise Defense-in-Depth**
   - Never executes LLM-generated Python code. Every test spec is validated via Pydantic v2 and executed in an isolated subprocess (`-B`, `stdin` secret injection, minimal allowlisted environment variables, POSIX `RLIMIT`, read-only rootfs compatible).
   - Built-in `httpcore` connection-time IP Pinning SSRF guard, AES-256-GCM (`enc:v2:`) encryption at rest with key rotation CLI, project-level RBAC + OIDC/OAuth2 PKCE SSO, read-only PostgreSQL/SQLite/Redis `data_checks`, and HTTP `409` confirmation gates for high-risk destructive mutations.
4. **Zero Vendor Lock-In: Standalone `pytest + httpx` Export & GitOps Headless CLI**
   - Export any suite as a self-contained, injection-safe, data-driven `pytest + httpx` ZIP project (`api-pilot export-pytest`) that runs anywhere without ApiPilot.
   - Native zero-DB GitOps execution (`run-yaml` / `run-bundle`), remote CI token triggering (`trigger`), and JUnit XML / self-contained interactive HTML reports.

---

## Comparison with Open-Source Alternatives

| Capability | **ApiPilot** | MeterSphere | Bruno / Hoppscotch | Schemathesis | HttpRunner |
| --- | --- | --- | --- | --- | --- |
| **Primary Focus** | AI-driven API testing, diagnosis & controlled self-healing platform | Heavyweight all-in-one QA management suite | Developer API client & manual collaboration | Property-based OpenAPI fuzzing library | Declarative API testing framework |
| **Anti-Hallucination Guardrails** | Live probing + 19 declarative hygiene rules + differential `eval-llm` | Basic AI assist | None / basic completion | N/A (spec fuzzing) | Limited / experimental |
| **Diagnosis & Self-Healing** | 7-class diagnosis + `real_bug` lock + replay sandbox + rollback | Not built-in | None | Failure reproducer only | None |
| **Execution Security** | Zero `eval/exec` + isolated subprocess + IP-pinned SSRF + read-only DB checks | JVM scripting (heavier footprint) | Local JS scripting | In-process Python | Custom Python/Go hooks |
| **Lock-In Escape Hatch** | One-click standalone `pytest + httpx` ZIP + GitOps YAML | Tightly platform-bound | Git-native collections | Direct CLI/library | Native YAML/code repo |
| **Deployment Footprint** | Single-node SQLite up to PG16 + Redis7 + Worker cluster | Requires MySQL / Kafka / MinIO | Desktop / static web app | Single CLI package | Single CLI package |

---

## 3-Minute Quick Start (Built-in `target_app` Playground)

ApiPilot bundles an e-commerce playground API (`target_app`) with realistic planted defects (missing order quantity/stock validation and IDOR cross-user order access), enabling a full end-to-end walkthrough offline (`LLM_MODE=mock`) or with any OpenAI-compatible LLM (e.g. DeepSeek).

### Linux / macOS
```bash
# 1. Install dependencies and initialize local SQLite DB (~1 min)
cp .env.example .env
uv sync
uv run alembic upgrade head

# 2. Start the built-in target playground (http://127.0.0.1:8001/openapi.json)
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001 &

# 3. Build frontend (first time) and start ApiPilot (http://127.0.0.1:8000)
(cd frontend && npm ci && npm run build)
LLM_MODE=mock AUTH_ENABLED=false ALLOW_PRIVATE_NETWORK_URLS=true \
  uv run python -m uvicorn api_pilot.main:app --app-dir src --port 8000

# 4. Run the offline dual-version differential LLM benchmark (~30s)
uv run api-pilot eval-llm --scenario ecommerce --llm-mode mock --min-score 0.90 --report-md reports/eval.md
```

### Windows (PowerShell 5.1)
```powershell
# 1. Install dependencies and initialize local SQLite DB
copy .env.example .env
uv sync
uv run alembic upgrade head

# 2. Terminal A: Start the built-in target playground (http://127.0.0.1:8001/openapi.json)
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001

# 3. Terminal B: Build frontend and start ApiPilot (http://127.0.0.1:8000)
Push-Location frontend; npm ci; npm run build; Pop-Location
$env:LLM_MODE = "mock"; $env:AUTH_ENABLED = "false"; $env:ALLOW_PRIVATE_NETWORK_URLS = "true"
uv run python -m uvicorn api_pilot.main:app --app-dir src --port 8000

# 4. Terminal C: Run the offline differential LLM benchmark
uv run api-pilot eval-llm --scenario ecommerce --llm-mode mock --min-score 0.90 --report-md reports/eval.md
```

> **Quick Walkthrough**: Open `http://127.0.0.1:8000` → Create a project → Add environment `http://127.0.0.1:8001` → Import `http://127.0.0.1:8001/openapi.json` → Generate AI cases with live response probing → Execute the suite to catch the planted defects and inspect 7-class AI diagnosis & controlled self-healing.

---

## UI Screenshots

> Drop 4 captured screenshots (`1440×900`, light/dark) into `docs/assets/` using the paths below to activate inline previews:

| View | Target Asset Path | Highlights |
| --- | --- | --- |
| **Engineering Workbench & `Ctrl+K` Command Palette** | `docs/assets/01-workbench-command-palette.png` | 4-group lifecycle sidebar, dual theme tokens, global command palette & 7-state coverage dashboard |
| **Split Case Debugger & JSON Tree Picker** | `docs/assets/02-case-debug-json-picker.png` | `Ctrl+Enter` isolated live run, hover-to-pick JSONPath extractors/33 assertions & 21 dynamic functions |
| **7-Class AI Diagnosis & Controlled Diff Repair** | `docs/assets/03-ai-diagnosis-repair-diff.png` | Structured diagnosis panel, `real_bug` repair lock, Unified Diff review & sandbox replay verification |
| **Streaming Run Report, Trends & Flaky Radar** | `docs/assets/04-run-report-flaky-radar.png` | Real-time NDJSON progress, regression diffing, standalone `pytest` export & Feishu/DingTalk/WeCom alerts |

---

## Production Cluster Deployment (Docker Compose & Kubernetes)

```bash
cp .env.production.example .env.production
# Set POSTGRES_PASSWORD, REDIS_PASSWORD, APIPILOT_SECRET_KEY, APIPILOT_ENCRYPTION_KEY, INITIAL_ADMIN_PASSWORD, and LLM_API_KEY
docker compose --env-file .env.production up -d --build
```

- `migrate` runs `alembic upgrade head` once before startup;
- `api` runs stateless FastAPI nodes with `RUN_DISPATCH_MODE=worker` (horizontally scalable);
- `worker` runs `api-pilot worker --concurrency 4 --enable-scheduler` for distributed execution, cron regression, and scheduled maintenance;
- Production Kubernetes manifests (`Deployment`, `HPA`, `PDB`, `NetworkPolicy`, `Ingress`, `ServiceMonitor`) live in `deploy/k8s/`, and full operational procedures are documented in [docs/PRODUCTION_RUNBOOK.md](docs/PRODUCTION_RUNBOOK.md).

---

## Headless CLI & CI/CD

```bash
# 1. Zero-DB GitOps run directly from a YAML project directory
uv run api-pilot run-yaml --project-dir ./cases/project_1 --suite "Smoke Suite" \
  --base-url http://127.0.0.1:8001 --var env_tag=ci --timeout 120 \
  --junit-out reports/junit.xml --html-out reports/report.html

# 2. Trigger remote ApiPilot server via CI token (exit codes: 0 pass | 1 fail | 2 config | 3 timeout)
uv run api-pilot trigger --server http://127.0.0.1:8000 --suite-id 1 --env-id 1 \
  --api-token ap_live_xxx --junit-out reports/junit.xml

# 3. Export standalone pytest + httpx ZIP package
uv run api-pilot export-pytest --suite-id 1 --env-id 1 --out reports/suite_pytest.zip

# 4. Inspect migrations & run multi-scenario LLM benchmark
uv run api-pilot migrate --status
uv run api-pilot eval-llm --scenario all --llm-mode mock --min-score 0.95

# 5. Start thin-wrapper native MCP Server for Cursor / Claude Code / Antigravity
APIPILOT_SERVER_URL=http://127.0.0.1:8000 APIPILOT_API_TOKEN=ap_live_xxx uv run api-pilot mcp

# 6. Record local HTTP traffic via loopback reverse proxy into deduplicated, redacted HAR 1.2
uv run api-pilot record --listen 127.0.0.1:8888 --target http://127.0.0.1:8001 --har-out reports/recorded.har
```

---

## Local Verification Gate

```powershell
# Windows (ruff + mypy + pytest + frontend eslint / vitest / vue-tsc / vite build)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

## Documentation

- System Architecture & Defense-in-Depth: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Specification & REST Contracts: [docs/SPEC.md](docs/SPEC.md)
- Architecture Decision Records (ADR): [docs/DECISIONS.md](docs/DECISIONS.md)
- Production Deployment Runbook: [docs/PRODUCTION_RUNBOOK.md](docs/PRODUCTION_RUNBOOK.md)
- CI/CD & Headless CLI Guide: [docs/CI_CD.md](docs/CI_CD.md)
- AI Coding MCP & Traffic Recorder Guide: [docs/MCP_INTEGRATION.md](docs/MCP_INTEGRATION.md)
- Security Policy: [SECURITY.md](SECURITY.md)
- Contributing Guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## License

Licensed under the [Apache License 2.0](LICENSE).
