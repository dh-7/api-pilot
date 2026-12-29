# ApiPilot

<p align="center">
  <strong>AI-Driven Enterprise API Test Generation, Isolated Execution, Root-Cause Diagnosis &amp; Controlled Self-Healing Platform</strong>
</p>

<p align="center">
  <a href="https://github.com/dh-7/api-pilot/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/dh-7/api-pilot/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/dh-7/api-pilot/releases"><img alt="Release" src="https://img.shields.io/github/v/release/dh-7/api-pilot?color=0D9488" /></a>
  <a href="https://github.com/dh-7/api-pilot/blob/main/LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/License-Apache--2.0-0D9488.svg" /></a>
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-3776AB.svg" />
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg" />
  <img alt="Vue 3 + Naive UI" src="https://img.shields.io/badge/Frontend-Vue%203%20%2B%20Naive%20UI-42B883.svg" />
  <img alt="Zero eval/exec" src="https://img.shields.io/badge/Security-Zero%20eval%2Fexec-1E293B.svg" />
  <img alt="Alembic V017" src="https://img.shields.io/badge/Alembic-V017-0F172A.svg" />
</p>

<p align="center">
  <a href="https://github.com/dh-7/api-pilot/blob/main/README.md">简体中文</a> | <strong>English</strong>
</p>

---

**ApiPilot** is built for production engineering and QA teams to eliminate the four biggest blockers of AI-assisted API testing: **LLM hallucinations, high false-positive rates, unsafe generated code execution, and vendor lock-in**. Powered by a strict declarative intermediate schema (`TestCaseSpec`), ApiPilot connects **OpenAPI / Swagger / GraphQL / HAR / Postman / cURL import → live response probing & AI test generation → 20 deterministic anti-hallucination hygiene guardrails (H1–H20) → isolated subprocess execution & read-only DB/Redis checks → 7-class AI root-cause diagnosis → controlled self-healing with rollback → standalone `pytest` export**.

## Why ApiPilot (4 Key Differentiators)

1. **Controlled AI Self-Healing & 7-Class Root-Cause Diagnosis (Never Masks Real Bugs)**
   - Correlates contract diffs, runtime snapshots, historical runs, persisted domain business context (`domain_context`), and response bodies into 7 structured categories (`real_bug | outdated_case | invalid_test_data | env_issue | network_error | contract_change | indeterminate`).
   - **Hard Safety Guardrails**: Automatically blocks self-repair for `real_bug`, deterministic non-positive-ID zero-value escapes (e.g. `GET /user/0` returning HTTP 200 with a zero-value object), and terminal-state unauthorized 2xx escapes. Eligible repair proposals produce a Unified Diff with locked security fields and anti-relaxation checks, must pass an **isolated replay verification with upstream prerequisites**, require explicit human approval, and keep versioned `case_revisions` snapshots for one-click rollback. Includes an async repair job center and safe draft triage (R1–R3 high-risk mutations are skipped with zero outbound requests).
2. **20 Declarative Anti-Hallucination Hygiene Guardrails (`H1`–`H20`) + Persisted Domain Context + Differential Benchmarking**
   - `services/hygiene/` runs a declarative pipeline (`pre` 10 rules → 2xx/4xx response grounding → `post` 10 rules) that systematically repairs recurring LLM defects: single-endpoint `phase="setup"` misuse, false 401/403 assertions on public endpoints, scalar candidate lists in `jsonpath_eq`, `repeat` sequence mismatches, body assertions on `HEAD`/`204`/`304`, redundant env-managed auth placeholders, unauthenticated security cases silently overridden by auto-login, misplaced `body_not_contains` targets, undeclared `auth_profile` names, and missing `$.errors` checks on GraphQL queries.
   - Persisted project-level/endpoint-level **domain business context (`domain_context`)** can be extracted automatically by the pure static, read-only repository scanner (`api-pilot sync-context`, Python AST + TS/Java/Go, **zero code execution**). Includes 5-slot task-level model routing (`generate_fast` / `generate_standard` / `generate_flow` / `diagnose` / `repair`).
   - Ships with `api-pilot eval-llm`, a dual-version differential benchmark (healthy target measures false-positive rate; buggy target measures true defect recall across `ecommerce`, `ticketing`, `rbac`, and `all` scenarios, with `--domain-context-mode` ablation and `--report-md`).
3. **Zero `eval/exec` Enterprise Defense-in-Depth**
   - Never executes LLM-generated Python code. Every test spec is validated via Pydantic v2 and executed in an isolated subprocess (`-B`, `stdin` secret injection, minimal allowlisted environment variables, POSIX `RLIMIT`, read-only rootfs compatible).
   - Built-in `httpcore` and WebSocket connection-time IP Pinning SSRF guard (WebSocket forces no proxy and no redirects), AES-256-GCM (`enc:v2:`) encryption at rest with key rotation CLI, project-level RBAC + OIDC/OAuth2 PKCE SSO, read-only PostgreSQL/SQLite/Redis `data_checks`, and HTTP `409` confirmation gates for high-risk destructive mutations.
4. **Zero Vendor Lock-In: Standalone `pytest + httpx` Export & GitOps Headless CLI**
   - Export any suite as a self-contained, injection-safe, data-driven `pytest + httpx` ZIP project (`api-pilot export-pytest`) that runs anywhere without ApiPilot, with a local `hooks.py` escape hatch for custom logic.
   - Native zero-DB GitOps execution (`run-yaml` / `run-bundle`), remote CI token triggering (`trigger`), local Helper microservice scaffolding (`init-helper`), read-only repository context sync (`sync-context`), and JUnit XML / self-contained interactive HTML reports.

---

## Comparison with Open-Source Alternatives

| Capability | **ApiPilot** | MeterSphere | Bruno / Hoppscotch | Schemathesis | HttpRunner |
| --- | --- | --- | --- | --- | --- |
| **Primary Focus** | AI-driven API testing, diagnosis & controlled self-healing platform | Heavyweight all-in-one QA management suite | Developer API client & manual collaboration | Property-based OpenAPI fuzzing library | Declarative API testing framework |
| **Anti-Hallucination Guardrails** | Live probing + 20 declarative hygiene rules + persisted domain context + differential `eval-llm` | Basic AI assist | None / basic completion | N/A (spec fuzzing) | Limited / experimental |
| **Diagnosis & Self-Healing** | 7-class diagnosis + `real_bug` lock + replay sandbox + async repair + rollback | Not built-in | None | Failure reproducer only | None |
| **Execution Security** | Zero `eval/exec` + isolated subprocess + IP-pinned SSRF + read-only DB checks | JVM scripting (heavier footprint) | Local JS scripting | In-process Python | Custom Python/Go hooks |
| **Lock-In Escape Hatch** | One-click standalone `pytest + httpx` ZIP + GitOps YAML + `hooks.py` | Tightly platform-bound | Git-native collections | Direct CLI/library | Native YAML/code repo |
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
>
> **Packaging Note**: Installing via Python Wheel (`pip install api-pilot` / `uv tool install api-pilot`) ships the **headless CLI (`api-pilot`), MCP Server, and FastAPI backend API** (with bundled Alembic migrations). For the complete **Vue 3 Web UI**, use the multi-arch Docker image (`ghcr.io/dh-7/api-pilot:1.1.0`) or build `frontend/` from source as shown above.

---

## UI Screenshots

### 1. Precision Engineering Workbench & `Ctrl+K` Command Palette
![Workbench and global command palette](https://raw.githubusercontent.com/dh-7/api-pilot/main/docs/assets/01-workbench-command-palette.png)

4-group lifecycle sidebar, light/dark dual theme tokens, global command palette, and 7-state contract coverage dashboard.

### 2. Split Case Debugger & JSON Tree Picker
![Split case debugger and JSON response tree picker](https://raw.githubusercontent.com/dh-7/api-pilot/main/docs/assets/02-case-debug-json-picker.png)

`Ctrl+Enter` isolated live run, hover-to-pick JSONPath extractors, 45 assertion types and 44 dynamic functions, with SSE / WebSocket timelines.

### 3. 7-Class AI Diagnosis & Controlled Diff Repair
![AI diagnosis and controlled repair diff](https://raw.githubusercontent.com/dh-7/api-pilot/main/docs/assets/03-ai-diagnosis-repair-diff.png)

Structured diagnosis panel, `real_bug` repair lock, Unified Diff review, and isolated prerequisite replay verification.

### 4. Streaming Run Report, Trends & Flaky Radar
![Run report, trends and Flaky radar](https://raw.githubusercontent.com/dh-7/api-pilot/main/docs/assets/04-run-report-flaky-radar.png)

Real-time NDJSON progress, regression diffing, standalone `pytest` export, and Feishu/DingTalk/WeCom alerts.

### 5. Streaming Protocols, WebSocket Debugging & Domain Context Sync
![SSE/WebSocket debugging and domain context view](https://raw.githubusercontent.com/dh-7/api-pilot/main/docs/assets/05-streaming-ws-domain-context.png)

Native SSE event timeline and multi-step WebSocket session debugging, extended assertions, and persisted `domain_context` with read-only repository sync visibility.

---

## Core Capabilities

- **Protocol Coverage & Multi-Source Assets**: REST/HTTP+JSON, Multipart/Binary, native **SSE streaming HTTP** (`text/event-stream` with TTFB / event count / concatenated text / last-frame JSON assertions), lightweight **GraphQL** (Introspection JSON / SDL contract parsing & diff, field-level execution, `$.errors` guard), native **WebSocket** (multi-step send/receive, SSRF IP Pinning / no proxy / no redirects), and an optional `api-pilot[grpc]` gRPC Unary reflection adapter. Also supports OpenAPI 3.x / Swagger 2.0 (single file, multi-file `.zip` cross-file `$ref`, URL), HAR 1.2, Postman v2.0/v2.1, and cURL import, field-level contract diff impact analysis, a stateless project-level contract Mock gateway (`/mock/{pid}/...`), and rotatable persistent Mock tokens.
- **Anti-Hallucination & Domain Context**: **20 declarative hygiene guardrails (`H1`–`H20`)** + **persisted domain business context (`domain_context`)** + **pure static read-only repository sync (`api-pilot sync-context`, Python AST + TS/Java/Go, zero code execution)** + **5-slot task-level model routing** + **async self-healing** + **safe draft triage**, backed by live probing, tri-state auth posture, differential `eval-llm`, and 7-class root-cause diagnosis.
- **AI Ecosystem & Traffic Recording**: Strict Thin HTTP Wrapper native **MCP Server (10 core tools)**, including `import_recorded_har` and `sync_domain_context`, over `stdio` and optional `streamable-http` + local loopback reverse proxy / forward multi-target HTTP proxy (`CONNECT 501`, loopback allowlist) + cross-request flow synthesis (`--synthesize-flow`) + one-click HAR-to-Mock (`--as-mock`) + zero-dependency lightweight ASGI recording middleware (`ApiPilotRecorderMiddleware`).
- **Zero-Script, Highly Extensible Execution Base**: **45 response and variable assertion types**, **44 whitelisted pure functions** (including AES-CBC/GCM encryption & decryption, SM3/SM4 crypto, RSA, JWT, and ReDoS-safe regex extraction), **`pre_vars` + `post_vars` declarative pre/post pipelines (with `when` conditions)**, controlled external HTTP Helper Hooks + **`api-pilot init-helper` to scaffold a runnable local Helper microservice** + a standalone `pytest + httpx` ZIP export with a local `hooks.py` escape hatch. Also includes multi-role identity slots `auth_profiles` (single-flight 401 refresh + fault isolation), `setup`/`main`/`teardown` orchestration and `setup_failure_policy`, DDT (YAML / CSV / Excel `.xlsx`), `for_each` / `skip_if` / `repeat` / `poll_until`, fixed-coroutine-pool load testing `load_profile`, and read-only PG/SQLite/Redis `data_checks`.
- **Database Baseline & Production Cluster**: Pure single-track Alembic migrations at **`V017`**; PostgreSQL 16 + Redis 7 + stateless FastAPI API + independent `api-pilot worker` process pool; OIDC / OAuth2 + PKCE SSO, project RBAC and immutable audit logs; `/metrics?scope=process|cluster|all` with bundled Grafana dashboards; SQLite hot backup, PG transaction-level backup/restore, and cross-dialect logical snapshots.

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
- Production Kubernetes manifests (`Deployment`, `HPA`, `PDB`, `NetworkPolicy`, `Ingress`, `ServiceMonitor`) live in `deploy/k8s/`, and full operational procedures are documented in [docs/PRODUCTION_RUNBOOK.md](https://github.com/dh-7/api-pilot/blob/main/docs/PRODUCTION_RUNBOOK.md).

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

# 5. Start thin-wrapper native MCP Server for Cursor / Claude Code / Antigravity (10 core tools)
APIPILOT_SERVER_URL=http://127.0.0.1:8000 APIPILOT_API_TOKEN=ap_live_xxx uv run api-pilot mcp

# 6. Record local HTTP traffic via loopback reverse proxy into deduplicated, redacted HAR 1.2
uv run api-pilot record --listen 127.0.0.1:8888 --target http://127.0.0.1:8001 --har-out reports/recorded.har

# 7. Forward multi-target proxy recording + cross-request flow synthesis + one-click HAR-to-Mock
uv run api-pilot record --mode forward --listen 127.0.0.1:8888 \
  --allow-host api.example.com --har-out reports/recorded.har \
  --synthesize-flow reports/flow_cases.json --as-mock \
  --server http://127.0.0.1:8000 --project-id 1 --api-token ap_live_xxx

# 8. Scaffold a runnable local private signing/decryption Helper microservice
uv run api-pilot init-helper --out ./apipilot_helper --name custom_signer --port 8099

# 9. Statically scan a repository and sync domain context (Python AST + TS/Java/Go, zero code execution)
uv run api-pilot sync-context --repo ./my-service --dry-run --out reports/domain_context.json
uv run api-pilot sync-context --repo ./my-service --server http://127.0.0.1:8000 \
  --project-id 1 --api-token ap_live_xxx
```

---

## Local Verification Gate

```powershell
# Windows (ruff + mypy + pytest + frontend eslint / vitest / vue-tsc / vite build)
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

```bash
# Linux / macOS (supports --fast for quick local checks)
bash scripts/verify.sh
```

## Documentation

- System Architecture & Defense-in-Depth: [docs/ARCHITECTURE.md](https://github.com/dh-7/api-pilot/blob/main/docs/ARCHITECTURE.md)
- Specification & REST Contracts: [docs/SPEC.md](https://github.com/dh-7/api-pilot/blob/main/docs/SPEC.md)
- Architecture Decision Records (ADR): [docs/DECISIONS.md](https://github.com/dh-7/api-pilot/blob/main/docs/DECISIONS.md)
- Production Deployment Runbook: [docs/PRODUCTION_RUNBOOK.md](https://github.com/dh-7/api-pilot/blob/main/docs/PRODUCTION_RUNBOOK.md)
- CI/CD & Headless CLI Guide: [docs/CI_CD.md](https://github.com/dh-7/api-pilot/blob/main/docs/CI_CD.md)
- AI Coding MCP & Traffic Recorder Guide: [docs/MCP_INTEGRATION.md](https://github.com/dh-7/api-pilot/blob/main/docs/MCP_INTEGRATION.md)
- Security Policy: [SECURITY.md](https://github.com/dh-7/api-pilot/blob/main/SECURITY.md)
- Contributing Guide: [CONTRIBUTING.md](https://github.com/dh-7/api-pilot/blob/main/CONTRIBUTING.md)
- Code of Conduct: [CODE_OF_CONDUCT.md](https://github.com/dh-7/api-pilot/blob/main/CODE_OF_CONDUCT.md)
- Changelog: [CHANGELOG.md](https://github.com/dh-7/api-pilot/blob/main/CHANGELOG.md)

## License

Licensed under the [Apache License 2.0](https://github.com/dh-7/api-pilot/blob/main/LICENSE).
