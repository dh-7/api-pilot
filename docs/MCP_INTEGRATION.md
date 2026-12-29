# ApiPilot MCP Server 与无侵入流量录制集成指南

本文档说明如何将 **ApiPilot** 通过原生 **MCP Server（`api-pilot mcp`，10 个核心工具）** 接入 Cursor、Claude Code、Antigravity 等 AI Coding Agent，以及如何通过轻量无侵入流量录制套件（`api-pilot record` 反向/正向代理 + 访问日志导入 + `ApiPilotRecorderMiddleware` 零依赖 ASGI 中间件）采集去重脱敏 HAR 1.2 并一键转用例/串联流/契约 Mock。

---

## 一、安全架构边界（为什么采用 Thin HTTP Wrapper）

`api-pilot mcp` 严格作为 **Thin HTTP Wrapper** 运行，绝不直连数据库或绕过后端服务：

1. **全链路复用服务端安全基线**：所有工具调用均携带项目级 `ap_live_` API Token 请求 ApiPilot `/api/v1/*` REST API，完整经过项目级 RBAC、跨项目隔离、双维度速率限制、不可变审计日志、建连期 IP Pinning SSRF 与隔离子进程执行。
2. **禁止自动应用修复与破坏性操作**：MCP Server 刻意不暴露删除项目/用例/套件、`remove_deprecated=true` 以及 `/repair-proposals/{pid}/apply`。`propose_and_verify_repair` 仅生成补丁与隔离沙箱验证，对 `real_bug` 等非可自修归因实施客户端 + 服务端双重硬阻断，并始终返回 `unified_diff` 与 `applied: false` 供人类审阅。
3. **出站基址校验与全量零回显脱敏**：
   - 启动期强制校验 `--server` / `APIPILOT_SERVER_URL` 为合法 `http(s)` 基址（禁 `userinfo`/query/fragment），永久拦截云元数据 IP（`169.254.0.0/16`、`100.100.100.200`、`fd00:ec2::254` 等）；
   - HTTP 客户端强制 `follow_redirects=False` 与 `trust_env=False`，防止 3xx 跳转或系统代理泄露 Bearer Token；
   - 所有 Tool 输出与错误消息均经过全量脱敏，严禁回显 API Token 或进程环境密钥。
4. **`stdio` 纯净性与可选 Streamable HTTP 防护**：`stdio` 模式下日志全部写入 `stderr`；可选 `streamable-http` 默认仅绑定 `127.0.0.1` 并开启 `stateless_http=True` 与 `Host`/`Origin` DNS Rebinding 防护。

---

## 二、准备项目级最小权限 API Token

1. 登录 ApiPilot Web 控制台 → 进入目标项目 → **「项目设置 / API Tokens」**；
2. 点击新建令牌：
   - 仅查询接口/运行报告：选择 **`viewer`** 角色；
   - 需要试跑用例、触发回归、AI 诊断与沙箱验证修复提案：选择 **`maintainer`** 角色；
   - 设置明确有效期（生产环境强制 `<= 365` 天），复制仅显示一次的 `ap_live_...` 明文令牌；
3. **安全建议**：始终通过环境变量 `APIPILOT_API_TOKEN` 传递令牌，避免写入命令行参数或提交至 Git 仓库。

---

## 三、主流 AI IDE / Coding Agent 配置示例

### 1. Cursor（`.cursor/mcp.json` 或 `~/.cursor/mcp.json`）

```json
{
  "mcpServers": {
    "apipilot": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/api-pilot",
        "run",
        "api-pilot",
        "mcp"
      ],
      "env": {
        "APIPILOT_SERVER_URL": "http://127.0.0.1:8000",
        "APIPILOT_API_TOKEN": "ap_live_your_project_token_here",
        "APIPILOT_PROJECT_ID": "1"
      }
    }
  }
}
```

### 2. Claude Code（`.mcp.json` 或 `claude mcp add-json`）

```json
{
  "mcpServers": {
    "apipilot": {
      "type": "stdio",
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/api-pilot",
        "run",
        "api-pilot",
        "mcp"
      ],
      "env": {
        "APIPILOT_SERVER_URL": "http://127.0.0.1:8000",
        "APIPILOT_API_TOKEN": "ap_live_your_project_token_here",
        "APIPILOT_PROJECT_ID": "1"
      }
    }
  }
}
```

### 3. Antigravity（MCP 服务器配置）

若已全局安装 `api-pilot`（或指向虚拟环境可执行文件），可直接配置：

```json
{
  "mcpServers": {
    "apipilot": {
      "command": "uv",
      "args": [
        "--directory",
        "/path/to/api-pilot",
        "run",
        "api-pilot",
        "mcp"
      ],
      "env": {
        "APIPILOT_SERVER_URL": "http://127.0.0.1:8000",
        "APIPILOT_API_TOKEN": "ap_live_your_project_token_here",
        "APIPILOT_PROJECT_ID": "1"
      }
    }
  }
}
```

### 4. 可选 Streamable HTTP 模式（默认仅限本机回环）

```powershell
# Windows PowerShell 5.1
$env:APIPILOT_SERVER_URL = "http://127.0.0.1:8000"
$env:APIPILOT_API_TOKEN = "ap_live_your_project_token_here"
$env:APIPILOT_PROJECT_ID = "1"
uv run api-pilot mcp --transport streamable-http --host 127.0.0.1 --port 8090
```

服务监听于 `http://127.0.0.1:8090/mcp`（无状态 JSON 模式 + DNS Rebinding `Host`/`Origin` 校验）。如确需非回环地址监听，须前置带鉴权反向代理并显式传入 `--allow-remote-bind` 与 `--allowed-origins`。

---

## 四、10 个核心 MCP Tools 速查

| Tool 名称 | 最低角色 | 用途说明 | 安全与输出边界 |
| --- | --- | --- | --- |
| `list_project_resources` | `viewer` | 查询项目测试环境与测试集列表，自动发现 `env_id`/`suite_id` | 仅返回脱敏摘要与 `secret_keys` 键名，绝不暴露密钥值 |
| `list_project_endpoints` | `viewer` | 按 `method`/`tag`/`keyword` 分页检索已导入 OpenAPI 接口资产 | 默认省略大 Schema，按需 `include_schemas=true` 裁剪输出 |
| `import_or_diff_openapi` | `viewer` (`diff`) / `maintainer` | 预览 OpenAPI 字段级变更与受影响用例（默认 `diff`）或增量导入 | 仅接受 `spec_content` 或 `spec_url`（禁本地文件路径防 LFI）；不暴露 `remove_deprecated` |
| `import_recorded_har` | `maintainer` | 导入内联 HAR 1.2 JSON 文本并转换为测试用例（`target="cases"`）或契约 Mock 桩（`target="mocks"`） | `har_json` 硬上限 `512 KiB`，禁服务端路径防 LFI；强制 `preserve_existing_metadata=True` 保护权威 OpenAPI |
| `debug_case` | `maintainer` | 复用 `/projects/{pid}/cases/debug` 隔离试跑已有用例或草稿 | 强制走隔离子进程、默认 `run_data_checks=false`、响应全量脱敏截断 |
| `run_suite` | `maintainer` | 触发测试集异步执行，默认 `wait=true` 轮询至终态并返回失败摘要 | 默认 `include_draft=false`，轮询走 `include_results=false` 避免载荷放大 |
| `get_run_summary` | `viewer` | 查询批次四态统计与分页失败/异常精简摘要（仅含失败断言） | 不拉取冗长成功报文，极致节省 Agent 上下文 |
| `diagnose_case_result` | `viewer` (读) / `maintainer` (触发) | 读取或触发失败结果的 7 类 AI 根因归因诊断 | 显式标注 `is_repairable`；遇 `real_bug` 指引修复业务代码 |
| `propose_and_verify_repair` | `maintainer` | 为可自修归因生成 Unified Diff 提案并可选隔离沙箱验证 | **硬锁 `real_bug`/非可自修归因；绝不自动 `apply`**；返回 `unified_diff` 与高危风险提示供人类审阅 |
| `sync_domain_context` | `maintainer` | 将静态扫描提取或人工整理的 `DomainContextSpec` 幂等同步至项目级或端点级持久化领域上下文 | 总序列化硬上限 `16,000` 字符，自动脱敏凭据且永不篡改 `contract_hash` |

### 典型 AI Coding 调试闭环示例

1. **同步领域业务知识**：先用 `api-pilot sync-context --repo ./my-service --dry-run` 静态提取路由、状态机守卫与错误码，再通过 `sync_domain_context` 同步到项目/端点，消除黑盒 AI 误判；
2. **录制真实流量快速建档**：通过 `api-pilot record` 或 `ApiPilotRecorderMiddleware` 产出脱敏 HAR，由 Agent 调用 `import_recorded_har(target="cases" | "mocks", har_json=...)` 快速生成用例草稿或契约 Mock 桩；
3. **改完后端接口代码后自检**：Agent 调用 `import_or_diff_openapi(mode="diff", spec_content=...)` 查看字段级破坏性变更与受影响用例，再通过 `debug_case(env_id=1, draft_case={...})` 在隔离子进程即时试跑；
4. **回归验收、根因定位与受控自愈**：调用 `run_suite(suite_id=1, env_id=1, wait=true)` → 遇失败调 `diagnose_case_result` 区分 `real_bug` 与 `outdated_case` → 仅对可自修条目调用 `propose_and_verify_repair` 沙箱验证并返回 `unified_diff` 供开发者人工确认应用。

---

## 五、轻量无侵入 HTTP 录制套件（`api-pilot record` + ASGI 中间件）

无需部署 eBPF 内核模块或特权容器，`api-pilot record` 提供反向代理、正向多目标代理、离线日志解析、跨请求自动串联与 HAR 一键转 Mock，另附零依赖 ASGI 中间件支持 HTTPS/进程内旁路录制：

### 1. 本地回环反向代理实时录制（默认 `--mode reverse`）

```powershell
# 启动代理：仅绑定回环地址 127.0.0.1:8888，转发至本地被测服务 127.0.0.1:8001
# 录制完成后按 Ctrl+C 自动去重、脱敏并原子导出 HAR 1.2
uv run api-pilot record `
  --listen 127.0.0.1:8888 `
  --target http://127.0.0.1:8001 `
  --path-prefix /api `
  --har-out reports/recorded.har
```

将前端 Dev Server 代理目标、浏览器或 `curl` 指向 `http://127.0.0.1:8888` 即可无侵入录制。

**同时推送至 ApiPilot 项目生成用例草稿（绝不覆盖已有权威 OpenAPI 契约）**：

```powershell
$env:APIPILOT_SERVER_URL = "http://127.0.0.1:8000"
$env:APIPILOT_API_TOKEN = "ap_live_your_project_token_here"

uv run api-pilot record `
  --listen 127.0.0.1:8888 `
  --target http://127.0.0.1:8001 `
  --har-out reports/recorded.har `
  --project-id 1 `
  --suite-name "Recorded Smoke"
```

### 2. 正向多目标 HTTP 代理 + 跨请求流串联 + 一键转 Mock 桩

```powershell
# --mode forward 默认仅放行回环目标，其余目标须显式 --allow-host（支持 host / host:port / *.domain / CIDR）
# 明确拒绝 HTTPS CONNECT（返回 HTTP 501，不签发/劫持自签 CA），HTTPS 场景请使用下方 ASGI 中间件
uv run api-pilot record `
  --mode forward `
  --listen 127.0.0.1:8888 `
  --allow-host api.example.com `
  --allow-host 10.20.0.0/16 `
  --har-out reports/recorded.har `
  --synthesize-flow reports/flow_cases.json `
  --as-mock `
  --server http://127.0.0.1:8000 `
  --project-id 1 `
  --api-token ap_live_your_project_token_here
```

- `--synthesize-flow [path.json]`：自动识别前序 `2xx JSON` 响应中的 `token` / `id` / `uuid` 等动态字段，合成带 `ExtractRule` 与 `depends_on` 的串联 `TestCaseSpec` 列表（上限 30 条）；
- `--as-mock`：推送至 `POST /api/v1/projects/{pid}/import/har-to-mocks`，将 `2xx` 录制流量按归一化路径幂等 upsert 为项目契约 Mock 桩；
- 其余常用参数：`--exclude-prefix`、`--no-normalize`、`--no-suite`、`--max-entries 500`、`--max-unique`、`--duration`（自动停止秒数）、`--timeout 30`、`--allow-anonymous`（仅本地无鉴权调试）。

### 3. 零依赖 ASGI 旁路录制中间件（推荐用于 HTTPS / 微服务进程内采集）

```python
from fastapi import FastAPI
from api_pilot.recorder.asgi_middleware import ApiPilotRecorderMiddleware

app = FastAPI()
app.add_middleware(
    ApiPilotRecorderMiddleware,
    har_out="reports/asgi_recorded.har",
    sample_rate=1.0,
    exclude_paths=("/health", "/metrics"),
    max_body_bytes=256 * 1024,
    path_prefix="/api",
    max_entries=500,
)
```

中间件不依赖内核态能力，直接在 ASGI 层旁路采集并复用同一套脱敏与路径归一化引擎原子落盘 HAR 1.2。

### 4. 离线解析 Nginx / JSON 访问日志

```powershell
uv run api-pilot record `
  --from-access-log ./logs/nginx_access.log `
  --log-format auto `
  --use-normalized-path `
  --har-out reports/from_log.har `
  --server http://127.0.0.1:8000 `
  --project-id 1
```

### 5. 录制安全与去重机制

- **严格回环监听与禁 MITM**：仅接受 `127.0.0.1` / `localhost` / `::1`，拒绝 `0.0.0.0` 或外部 IP；`--target` / `--allow-host` 永久封禁云元数据并阻止自环；正向模式对 `CONNECT` 一律返回 `501` 不劫持 HTTPS。
- **不干扰业务转发 + 双端脱敏落盘**：转发给上游目标时保持原始凭据确保业务正常跑通；落盘 HAR 1.2 时自动过滤静态资源（`.js`/`.css`/图片/字体/`text/html`/`OPTIONS`）、剥离 `Cookie`/`Set-Cookie`/`X-CSRF-Token`、将 `Authorization`/`X-Api-Key`/Query/请求体敏感字段替换为 `{{var}}` 占位符，并将响应体敏感字段脱敏为 `***`（保留 JSON 结构键名），POSIX 下文件权限自动收紧为 `0o600`。
- **路径归一化与择优去重**：自动将整数 ID / UUID / 24~64 位十六进制 ID 归一化为 `{id}` / `{uuid}` 按 `(method, normalized_path)` 去重，优先保留 `2xx JSON` 样本。
- **权威 OpenAPI 契约保护**：推送用例复用 `POST /api/v1/projects/{pid}/import/har`（服务端强制 `preserve_existing_metadata=True`），推送 Mock 走 `POST /api/v1/projects/{pid}/import/har-to-mocks`，绝不覆盖已有权威 OpenAPI 的描述、标签、Schema 与 `contract_hash`。
