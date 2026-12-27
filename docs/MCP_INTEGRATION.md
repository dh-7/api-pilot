# ApiPilot MCP Server 与无侵入流量录制集成指南

本文档说明如何将 **ApiPilot** 通过原生 **MCP Server（`api-pilot mcp`）** 接入 Cursor、Claude Code、Antigravity 等 AI Coding Agent，以及如何通过轻量本地回环反向代理（`api-pilot record`）实现零内核/零特权的无侵入 API 流量采集。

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
        "D:/Projects/api-pilot",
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

## 四、首批暴露的 8 个 MCP Tools 速查

| Tool 名称 | 最低角色 | 用途说明 | 安全与输出边界 |
| --- | --- | --- | --- |
| `list_project_resources` | `viewer` | 查询项目测试环境与测试集列表，自动发现 `env_id`/`suite_id` | 仅返回脱敏摘要与 `secret_keys` 键名，绝不暴露密钥值 |
| `list_project_endpoints` | `viewer` | 按 `method`/`tag`/`keyword` 分页检索已导入 OpenAPI 接口资产 | 默认省略大 Schema，按需 `include_schemas=true` 裁剪输出 |
| `import_or_diff_openapi` | `viewer` (`diff`) / `maintainer` | 预览 OpenAPI 字段级变更与受影响用例（默认 `diff`）或增量导入 | 仅接受 `spec_content` 或 `spec_url`（禁本地文件路径防 LFI）；不暴露 `remove_deprecated` |
| `debug_case` | `maintainer` | 复用 `/projects/{pid}/cases/debug` 隔离试跑已有用例或草稿 | 强制走隔离子进程、默认 `run_data_checks=false`、响应全量脱敏截断 |
| `run_suite` | `maintainer` | 触发测试集异步执行，默认 `wait=true` 轮询至终态并返回失败摘要 | 默认 `include_draft=false`，轮询走 `include_results=false` 避免载荷放大 |
| `get_run_summary` | `viewer` | 查询批次四态统计与分页失败/异常精简摘要（仅含失败断言） | 不拉取冗长成功报文，极致节省 Agent 上下文 |
| `diagnose_case_result` | `viewer` (读) / `maintainer` (触发) | 读取或触发失败结果的 7 类 AI 根因归因诊断 | 显式标注 `is_repairable`；遇 `real_bug` 指引修复业务代码 |
| `propose_and_verify_repair` | `maintainer` | 为可自修归因生成 Unified Diff 提案并可选隔离沙箱验证 | **硬锁 `real_bug`/非可自修归因；绝不自动 `apply`**；返回 `unified_diff` 与高危风险提示供人类审阅 |

### 典型 AI Coding 调试闭环示例

1. **改完后端接口代码后自检**：Agent 调用 `import_or_diff_openapi(mode="diff", spec_content=...)` 查看字段级破坏性变更与受影响用例；
2. **秒级验证接口逻辑**：调用 `list_project_resources()` 获取 `env_id`，调用 `debug_case(env_id=1, draft_case={...})` 在隔离子进程即时试跑；
3. **回归验收与根因定位**：调用 `run_suite(suite_id=1, env_id=1, wait=true)` → 若有失败，调用 `diagnose_case_result(case_result_id=...)` 区分真实代码缺陷（`real_bug`）还是用例过时（`outdated_case`）；
4. **受控生成用例补丁**：仅当归因为用例过时/契约变更时，调用 `propose_and_verify_repair(case_result_id=..., verify_env_id=1)` 在沙箱验证通过后，将 `unified_diff` 展示给开发者人工确认应用。

---

## 五、轻量无侵入 HTTP 录制代理（`api-pilot record`）

无需部署 eBPF 内核模块或特权容器，`api-pilot record` 提供纯用户态本地回环反向代理与离线日志导入能力：

### 1. 本地回环反向代理实时录制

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

**同时直接推送至 ApiPilot 项目（绝不覆盖已有权威 OpenAPI 契约）**：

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

### 2. 离线解析 Nginx / JSON 访问日志

```powershell
uv run api-pilot record `
  --from-access-log ./logs/nginx_access.log `
  --log-format auto `
  --use-normalized-path `
  --har-out reports/from_log.har `
  --server http://127.0.0.1:8000 `
  --project-id 1
```

### 3. 录制安全与去重机制

- **严格回环监听**：仅接受 `127.0.0.1` / `localhost` / `::1`，拒绝 `0.0.0.0` 或外部 IP，防止开放代理风险；`--target` 永久封禁云元数据并阻止自环。
- **不干扰业务转发 + 双端脱敏落盘**：转发给上游目标时保持原始凭据确保业务正常跑通；落盘 HAR 1.2 时自动过滤静态资源（`.js`/`.css`/图片/字体/`text/html`/`OPTIONS`）、剥离 `Cookie`/`Set-Cookie`/`X-CSRF-Token`、将 `Authorization`/`X-Api-Key`/Query/请求体敏感字段替换为 `{{var}}` 占位符，并将响应体敏感字段脱敏为 `***`（保留 JSON 结构键名），POSIX 下文件权限自动收紧为 `0o600`。
- **路径归一化与择优去重**：自动将整数 ID / UUID / 24~64 位十六进制 ID 归一化为 `{id}` / `{uuid}` 按 `(method, normalized_path)` 去重，优先保留 `2xx JSON` 样本。
- **权威 OpenAPI 契约保护**：推送复用 `POST /api/v1/projects/{pid}/import/har`（服务端强制 `preserve_existing_metadata=True`），仅补齐空缺字段，绝不覆盖已有权威 OpenAPI 的描述、标签、Schema 与 `contract_hash`。
