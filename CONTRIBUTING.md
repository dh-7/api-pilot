# 贡献指南（Contributing Guide）

> **English Quick Reference**:
> 1. Prerequisites: Python 3.12+ with [`uv`](https://docs.astral.sh/uv/), Node.js 20+, and Git.
> 2. Setup: `cp .env.example .env && make install` (or `uv sync && (cd frontend && npm ci && npm run build) && uv run alembic upgrade head`).
> 3. Quality Gate (must exit `0` before opening a PR): `bash scripts/verify.sh` on Linux/macOS (`make verify`), or `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1` on Windows. Use `bash scripts/verify.sh --fast` for quick local iteration.
> 4. Hard Rules: Zero `eval()`/`exec()`, isolated subprocess test execution only, offline `LLM_MODE=mock` green, forward-only Alembic migrations, and Conventional Commits (`type(scope): summary`).

欢迎参与 **ApiPilot** 开源共建！无论是缺陷反馈、文档改进、新的卫生护栏规则、评测靶标场景还是前后端能力增强，我们都非常欢迎。

## 1. 开发环境准备

### 前置依赖
- **Python 3.12+** 与 [`uv`](https://docs.astral.sh/uv/)（本仓库所有 Python 命令统一通过 `uv run ...` 执行）
- **Node.js 20+** 与 `npm`（前端工作台开发与构建）
- **Git**（仓库通过 `.gitattributes` 统一源码 LF 换行符与 PowerShell `.ps1` CRLF 换行符）

### 初始化本地环境

**Windows（PowerShell 5.1）**：
```powershell
copy .env.example .env
uv sync
Push-Location frontend; npm ci; npm run build; Pop-Location
uv run alembic upgrade head
```

**Linux / macOS**：
```bash
cp .env.example .env
uv sync
(cd frontend && npm ci && npm run build)
uv run alembic upgrade head
```

### 启动开发服务
```powershell
# 启动后端 API（托管 frontend/dist，默认端口 8000）
uv run python -m uvicorn api_pilot.main:app --app-dir src --reload

# 可选：启动前端 Vite 热更新（默认端口 5173，自动代理 /api 与 /health）
Push-Location frontend; npm run dev; Pop-Location

# 可选：启动内置电商靶场服务（默认端口 8001）
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001
```

## 2. 必须遵守的工程红线

提交代码前请务必确认遵守以下架构与质量红线（详见 [AGENTS.md](AGENTS.md) 与 [docs/SPEC.md](docs/SPEC.md)）：

1. **严禁 `eval()` / `exec()`**：绝对禁止动态执行大模型输出或用户输入的代码片段；新增表达式或校验能力请走声明式白名单或纯 AST 沙箱。
2. **隔离子进程执行**：测试执行必须经由 `src/api_pilot/engine/test_executor.py` 在独立子进程中运行，严禁在 FastAPI 主进程直接调用 `pytest.main()`。
3. **离线 `LLM_MODE=mock` 全绿**：所有单元测试、集成测试与黄金评测必须能在无外网、无真实 LLM Key 的 `LLM_MODE=mock` 模式下 100% 通过。
4. **Alembic 纯单轨前向迁移**：任何数据库 Schema 变更须新增前向 Alembic 迁移脚本，并验证在 SQLite 与 PostgreSQL 下的 `alembic upgrade head --sql` 离线输出无误（零 `VALUES (NULL`）。
5. **零删减/放宽既有测试**：新增能力或重构（尤其是绞杀者拆包）必须补齐专项单测，不得删除已有用例或弱化既有安全/功能断言。
6. **避免巨石单文件回归**：新增卫生规则请在 `src/api_pilot/services/hygiene/` 对应领域模块实现并显式注册至 `pipeline.py` 的 `HYGIENE_RULES`；新增 CLI 子命令请按领域归入 `src/api_pilot/cli/`。

## 3. 代码质量与唯一验收门禁

提交 Pull Request 前，必须在本地运行完整门禁并确认退出码为 `0`：

**Windows（PowerShell 5.1）**：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

**Linux / macOS**：
```bash
# 完整验收门禁（等价于 make verify，强制 LLM_MODE=mock）
bash scripts/verify.sh

# 本地快速迭代（跳过重型 E2E / 故障注入测试）
bash scripts/verify.sh --fast
```

如涉及前端核心交互流变更，建议额外运行 Playwright 黄金路径 E2E 冒烟：
```bash
(cd frontend && npx playwright test)
```

## 4. 分支与 Commit 规范

- 请从 `main` 拉取语义化特性分支（如 `feat/hygiene-rule-h20`、`fix/ssrf-ipv6-edge`）。
- Commit Message 采用 Conventional Commits 格式：
  - 首行：`type(scope): 简明描述`（`type` 取 `feat | fix | refactor | perf | test | docs | build | ci | chore`，不超过 50 字符，末尾不加句号）；
  - 正文：多模块变更空一行后以 `- ` 分点说明设计意图、契约变化或迁移影响。
- **绝不提交** `.env`、`.env.production`、真实 API Key、数据库文件（`*.db`）或过程态文件（`docs/PROGRESS.md`）。

## 5. Pull Request 自检清单

- [ ] `scripts/verify.ps1`（或等效 Linux 校验命令）全绿通过
- [ ] 变更覆盖对应的单元/集成测试，未删减或放宽既有断言
- [ ] 若调整架构设计、新增运行依赖或变更外部 API/Schema 契约，已同步更新 `docs/SPEC.md` 与 `docs/DECISIONS.md`
- [ ] 所有外部网络、文件上传、YAML/ZIP 解析与子进程调用均满足 [SECURITY.md](SECURITY.md) 安全边界
