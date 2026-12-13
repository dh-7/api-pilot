# AGENTS.md — ApiPilot 自治开发与工程规范

> 本文件是给编程 Agent（如 Codex）的最高优先级静态规则。开工前必须先读取 `docs/SPEC.md`、`docs/TASKS.md` 与 `docs/PROGRESS.md`。

## 1. 环境与技术栈铁律
- **操作系统 / 包管理**：Windows + `uv` + Python 3.12（所有 Python 命令必须通过 `uv run ...` 执行）。
- **核心框架**：FastAPI + Pydantic v2 + SQLAlchemy 2.0 + Alembic + PostgreSQL 16 / SQLite 3 + Redis 7 + Pytest + `httpx` + `openai` SDK。
- **质量工具**：`ruff`（Lint）、`mypy`（类型检查）、`pytest`（单测与集成冒烟）。
- **安全与执行边界**：
  - 严禁使用 `exec()` 或 `eval()` 运行大模型生成的内容。
  - 所有用例执行必须通过子进程隔离运行 `pytest`（`src/api_pilot/engine/test_executor.py`），禁止在 FastAPI 主进程内直接调用 `pytest.main()`。
  - `LLM_MODE=mock` 下必须能完全离线通过全部测试与 `verify.ps1`。
  - 所有 LLM 调用必须支持动态传入或读取数据库中的云端 API 配置（兼容 DeepSeek 等 OpenAI 协议服务），并回退到 `.env` 默认值。

## 2. 决策分级（L1 - L3）
- **L1（Agent 自主执行）**：
  - 按 `docs/TASKS.md` 顺序实现当前任务代码、编写/补全测试。
  - 修复 `ruff`、`mypy`、`pytest` 报错。
  - 更新 `docs/PROGRESS.md` 的任务状态与变更摘要。
- **L2（需在 `docs/DECISIONS.md` 补充 ADR 后执行）**：
  - 新增第三方 Python 依赖到 `pyproject.toml`。
  - 调整内部 Service 层函数签名或模块拆分。
- **L3（必须暂停并向人类确认）**：
  - 修改 `docs/SPEC.md` 中的标准化用例 JSON Schema 或核心数据库表结构（未经 Alembic 迁移审批）。
  - 删除已有测试用例或放宽断言条件。
  - 引入前端重构型框架或未纳入规划的新基础设施组件。

## 3. 熔断条件（Circuit Breaker）
- **连续失败熔断**：针对同一问题或同一项验证报错，连续修改 **3 次** 仍未通过 `scripts/verify.ps1`，**立即停止修改代码**。
- **熔断动作**：将失败命令、完整报错日志、已尝试过的修复思路写入 `docs/PROGRESS.md` 的 `Blocked` 区块，然后向人类汇报请求决策。

## 4. 唯一验收入口
每次完成一个原子任务或修改代码后，**必须**运行一键验收脚本并确认全部通过：
```powershell
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```
只有当 `verify.ps1` 返回退出码 `0` 时，才允许在 `docs/TASKS.md` 与 `docs/PROGRESS.md` 中将对应任务标记为 `[x]` 完成。
