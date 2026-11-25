# PROGRESS.md — 项目进度与跨会话接力状态

## 当前状态
- **Current Phase**: MVP Phase 1（纯后端 0 → 1 引擎构建）
- **Last Completed**: `T00` 项目骨架与验收链路初始化
- **Next Task**: `T01` 数据库引擎、8 张核心 ORM 模型及项目/环境/LLM 配置 API
- **Blocked**: 无

## 已完成里程碑记录
- **[T00]**：建立 `AGENTS.md`、`docs/`、`scripts/verify.ps1`、`.env.example`、`pyproject.toml`、`src/api_pilot/main.py` 与 `tests/test_smoke.py`，本地 `uv` 环境验收通过。

## 跨会话接力说明（给下一个 Codex 会话）
1. 开工前先读取 `AGENTS.md` 与 `docs/SPEC.md`。
2. 严格按 `docs/TASKS.md` 中第一个未勾选任务（当前为 `T01`）推进。
3. 完成后执行 `powershell -ExecutionPolicy Bypass -File scripts/verify.ps1` 验证通过再提交进度更新。
