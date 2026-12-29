## Summary / 变更摘要

<!-- 简述本次 PR 解决的问题、核心设计意图与影响范围 -->

## Related Issue / 关联 Issue

- Fixes #

## Change Type / 变更类型

- [ ] Bug fix (`fix`)
- [ ] New feature (`feat`)
- [ ] Refactor / Performance (`refactor` / `perf`)
- [ ] Documentation / CI / Build (`docs` / `ci` / `build`)

## Verification / 验证记录

- [ ] Ran `scripts/verify.ps1` (Windows) or `bash scripts/verify.sh` (Linux/macOS) with exit code `0`
- [ ] Added/updated unit or integration tests without removing or weakening existing assertions
- [ ] If DB schema changed: verified forward-only Alembic migration offline SQL on both SQLite and PostgreSQL (`-x dialect=sqlite` and `-x dialect=postgresql`)
- [ ] If API/Schema/Dependency changed: synced `docs/SPEC.md` and `docs/DECISIONS.md`

## Security & Architecture Guardrails / 安全与架构红线自检

- [ ] Zero `eval()` / `exec()` on model output or untrusted input
- [ ] All test execution remains isolated in subprocesses (`test_executor.py`)
- [ ] All tests pass fully offline under `LLM_MODE=mock`
- [ ] No hardcoded secrets, `.env` files, or local absolute paths committed
