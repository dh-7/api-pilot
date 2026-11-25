# ApiPilot

AI 驱动的自动化接口测试生成、执行与诊断平台（后端 MVP）。

## 环境要求
- Windows / Linux
- Python 3.12+
- `uv` 包管理器

## 快速开始
```powershell
copy .env.example .env
uv sync
powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
```

启动后端 API 服务：
```powershell
uv run uvicorn api_pilot.main:app --reload
```
