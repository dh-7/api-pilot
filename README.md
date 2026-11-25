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
uv run python -m uvicorn api_pilot.main:app --app-dir src --reload
```

启动内置电商靶场服务（可选，另开终端）：
```powershell
uv run python -m uvicorn target_app.main:app --app-dir src --port 8001
```
