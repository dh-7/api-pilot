$ErrorActionPreference = "Stop"

Write-Host "==> [1/3] Running ruff lint check..." -ForegroundColor Cyan
uv run ruff check src tests
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [2/3] Running mypy type check..." -ForegroundColor Cyan
uv run mypy src
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [3/3] Running pytest suite..." -ForegroundColor Cyan
uv run pytest tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> All checks passed!" -ForegroundColor Green
