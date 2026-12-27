$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$env:LLM_MODE = "mock"

Write-Host "==> [1/4] Running ruff lint check..." -ForegroundColor Cyan
uv run ruff check src tests alembic
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [2/4] Running mypy type check..." -ForegroundColor Cyan
uv run mypy src alembic
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> [3/4] Running pytest suite..." -ForegroundColor Cyan
uv run pytest tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (Test-Path "frontend/node_modules") {
    Write-Host "==> [4/4] Running frontend lint, unit tests, typecheck and build..." -ForegroundColor Cyan
    Push-Location frontend
    try {
        npm run lint
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        npm run test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
} else {
    Write-Host "==> [4/4] Skipping frontend checks (frontend/node_modules not installed)." -ForegroundColor Yellow
}

Write-Host "==> All checks passed!" -ForegroundColor Green
