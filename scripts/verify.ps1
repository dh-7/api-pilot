param(
    [switch]$Fast,
    [switch]$SkipFrontend
)

$ErrorActionPreference = "Stop"
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
}
$env:LLM_MODE = "mock"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $RepoRoot
try {
    Write-Host "==> [1/4] Running ruff lint check..." -ForegroundColor Cyan
    uv run ruff check src tests alembic
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> [2/4] Running mypy type check..." -ForegroundColor Cyan
    uv run mypy src alembic
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> [3/4] Running pytest suite..." -ForegroundColor Cyan
    if ($Fast) {
        uv run pytest tests -q -k "not (e2e or fault_injection or pg_redis or worker_and_streaming)"
    } else {
        uv run pytest tests -v
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if ($SkipFrontend) {
        Write-Host "==> [4/4] Frontend checks skipped explicitly via -SkipFrontend." -ForegroundColor Yellow
    } elseif (Test-Path "frontend/node_modules") {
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
        Write-Host "ERROR: frontend/node_modules not found. Install dependencies (cd frontend && npm ci) or pass -SkipFrontend explicitly." -ForegroundColor Red
        exit 1
    }

    if ($SkipFrontend) {
        Write-Host "==> Backend checks passed (frontend skipped via -SkipFrontend)." -ForegroundColor Yellow
    } else {
        Write-Host "==> All checks passed!" -ForegroundColor Green
    }
} finally {
    Pop-Location
}
