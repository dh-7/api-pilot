#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

export LLM_MODE="mock"
FAST_MODE=0
SKIP_FRONTEND=0

for arg in "$@"; do
  case "$arg" in
    --fast)
      FAST_MODE=1
      ;;
    --skip-frontend)
      SKIP_FRONTEND=1
      ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: bash scripts/verify.sh [--fast] [--skip-frontend]" >&2
      exit 2
      ;;
  esac
done

echo "==> [1/4] Running ruff lint check..."
uv run ruff check src tests alembic

echo "==> [2/4] Running mypy type check..."
uv run mypy src alembic

echo "==> [3/4] Running pytest suite..."
if [[ "$FAST_MODE" -eq 1 ]]; then
  uv run pytest tests -q -k "not (e2e or fault_injection or pg_redis or worker_and_streaming)"
else
  uv run pytest tests -v
fi

if [[ "$SKIP_FRONTEND" -eq 1 ]]; then
  echo "==> [4/4] Frontend checks skipped explicitly via --skip-frontend."
elif [[ -d "frontend/node_modules" ]]; then
  echo "==> [4/4] Running frontend lint, unit tests, typecheck and build..."
  (
    cd frontend
    npm run lint
    npm run test
    npm run build
  )
else
  echo "ERROR: frontend/node_modules not found. Install dependencies (cd frontend && npm ci) or pass --skip-frontend explicitly." >&2
  exit 1
fi

if [[ "$SKIP_FRONTEND" -eq 1 ]]; then
  echo "==> Backend checks passed (frontend skipped via --skip-frontend)."
else
  echo "==> All checks passed!"
fi
