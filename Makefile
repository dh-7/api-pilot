.PHONY: install dev-backend dev-frontend dev-target verify test-fast e2e build-dist migrate eval-mock

install:
	uv sync
	cd frontend && npm ci && npm run build
	uv run alembic upgrade head

dev-backend:
	uv run python -m uvicorn api_pilot.main:app --app-dir src --reload --port 8000

dev-frontend:
	cd frontend && npm run dev

dev-target:
	uv run python -m uvicorn target_app.main:app --app-dir src --port 8001

verify:
ifeq ($(OS),Windows_NT)
	powershell -ExecutionPolicy Bypass -File scripts/verify.ps1
else
	bash scripts/verify.sh
endif

test-fast:
ifeq ($(OS),Windows_NT)
	powershell -ExecutionPolicy Bypass -File scripts/verify.ps1 -Fast
else
	bash scripts/verify.sh --fast
endif

e2e:
	cd frontend && npm run build && npm run test:e2e

build-dist:
	uv build --no-sources

migrate:
	uv run alembic upgrade head

eval-mock:
	uv run api-pilot eval-llm --scenario all --llm-mode mock --domain-context-mode compare --min-score 0.95
