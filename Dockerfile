# Stage 1: Build Vue 3 SPA frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Production Python 3.12 runtime (single-worker SQLite WAL)
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_NO_DEV=1 \
    UV_LINK_MODE=copy \
    APP_ENV=prod \
    DATABASE_URL=sqlite:////data/db/api_pilot.db \
    CASES_DIR=/data/cases \
    RUNS_DIR=/data/runs \
    BACKUPS_DIR=/data/backups \
    FRONTEND_DIST_DIR=/app/frontend/dist

WORKDIR /app

# Install uv and create non-root runtime user
RUN pip install --no-cache-dir uv && \
    groupadd --system apipilot && \
    useradd --system --gid apipilot --home-dir /app --shell /usr/sbin/nologin apipilot && \
    mkdir -p /data/db /data/cases /data/runs /data/backups && \
    chown -R apipilot:apipilot /app /data

COPY pyproject.toml uv.lock README.md ./
COPY src/ ./src/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN uv sync --frozen --no-dev && \
    chown -R apipilot:apipilot /app /data

USER apipilot

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3)" || exit 1

# Single worker is mandatory to preserve in-process run semaphore, subprocess handles & scheduler lock
CMD ["uv", "run", "--no-sync", "uvicorn", "api_pilot.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]