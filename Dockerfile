# Stage 1: 构建 Vue 3 前端静态包
FROM node:20.18-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: 企业级 Python 3.12 通用镜像（同时支持 API 与独立 Worker 进程）
FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    UV_NO_DEV=1 \
    UV_LINK_MODE=copy \
    APP_ENV=prod \
    DATABASE_URL=sqlite:////data/db/api_pilot.db \
    CASES_DIR=/data/cases \
    RUNS_DIR=/data/runs \
    BACKUPS_DIR=/data/backups \
    FRONTEND_DIST_DIR=/app/frontend/dist

WORKDIR /app

# 安装 PostgreSQL 客户端工具（支持 pg_dump/pg_restore）、uv 并创建非 root 运行用户
RUN apt-get update && \
    apt-get install -y --no-install-recommends postgresql-client && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir "uv==0.11.19" && \
    groupadd --gid 1000 --system apipilot && \
    useradd --uid 1000 --gid 1000 --system --home-dir /app --shell /usr/sbin/nologin apipilot && \
    mkdir -p /data/db /data/cases /data/runs /data/backups && \
    chown -R apipilot:apipilot /app /data

COPY pyproject.toml uv.lock README.md alembic.ini ./
COPY alembic/ ./alembic/
COPY src/ ./src/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN uv sync --frozen --no-dev && \
    rm -rf /root/.cache /app/.cache && \
    chown -R apipilot:apipilot /app /data

USER apipilot

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3)" || exit 1

# 默认单容器回退命令；多实例部署请在 docker-compose / Kubernetes 中覆盖为多 worker API 与 api-pilot worker
CMD ["uvicorn", "api_pilot.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
