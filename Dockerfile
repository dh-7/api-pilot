# Stage 1: 构建 Vue 3 前端静态包（产物架构无关，使用原生构建平台避免 arm64 QEMU 模拟超时或 OOM）
FROM --platform=$BUILDPLATFORM node:20.18-alpine AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json frontend/package-lock.json* ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: 构建纯净 Python 虚拟环境（构建完成后不带入 uv 及构建缓存）
FROM python:3.15-slim-bookworm AS backend-builder
ARG INSTALL_GRPC=false
ENV UV_NO_DEV=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_CACHE_DIR=/tmp/uv-cache
WORKDIR /app
RUN pip install --no-cache-dir "uv==0.13.4"
COPY pyproject.toml uv.lock README.md README_EN.md LICENSE alembic.ini ./
COPY alembic/ ./alembic/
COPY src/ ./src/
RUN if [ "$INSTALL_GRPC" = "true" ]; then \
      uv sync --frozen --no-dev --extra grpc; \
    else \
      uv sync --frozen --no-dev; \
    fi

# Stage 3: 企业级 Python 3.12 通用运行镜像（同时支持 API 与独立 Worker 进程）
FROM python:3.15-slim-bookworm AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH" \
    HOME=/tmp \
    XDG_CACHE_HOME=/tmp/.cache \
    APP_ENV=prod \
    DATABASE_URL=sqlite:////data/db/api_pilot.db \
    CASES_DIR=/data/cases \
    RUNS_DIR=/data/runs \
    BACKUPS_DIR=/data/backups \
    FRONTEND_DIST_DIR=/app/frontend/dist

WORKDIR /app

# 升级 Debian Bookworm 安全补丁、安装匹配 PostgreSQL 16 的官方客户端工具（pg_dump/pg_restore 16）并创建非 root 运行用户
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl gnupg && \
    install -d /usr/share/postgresql-common/pgdg && \
    curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc && \
    echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main" > /etc/apt/sources.list.d/pgdg.list && \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client-16 && \
    apt-get purge -y --auto-remove curl gnupg && \
    apt-get autoremove -y && \
    rm -rf /var/lib/apt/lists/* /root/.cache /tmp/.cache && \
    groupadd --gid 1000 --system apipilot && \
    useradd --uid 1000 --gid 1000 --system --home-dir /app --shell /usr/sbin/nologin apipilot && \
    mkdir -p /data/db /data/cases /data/runs /data/backups && \
    chown -R apipilot:apipilot /app /data

COPY --from=backend-builder --chown=apipilot:apipilot /app/.venv /app/.venv
COPY --chown=apipilot:apipilot pyproject.toml README.md README_EN.md alembic.ini ./
COPY --chown=apipilot:apipilot alembic/ ./alembic/
COPY --chown=apipilot:apipilot src/ ./src/
COPY --from=frontend-builder --chown=apipilot:apipilot /app/frontend/dist ./frontend/dist

USER apipilot

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready', timeout=3)" || exit 1

# 默认单容器回退命令；多实例部署请在 docker-compose / Kubernetes 中覆盖为多 worker API 与 api-pilot worker
CMD ["uvicorn", "api_pilot.main:app", "--app-dir", "src", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
