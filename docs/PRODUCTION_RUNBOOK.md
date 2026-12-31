# ApiPilot 生产部署与运维手册（PRODUCTION_RUNBOOK）

> 适用范围：企业内网 Docker Compose 单机全栈 / Kubernetes 多副本集群（基线数据库版本 `V017`，应用版本 `1.1.0`）。
> 相关模板：[.env.production.example](../.env.production.example)、[docker-compose.yml](../docker-compose.yml)、[deploy/k8s/](../deploy/k8s/)、[deploy/Caddyfile.example](../deploy/Caddyfile.example)、[deploy/nginx.conf.example](../deploy/nginx.conf.example)。

---

## 一、生产拓扑与硬约束

```text
用户 / CI / Prometheus
        │ (HTTPS / 内网监控段)
   Caddy / Nginx / Ingress  ── 仅向内网开放 /metrics
        │
  apipilot-api (N 副本, 固定 --workers 1, 无状态)
        ├── PostgreSQL 16 (唯一事实源 SSOT + SKIP LOCKED 任务队列)
        ├── Redis 7 (Lua 限流 / 分布式锁 / Pub-Sub 取消广播 / 心跳)
        └── 独立 migrate Job (alembic upgrade head, 禁止多副本启动期抢跑 DDL)
  apipilot-worker (M 副本, api-pilot worker --concurrency 4 --enable-scheduler)
```

生产部署前必须遵守的 4 条硬约束：

1. **禁止 `prod + worker` 使用 SQLite**：当 `APP_ENV=prod` 且 `RUN_DISPATCH_MODE=worker` 时，启动阶段强制阻断 SQLite，必须使用 PostgreSQL 16。
2. **API 进程固定 `--workers 1`**：进程内 `metrics_registry` 为单进程口径，高并发请横向增加 API Pod/容器副本数并由 Prometheus 聚合，**不要**调大 uvicorn `--workers`。
3. **PostgreSQL 连接池容量规划**：
   - 计算公式：`最大连接需求 = (API 副本数 + Worker 副本数) × (DB_POOL_SIZE + DB_MAX_OVERFLOW)`。
   - 示例：参考 [configmap-secret.example.yaml](../deploy/k8s/configmap-secret.example.yaml)（`DB_POOL_SIZE=4`、`DB_MAX_OVERFLOW=4`），若 HPA 满载 8 API + 12 Worker = 20 Pod，则至少需要 `160` 个业务连接，PostgreSQL `max_connections` 建议 `>= 200`（预留运维与迁移连接）。
4. **Kubernetes 共享卷（RWX）取舍与防分裂保护**：
   - 多副本跨节点共享 `/data`（`cases/`、`runs/`、`backups/`）要求 StorageClass 支持 **`ReadWriteMany` (RWX)**（如 NFS / CephFS / EFS / Azure Files），此时保持 `BACKUP_STORAGE_SHARED=true`。
   - 若集群无 RWX 存储：设置 `YAML_MIRROR_ENABLED=false` 与 **`BACKUP_STORAGE_SHARED=false`**（API 层 `/api/v1/admin/backups*` 将显式返回 `503` 避免跨 Pod 静默 404 状态分裂；每台 Worker 每 30 分钟独立清理本机 `/data/runs` 孤儿目录），将 API/Worker 的共享卷改为带 `sizeLimit` 的 `emptyDir`，并部署独立备份 CronJob [backup-cronjob.example.yaml](../deploy/k8s/backup-cronjob.example.yaml)（基于专用 RWO PVC 运行 `api-pilot backup`）。
5. **PostgreSQL 连接池超时防护**：
   - 默认对业务连接注入 `DB_POOL_TIMEOUT_SECONDS=30`、`DB_CONNECT_TIMEOUT_SECONDS=10`、`DB_STATEMENT_TIMEOUT_MS=30000`、`DB_IDLE_IN_TRANSACTION_TIMEOUT_MS=60000` 与 TCP Keepalive，防止慢查询或网络黑洞拖垮连接池；Alembic 迁移、逻辑快照备份与全量恢复已自动豁免语句超时。

---

## 二、生产配置与安全前置清单

### 1. `APP_ENV=prod` 启动安全基线（硬阻断 + 启动期告警）

#### 1.1 硬阻断（Fail-Fast 拒绝启动）
以下任一项不满足时，`validate_production_baseline()` 会抛出 `RuntimeError` 直接阻断进程启动：

| 环境变量 | 生产要求 | 生成 / 配置建议 |
|---|---|---|
| `AUTH_ENABLED` | 必须为 `true` | 禁止生产关闭鉴权 |
| `APIPILOT_SECRET_KEY` | 独立高熵随机串（`>= 32` 位，禁止默认/占位符 `CHANGE_ME*`） | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `APIPILOT_ENCRYPTION_KEY` | 必须非空、`>= 32` 位且与 `APIPILOT_SECRET_KEY` 不同（禁默认/占位符） | `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `INITIAL_ADMIN_PASSWORD` | 库内尚无活跃超管时，强口令（`>= 8` 位且含字母与数字，禁默认/占位符） | 使用默认密码或管理员重置时强制触发 `must_change_password` 改密；自定义强口令初始化时为 `false` |
| `METRICS_AUTH_TOKEN` | **非空时**须 `>= 16` 位且禁止 `CHANGE_ME*` 占位符；留空时允许启动（见 1.2 回退策略） | 建议配置随机 Bearer 令牌供 Prometheus 抓取 `/metrics` |
| `WEBHOOK_SECRET` | **建议留空**；若启用（非空）须 `>= 32` 位且禁占位符 | 全局共享密钥会跳过单项目 RBAC，生产优先签发项目级 CI `ApiToken` |
| `CORS_ALLOWED_ORIGINS` | 禁止包含 `*` 通配符；留空时允许启动且不注册 CORS 中间件（仅同源访问）；如需跨域，生产强烈建议显式配置 HTTPS 源 | 例：`https://apipilot.example.com` |
| `DATABASE_URL` | 禁止包含未替换的 `CHANGE_ME` 占位符 | 真实 PG16 认证连接串 |
| `REDIS_URL` | 禁止包含未替换的 `CHANGE_ME` 占位符；`RUN_DISPATCH_MODE=worker` 时必须非空 | 指向高可用 Redis 7 实例 |
| `RUN_DISPATCH_MODE=worker` + `DATABASE_URL` | 必须使用 PostgreSQL 16，禁止 SQLite | `RUN_DISPATCH_MODE=worker` 时不可用 SQLite 启动 |
| `OIDC_ENABLED=true` | `OIDC_CLIENT_ID` 非空且非占位符；`OIDC_DISCOVERY_URL` / `OIDC_REDIRECT_URI` 必须为 `https://` 且非占位符；`OIDC_CLIENT_SECRET` 非空时禁占位符 | 接入企业 OIDC IdP |
| `MOCK_GATEWAY_ALLOW_ANONYMOUS` | 必须为 `false`（生产硬阻断） | 禁止匿名访问 Mock 网关 |
| `LLM_MODE=openai_compatible` + `LLM_API_KEY` | 禁止 `CHANGE_ME*` 或模板 `sk-*` 占位符；留空允许启动（见 1.2 告警） | 可通过 Web UI 加密 `llm_configs` 管理模型密钥 |

#### 1.2 启动期安全告警（WARNING，仍允许启动）与回退策略
以下场景不会阻断启动，但会记录 `WARNING` 日志，生产部署须监控并遵循推荐配置：

- **`METRICS_AUTH_TOKEN` 留空**：允许进程启动；此时 `/metrics` 仍强制要求 `Authorization: Bearer <token>` 鉴权并回退为仅 `is_superadmin` 超级管理员 JWT 可访问（API Token 永不授予 `superadmin` 权限，持 API Token 访问 `/metrics` 将返回 403；不存在匿名暴露）。生产仍建议配置 `>= 16` 位随机令牌供 Prometheus 抓取。
- **`AUTO_MIGRATE_ON_STARTUP=true`（`RUN_DISPATCH_MODE=worker`）**：仅记录 `WARNING`，但启动流程仍会执行数据库迁移；多副本部署务必设为 `false`，由独立 `migrate` 服务 / K8s Job 串行执行 DDL。
- **`ALLOW_PRIVATE_NETWORK_URLS=true`**：记录 `WARNING`（允许启动但削弱默认 SSRF 边界）。生产强建议保持 `false`，仅通过精确 `ALLOWED_TARGET_HOSTS` 白名单放行内网靶机；云元数据等硬拦截地址不受该开关影响。
- **`RUN_DISPATCH_MODE=embedded` 且使用 SQLite 或未配置 `REDIS_URL`**：记录拓扑 `WARNING`，仅适用于单副本部署。
- **`WEBHOOK_SECRET` 配置为非空合法值**：记录安全 `WARNING`（全局共享密钥会绕过单项目 RBAC），建议留空并改用项目级 CI `ApiToken`。
- **`LLM_MODE=openai_compatible` 且 `LLM_API_KEY` 留空**：记录安全提示 `WARNING`，表示仅依赖数据库加密 `llm_configs` 提供模型密钥。

### 2. 内网靶机白名单与代理 Fake-IP 避坑
- **测试内网服务**：保持 `ALLOW_PRIVATE_NETWORK_URLS=false`，通过 `ALLOWED_TARGET_HOSTS` 逗号分隔精确放行目标域名、IP 或 CIDR（云元数据地址 `169.254.169.254` / `100.100.100.200` / `fd00:ec2::254` 始终硬拦截）。
- **透明代理（Fake-IP）避坑**：若宿主机启用了 Clash/TUN 等透明代理将云端 LLM 域名解析到 `198.18.0.0/15`，会被 SSRF 防护拦截为非全局 IP。请在生产服务器直连出网，或为 LLM 域名配置真实 DNS 解析，切勿为此全局放开 `ALLOW_PRIVATE_NETWORK_URLS=true`。
- **反向代理可信 IP**：部署在 Caddy / Nginx / Ingress 后端时，务必将反代容器或网段加入 `TRUSTED_PROXY_IPS`，否则登录限流与审计 IP 无法正确识别真实来源。TLS 配置示例见 [Caddyfile.example](../deploy/Caddyfile.example) 与 [nginx.conf.example](../deploy/nginx.conf.example)。
- **IM 通知跳转链接（可选）**：若需通知卡片自带可点击报告链接，配置 `PUBLIC_BASE_URL=https://apipilot.example.com`（仅接受合法 `http(s)` 基址）；留空则省略按钮。

---

## 三、标准部署步骤

### 方案 A：Docker Compose 企业单机全栈

```bash
# 1. 复制并完整填写真实配置（替换全部占位符）
cp .env.production.example .env.production
chmod 600 .env.production

# 2. 构建镜像并按依赖健康顺序启动（--env-file 确保宿主机端口/镜像变量插值与容器内配置一致）
docker compose --env-file .env.production up -d --build

# 3. 核验服务状态与就绪探针
docker compose --env-file .env.production ps
curl -fsS http://127.0.0.1:8000/health/ready
docker compose --env-file .env.production exec worker api-pilot worker-health --max-age-seconds 60
```

前置 Caddy / Nginx 将 HTTPS 流量反代至 `127.0.0.1:8000`（默认绑定回环地址，防止绕过 TLS 裸暴露），并限制公网访问 `/metrics`。首次登录管理员账号后立即修改默认密码。

### 方案 B：Kubernetes 多副本集群

上线前先核对 `deploy/k8s/*.yaml` 中的镜像地址 `ghcr.io/dh-7/api-pilot:1.1.0`（或替换为企业私有镜像仓库固定版本 Tag），并通过 KMS / ExternalSecrets 注入 `apipilot-secrets`。严格按以下顺序应用：

```bash
# 1. 命名空间与共享 PVC（无 RWX 存储时请先按第 1 节调整 YAML）
kubectl apply -f deploy/k8s/namespace-pvc.example.yaml
kubectl apply -f deploy/k8s/serviceaccount.yaml
kubectl apply -f deploy/k8s/configmap-secret.example.yaml

# 2. 独立执行数据库迁移 Job 并等待 Complete（禁止跳过）
kubectl apply -f deploy/k8s/migrate-job.yaml
kubectl wait --for=condition=complete job/apipilot-db-migrate -n apipilot --timeout=300s

# 3. 启动无状态 API 与独立 Worker，并应用高可用/网络隔离/监控清单
kubectl apply -f deploy/k8s/api-deployment.yaml
kubectl apply -f deploy/k8s/worker-deployment.yaml
kubectl apply -f deploy/k8s/pdb.yaml
kubectl apply -f deploy/k8s/hpa.yaml
kubectl apply -f deploy/k8s/networkpolicy.yaml
kubectl apply -f deploy/k8s/ingress.yaml
kubectl apply -f deploy/k8s/servicemonitor.example.yaml

# 4. 验收 rollout 与探针
kubectl rollout status deployment/apipilot-api -n apipilot
kubectl rollout status deployment/apipilot-worker -n apipilot
```

> **版本升级规范**：每次升级先删除旧 `Job/apipilot-db-migrate`（或改用带版本后缀的 Job 名），先跑完新镜像 `migrate-job` 且状态为 `Complete`，再滚动更新 `api` 与 `worker` Deployment。

---

## 四、日常运维与应急 SOP

### 1. 数据库迁移检查与执行

```bash
# 查看当前版本与待执行迁移（纯只读）
api-pilot migrate --status

# 升级前离线预审 SQL（PostgreSQL / SQLite 均支持，无需连库）
alembic upgrade head --sql

# 执行升级（默认在升级前自动执行在线热备份；确认已有外部快照可加 --no-backup）
api-pilot migrate
# 或在 Docker Compose / K8s 中直接执行：
alembic upgrade head
```

### 2. 静态加密主密钥轮转（`rotate-key`）

用于定期轮转或怀疑 `APIPILOT_ENCRYPTION_KEY` 泄露时，单事务重加密 `llm_configs` 与 `environments` 中所有密文。**避免将明文密钥直接写在命令行历史中**：

```bash
# Linux / Bash：先从 stdin 安全读入旧/新密钥并关闭当前 shell 历史回显
read -r -s -p "Old encryption key: " OLD_KEY && echo
read -r -s -p "New encryption key: " NEW_KEY && echo

# 1. 先停 Worker 避免并发写密文，执行单事务重加密
api-pilot rotate-key --old-key "$OLD_KEY" --new-key "$NEW_KEY"
unset OLD_KEY NEW_KEY

# 2. 更新 Secret/环境变量中的 APIPILOT_ENCRYPTION_KEY，滚动重启 API 与 Worker
# 3. 核验：调用一次 LLM 配置列表/连通性测试与环境 test-auth，确认解密正常
```

### 3. 备份、校验与灾备恢复

- **日常备份**：配置 `AUTO_BACKUP_CRON="0 3 * * *"` 与 `BACKUP_KEEP_COUNT=10` 自动由 Worker（持分布式锁）执行；也可由超管调用 `POST /api/v1/admin/backups` 手动触发并经 `GET /api/v1/admin/backups/{filename}` 下载归档（含数据库快照/`logical_snapshot.json` 与 `cases/`）。
- **过期清理**：配置 `AUTO_RETENTION_CRON="30 3 * * *"`、`RETENTION_MAX_DAYS=30`、`RETENTION_MAX_RUNS_PER_SUITE=200`、`AUDIT_RETENTION_DAYS=180`、`LLM_USAGE_RETENTION_DAYS=90`。
- **演练与恢复步骤**（建议每季度至少演练一次）：

```bash
# 1. 只读校验归档完整性与 SHA-256（不写入磁盘/数据库）
api-pilot restore-backup /data/backups/<archive>.tar.gz --dry-run

# 2. 停写 API 与 Worker 后执行正式恢复（会自动生成 .pre-restore 回滚点）
api-pilot restore-backup /data/backups/<archive>.tar.gz \
  --database-url "$DATABASE_URL" \
  --cases-dir /data/cases

# 3. 核验迁移状态并重启 API / Worker
api-pilot migrate --status
```

Docker Compose 全栈停写与事务性恢复示例（**注意**：`migrate` 服务未挂载 `/data/backups` 与 `/data/cases` 卷，恢复必须使用挂载了这两个卷的 `worker` 一次性容器）：

```bash
# 1. 只读校验归档完整性与 SHA-256（不写入磁盘/数据库）
docker compose --env-file .env.production exec -T worker \
  api-pilot restore-backup /data/backups/<archive>.tar.gz --dry-run

# 2. 停写 API 与 Worker
docker compose --env-file .env.production stop api worker

# 3. 使用挂载了备份与用例卷的 worker 一次性容器执行事务性恢复
docker compose --env-file .env.production run --rm --no-deps worker \
  api-pilot restore-backup /data/backups/<archive>.tar.gz --cases-dir /data/cases

# 4. 重启服务并核验就绪状态
docker compose --env-file .env.production start api worker
```

> PostgreSQL 大库建议同步启用托管实例 PITR / 定时 `pg_dump` 异地备份；跨方言逻辑快照适合小中型迁移与灾备校验。`pg_dump`/`pg_restore` 已默认携带 `--no-comments`（兼容非 superuser 托管库）且恢复启用 `--single-transaction --exit-on-error`。Alembic 迁移为严格前向不可假降级策略（`downgrade()` 显式抛出 `NotImplementedError`），数据库回退必须通过备份恢复执行。
>
> **K8s 优雅停机预算**：Worker 配置 `GRACEFUL_SHUTDOWN_TIMEOUT_SECONDS=45`（`terminationGracePeriodSeconds: 60` 预留 15s 收尾缓冲）；排干期间心跳协程保持存活，防止 `livenessProbe`（60s）误判触发强杀。

### 4. 可观测性、探针与告警基线

| 端点 / 命令 | 用途 | 鉴权要求 |
|---|---|---|
| `GET /health` | 存活探针（Liveness，无外部依赖） | 匿名 |
| `GET /health/ready` | 就绪探针（校验 DB 迁移状态与 Redis；prod 自动脱敏报错路径） | 匿名（建议内网） |
| `GET /metrics?scope=process` | 纯进程指标（零 DB/Redis 依赖） | `METRICS_AUTH_TOKEN` 或超管 |
| `GET /metrics?scope=cluster` | 集群聚合指标（排队数/运行数/在线 Worker/草稿数） | `METRICS_AUTH_TOKEN` 或超管 |
| `GET /metrics?scope=all` | 全量指标（默认） | `METRICS_AUTH_TOKEN` 或超管 |
| `api-pilot worker-health --max-age-seconds 60` | Worker 心跳文件、DB 与 Redis 健康探针 | 容器本地 `exec` |

Grafana 看板模板见 [grafana-dashboard-apipilot.json](../deploy/monitoring/grafana-dashboard-apipilot.json)。建议至少配置以下告警：
- `apipilot_online_workers < 1` 持续 2 分钟（执行与定时任务停摆，P0）
- `apipilot_queued_runs > 20` 持续 10 分钟（Worker 吞吐不足或租约堆积，P1）
- `/health/ready` 连续返回 `503`（DB 或 Redis 异常，P0）
- 5xx 比例 `> 2%` 或 LLM 断路器触发 `503` 持续 5 分钟（P1）

### 5. 黄金质量门禁与预发长稳压测签收（`eval-llm` + `soak_test.py`）

版本升级或更换底层 LLM 模型后，执行双版本差分基准评测（覆盖 `ecommerce` / `ticketing` / `rbac`，开启领域上下文消融对比）：

```bash
api-pilot eval-llm --scenario all --llm-mode openai_compatible \
  --domain-context-mode compare --min-score 0.80 \
  --report-out reports/eval_report.json \
  --report-md reports/eval_report.md
```

在预发 PG16 + Redis7 + API + Worker 环境执行 4 小时以上长稳压测（`scripts/soak_test.py`），采集 P50/P95/P99、错误率、`/health/ready` 与 `/metrics` 水位并留档：

```bash
uv run python scripts/soak_test.py \
  --base-url https://apipilot.example.com \
  --api-token "$APIPILOT_API_TOKEN" \
  --project-id 1 --suite-id 1 --env-id 1 \
  --metrics-token "$METRICS_AUTH_TOKEN" \
  --duration-seconds 14400 --concurrency 16 \
  --report-out reports/v110_soak_report.md
```

独立备份与恢复演练命令：
```bash
api-pilot backup --backups-dir /data/backups
api-pilot restore-backup /data/backups/apipilot-backup-*.tar.gz --dry-run
```

也可在 GitHub Actions 中手动触发 `ApiPilot Real LLM Golden Evaluation` 工作流并选择目标 `scenario`：
- 触发前请在仓库 `Settings → Secrets and variables → Actions` 配置 Secret `LLM_API_KEY`，以及 Variables `LLM_PROVIDER`、`LLM_BASE_URL`、`LLM_MODEL`；
- 手动触发时建议勾选 `require_real_llm=true`（缺少 Secret 时立即失败，避免静默回退至 `mock` 模式误判评测结论）。

---

## 五、高频故障排查速查表

| 症状 / 报错 | 常见根因 | 处置步骤 |
|---|---|---|
| 容器启动即退出，日志报生产基线校验失败 | `APP_ENV=prod` 下存在默认密钥、占位符密码、`AUTH_ENABLED=false` 或 `prod+worker` 误用 SQLite | 逐项对照第 2.1 节补齐真实高熵配置与 PostgreSQL 链接 |
| `Outbound URL rejected` / `non-global/private IP` | 目标为内网域名/IP 未加白名单，或宿主机透明代理 Fake-IP（`198.18.0.0/15`） | 内网靶机加入 `ALLOWED_TARGET_HOSTS`；云端 LLM 检查 DNS 直连解析 |
| 接口返回 `403` 且提示须修改密码 | 账号仍处于 `must_change_password=true` 初始状态 | 调用 `/api/v1/auth/change-password` 完成改密（自动签发新 JWT 并吊销旧会话） |
| AI 生成 / 登录返回 `429` | 触发滑动窗口限流或 `LLM_DAILY_TOKEN_QUOTA` 每日配额上限 | 检查项目 `/llm-usage` 账单与 `RATE_LIMIT_*` 配置；必要时按项目调高配额 |
| AI 调用快速返回 `503` | 上游 LLM 连续失败触发断路器（默认阈值 5，冷却 30s），或配额锁抢占失败 | 核查上游 API 状态、网络与 `llm_configs` 连通性；冷却期满后自动半开探测恢复 |
| 批次长期停在 `running` 或终态为 `interrupted` | Worker 崩溃/OOM 导致租约（默认 45s）过期被收割，或优雅停机中断 | 查 Worker 日志与内存上限；在前端/API 调用 `POST /api/v1/runs/{rid}/rerun-incomplete` 增量续跑 |
| 飞书/钉钉/企微通知失败 | SSRF 拦截、Webhook 业务错误码非 0，或钉钉开启关键词校验未含 `ApiPilot` | 在「质量运维」调用 `test-notify`（`10 次/分`）查看返回渠道与 `provider_code` |
| `/metrics` 返回 `401` 或 `403` | 未带 `Authorization: Bearer <METRICS_AUTH_TOKEN>` 或被反代公网规则拦截 | 检查 Prometheus scrape 配置与 `Caddyfile`/`nginx.conf` 白名单 |

---

## 六、上线前 Go-Live 签收检查表

- [ ] 远端 CI 全部 6 个 Job 绿灯，且镜像已完成 Trivy `CRITICAL/HIGH` 扫描通过。
- [ ] 已替换 `.env.production` 或 K8s Secret 中的全部占位密钥，且 `APIPILOT_SECRET_KEY` 与 `APIPILOT_ENCRYPTION_KEY` 相互独立。
- [ ] 已完成 PostgreSQL 16 + Redis 7 部署、`alembic upgrade head` 迁移就绪且 `AUTO_MIGRATE_ON_STARTUP=false`。
- [ ] 已配置 `ALLOWED_TARGET_HOSTS` 与 `TRUSTED_PROXY_IPS`，并验证 `GET /docs` 返回 `404`、`GET /metrics` 无令牌返回 `401`。
- [ ] 已完成首次管理员登录改密，并验证 `api-pilot worker-health --max-age-seconds 60` 返回退出码 `0`。
- [ ] 已开启 `AUTO_BACKUP_CRON` 与 `AUTO_RETENTION_CRON`，并实测一次 `restore-backup --dry-run` 校验通过。
- [ ] 已导入 Grafana 看板并配置 `online_workers < 1`、`queued_runs` 与 `/health/ready` 告警。
- [ ] 已用目标 LLM 跑过 `api-pilot eval-llm --scenario all` 确认达标，且团队明确坚持 AI 用例 `draft` 人工审核门禁。
- [ ] 已完成飞书/钉钉/企微 `test-notify` 实发验证与 `PUBLIC_BASE_URL` 报告链接跳转验证。
- [ ] 已记录回滚镜像版本 Tag、数据库备份归档路径及值班应急联系人。
