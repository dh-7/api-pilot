# 安全政策（Security Policy）

> **English Summary**: Security fixes are actively maintained on the **`1.1.x`** release line (Alembic `V017`). Never open public issues for security vulnerabilities — report privately via **GitHub Security Advisories** (`Security → Advisories → Report a vulnerability`). Initial triage within 48 hours; critical/high fixes targeted within 7–14 days.

## 1. 支持版本（Supported Versions）

仅对当前维护的主版本线提供安全修复更新：

| 版本线 | 支持状态 | 说明 |
| --- | --- | --- |
| `1.1.x` | 支持中 | 当前生产主线（Alembic `V017`），优先提供安全补丁 |
| `1.0.x` | 仅紧急安全回溯 | 上一代企业级基线（Alembic `V014`），建议平滑升级至 `1.1.x` |
| `0.8.x` | 已停止维护 | 历史单机基线，请升级至 `1.1.x` |

## 2. 负责任漏洞披露流程（Reporting a Vulnerability）

如果您在 ApiPilot 中发现安全漏洞，请**切勿**直接在公开 Issue 或公开 Pull Request 中披露复现细节，以保护生产部署用户的安全。

请通过以下方式私密上报：
1. **GitHub Security Advisories（唯一官方私密通道）**：在仓库 **Security → Advisories → Report a vulnerability** 页面提交私密报告（支持加密协作讨论、临时私有补丁分支与 CVE 申请）；
2. 请在私密报告中尽可能提供：
   - 受影响版本号与部署形态（Docker Compose / Kubernetes / 单机）；
   - 最小可复现步骤或 PoC（无需包含真实生产密钥）；
   - 潜在安全影响评估与建议修复思路（如有）。

### 响应与处理 SLA
- **确认受理**：48 小时内确认收到报告并分配跟踪编号；
- **影响评估**：5 个工作日内完成根因核实与 CVSS/风险定级；
- **补丁发布**：高危/严重漏洞优先在 7~14 天内发布修复版本并同步致谢（除非上报者要求匿名）。

## 3. ApiPilot 核心安全边界设计

ApiPilot 在架构层面强制贯彻以下纵深防御不变量，任何贡献或部署配置均不应削弱这些边界：

1. **零 `eval()` / `exec()` 原则**：所有 AI 生成的测试用例均为声明式 JSON/YAML 中间协议（`TestCaseSpec`），经 Pydantic v2 强校验后由受控引擎解释执行；内置动态函数（含 `$calc` 四则表达式与国密/非对称加密函数）全部采用白名单注册表与纯 AST 求值，绝不执行模型生成的任意 Python 代码。
2. **子进程与只读容器沙箱隔离**：所有正式套件执行、单用例调试、环境鉴权自检与 AI 自愈回放验证均运行在独立隔离子进程内（`-B` 无字节码、`stdin` 内存注入敏感参数、最小白名单环境变量、剥离代理环境变量、POSIX `RLIMIT_CPU`/`RLIMIT_AS`/`RLIMIT_NOFILE` 软上限），并支持只读根文件系统（`--read-only`）运行。
3. **全链路 SSRF 防护与建连期 IP Pinning**：默认开启 `ALLOW_PRIVATE_NETWORK_URLS=false`、禁用环境变量代理（`trust_env=False`）；**云元数据地址（`169.254.0.0/16`、`100.100.100.200/32`、`fd00:ec2::254/128`）、CGNAT（`100.64.0.0/10`）、链路本地、未指定与组播地址永久硬拦截（不可豁免）；私网、回环与 IPv6 嵌入私网/回环地址默认拦截，仅可经 `ALLOW_PRIVATE_NETWORK_URLS` 或精确 `ALLOWED_TARGET_HOSTS`（回环仅支持显式 IP/CIDR 或 `localhost`）显式放行**，并在 `httpcore` 建连期实施 IP Pinning 阻断 DNS Rebinding 与跨源重定向认证头泄露。
4. **静态加密与全链路脱敏**：数据库中的 `llm_configs.api_key` 与 `environments.secret_vars` 强制使用 AES-256-GCM（`enc:v2:`）独立主密钥加密落库，支持 `api-pilot rotate-key` 单事务轮转；执行快照、断言失败详情、调试提取预览、外部 LLM 诊断上下文及 YAML/Pytest 导出均默认启用敏感值与 DSN 脱敏。
5. **只读数据校验边界（`data_checks`）**：PostgreSQL 连接级强制 `default_transaction_read_only=on`、`standard_conforming_strings=on`、`conn.read_only=True`、Extended Query 与词法防嵌套注释/`E'...'` 绕过；SQLite 强制根目录隔离、`set_authorizer` 只读钩子与进度超时中断；Redis 仅放行 9 条只读命令；且全面禁止指向平台自身数据库或 Redis 实例。
6. **认证、RBAC 与生产 Fail-Fast 门禁**：支持本地 JWT（`token_version` 即时吊销、三层登录限流、哑哈希防枚举）与企业 OIDC/OAuth2 + PKCE 单点登录；项目级 RBAC（`admin`/`maintainer`/`viewer`）与项目 API Token 联动回收；高危破坏性写操作审批强拦 HTTP `409`；`APP_ENV=prod` 下弱密钥、占位密码、关闭鉴权、通配符 CORS 或不安全 Worker 配置均在启动期 Fail-Fast 阻断。
7. **防 DoS 与协议边界保护**：所有 YAML 读取统一走有界解析器防锚点炸弹/深层递归；ZIP/XLSX 解析强制流式解压防 Zip Bomb 与路径穿越；正则断言与提取器内置 ReDoS 静态拦截；契约 Mock 网关绝不加载环境密钥并对响应强制 `Content-Security-Policy: sandbox` 与 HTML/SVG 降级 `text/plain`。
