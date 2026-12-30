# G：外部 profile 与部署接线契约

本批关闭的是「源码正确但真实入口读不到配置」这一类 G 缺口，不重新定义 A～F 的业务规则。实现提交 `d1fbe6e`，生产用例竞态修正 `42e3f19`；验收于 2026-12-01 完成。

## 1. 配置就是接口

配置名必须与代码消费一一对应，样例/Chart 不再出现「写了但没人读」的变量：

| 配置项 | 消费位置 | 规则 |
|---|---|---|
| `RABBITMQ_URL` / `KAFKA_BROKERS` | `packages/go/platform/mq/open.go` | 样例中的旧 `MQ_URL` 已移除；Kafka 新增 `KAFKA_TLS`、`KAFKA_SASL_MECHANISM`、`KAFKA_USERNAME`、`KAFKA_PASSWORD`，非法机制或缺凭据启动失败 |
| `REDIS_URL` | `apps/auth-service/cmd/auth-service/main.go` | 优先于 `REDIS_ADDR`；`rediss://` 由 go-redis 启用 TLS 并解析用户名/密码/DB |
| `COOKIE_SECURE` / `TRUSTED_PROXIES` | `packages/go/platform/httpmiddleware/transport.go` | `auto` 按直连 TLS 或受控代理判定；显式 `true/false` 为部署级开关；`TRUSTED_PROXIES` 只匹配直接对端 IP/CIDR，必须覆盖所有转发 `X-Forwarded-For` 的代理网段（ECS 由部署脚本读取代理 Docker 网络 IPv4 网段注入；Helm 默认 `10.244.0.0/16`，需按集群 Pod CIDR 调整）；留空时 Gin 忽略 `X-Forwarded-For`，ClientIP 退化为直接对端代理 IP |
| `CORS_ALLOWED_ORIGINS` | `httpmiddleware.CORS` | 精确白名单，空值不发送任何跨域头；Chart 现在显式注入。只有精确命中才回显 `Origin` 并下发 `Access-Control-Allow-Credentials: true`；配置 `*` 只得到无凭据的 `Access-Control-Allow-Origin: *`。启用 CORS 时无论是否命中都追加 `Vary: Origin` |
| `PAGES_BASE_URL`、`WEBAUTHN_RP_ID`、`WEBAUTHN_RP_ORIGINS`、`RATE_LIMIT_*`、`AUTH_RESOURCE_AUDIENCE`、`POLICY_RECONCILE_SECONDS` | auth-service main / webauthn config | Chart 与 profile 均显式注入，不用构建期默认值代替。`PAGES_BASE_URL` 同时是 console `loginBase` 的唯一来源（Helm 由同一 `pagesBaseURL` 注入），占位/非法地址按 `platform/pagelinks` 契约 fail-closed |
| `MFA_ENCRYPTION_KEY`、`IDP_ENCRYPTION_KEY` | `authapp.LoadConfig`、`admin-apiserver` / `worker` 的 `LoadConfig`（`secret.Configure`） | 必须是标准 Base64 编码的 32 字节；`APP_ENV` 不是 `dev`/`test` 时缺一即启动失败，绝不退回明文。占位值（`REPLACE_WITH_*` / `CHANGE_ME*`）、非 32 字节、本地开发固定密钥在非 dev/test 环境一律拒绝；任意字符串不再经 SHA-256 兜底当密钥（用旧口令加密的历史密文需在换成合法密钥后重存）。Chart Secret 用 `required` 强制提供，`values.yaml` 默认空串 |
| `PASSWORD_LEAK_MODE` / `HIBP_API_KEY` / `HIBP_BASE_URL` / `PASSWORD_LEAK_TIMEOUT_MS` | `packages/go/platform/passwordleak.FromEnv` | `offline`（默认）只用内置离线字典；`hibp` 必须有 API Key，只发 SHA-1 前 5 位，远端故障/超时返回 503，不静默降级为未泄露 |
| `PASSWORD_HASH_ALGORITHM` / `PASSWORD_HASH_BCRYPT_COST` / `PASSWORD_HASH_ARGON2_*` | `packages/go/platform/passwordhash.FromEnv` | `bcrypt`（默认）为 SHA-256 预哈希 + bcrypt；`argon2id` 参数写进哈希串。两种格式互相可校验，旧哈希在下一次成功认证时按当前配置升级 |
| `GDPR_PURGE_INTERVAL_MS` / `GDPR_PURGE_BATCH` | `apps/worker/cmd/worker.LoadConfig` | 到期删除请求的固定频率扫描间隔（毫秒，默认 3600000）与单批硬删上限（默认 100）；非法值启动失败，不静默降级 |
| `RETENTION_DAYS` / `RETENTION_SWEEP_INTERVAL_MS` / `RETENTION_BATCH` | `apps/worker/cmd/worker.LoadConfig` | 运营状态保留清理窗口（天，默认 30，同时是操作幂等与旧消息重放窗口）、扫描间隔（毫秒，默认 3600000）与单批删除上限（默认 500）；非法值启动失败，不静默降级 |

`COOKIE_DOMAIN` 与 `CONSOLE_ORIGIN` 不再作为生效变量出现在样例/Chart。SSO Cookie 始终为 host-only（`Path=/`、`HttpOnly`、`SameSite=Lax`、无 `Domain`），跨域登录走 OIDC 重定向，不靠共享父域 Cookie。

## 2. 代理与 Cookie 的信任边界

- `Secure` 判定只由部署策略给出：直连 TLS 为 true；代理终止 TLS 时，只有 `RemoteAddr` 命中 `TRUSTED_PROXIES` 才读 `X-Forwarded-Proto`，且只取最后一值（受控代理应覆盖而非追加该头）。客户端自带的 `X-Forwarded-For` 不参与信任判定。
- 边缘代理（ECS `deploy/ecs/nginx.conf.template`）与前端容器 nginx（`nginx-pages.conf` / `nginx-console.conf`）都用 `proxy_set_header X-Forwarded-For $remote_addr;` 覆盖该头，禁止 `$proxy_add_x_forwarded_for` 追加客户端自带值。前端容器位于边缘/Ingress 之后时，通过 `real_ip_header X-Forwarded-For` + `real_ip_recursive on` 只信任 `TRUSTED_PROXIES` 声明的直接上游来还原真实客户端地址，再覆盖转发给 auth/admin；后端 Gin 只在直接对端命中 `TRUSTED_PROXIES` 时读取该头，因此多跳链路保留真实客户端 IP 且客户端无法伪造。限流、审计与 ABAC 的客户端 IP 都依赖这一配置，留空会把所有用户折叠到代理 IP。
- 配置值非法（如 `COOKIE_SECURE=yes`、非法 CIDR）在 auth 启动期退出，不降级为不安全 Cookie。
- 五个交付点（账密、登录期 MFA、Passkey、联邦、补充认证）与两个清除点共用注入的同一判定；未注入时仍按 `r.TLS != nil`，旧单测语义不变。
- 生产使用 `COOKIE_SECURE=true` 的显式 HTTPS 策略；`TRUSTED_PROXIES` 路径由单元测试与真实代理头用例覆盖。

## 3. 静态前端运行配置

- `deploy/docker/Dockerfile.pages` / `Dockerfile.console` 在容器启动时渲染 Nginx 配置，并用 `jq` 从环境变量生成 JSON 安全的 `/config.json`；模板放在 `/etc/iam/templates`，避开 nginx 镜像对 `/etc/nginx/templates` 的自动 `envsubst`。同一份构建产物可部署到不同域名。
- 两个前端镜像基于 `nginx/nginx-unprivileged`，以 UID/GID `101` 非 root 运行，容器内监听 `8080`；启动时按 `TRUSTED_PROXIES` 生成 `/usr/share/nginx/config/realip.conf` 供 nginx 的 realip 模块引用。Helm 下容器根文件系统只读，`/etc/nginx/conf.d`、`/usr/share/nginx/config`、`/tmp` 由 emptyDir 提供写权限；Service 端口仍是 `80`，`targetPort` 按命名端口 `http` 解析到 `8080`，ECS 边缘代理同指 `8080`。
- pages 前端优先使用 URL 查询参数，其次同源 `/config.json`，最后才是原默认值；控制台在 React 挂载前加载一次运行配置。
- Nginx 模板把 `/api`、`/oauth2`、`/.well-known` 代理到真实服务：pages 只到 auth；console 的 `/api` 到 admin、`/oauth2` 到 auth。Chart 增加 console Deployment/Service/Ingress host，pages/console 容器注入外部上游与 scheme。
- `/config.json` 只含非敏感外部 URL/租户/client 配置，响应 `Cache-Control: no-store`。
- 三份 nginx（ECS 边缘 `deploy/ecs/nginx.conf.template`、`nginx-pages.conf`、`nginx-console.conf`）统一输出浏览器安全基线：`Strict-Transport-Security`（`max-age=31536000`，不含 `includeSubDomains`）、`Content-Security-Policy`（`script-src 'self'`、`frame-ancestors 'none'`、`object-src 'none'`、`connect-src 'self' https:`，允许品牌 Logo 的外链 `https:` 图片与 `data:` 验证码图片）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: strict-origin-when-cross-origin`、`Permissions-Policy`，并关闭 `server_tokens`。带自有 `add_header` 的 location（`/config.json`）重复整组基线，避免 nginx 覆盖继承。请求体上限 `client_max_body_size 2m` 与后端 1 MiB JSON 上限同量级，代理连接/读写超时分别为 5s/60s/60s。前端容器的每次 `proxy_pass` 都补 `proxy_set_header Host $host`，保留公网 Host 供 issuer/redirect/cookie 使用。
- ECS 边缘入口额外完成 TLS 与会话硬化（只启用 TLS 1.2/1.3、前向保密套件、`ssl_prefer_server_ciphers on`、共享会话缓存、`ssl_session_tickets off`），并用 `listen 443 ssl default_server` + `return 444` 的默认 server 拒绝未知 Host（仅 `/healthz` 返回 200 供容器健康检查），避免落到任一真实站点。由 `deploycontract` 测试守护。

## 4. 其他接线修复

- `deploy/docker/migrate.sh` 接受 `MIGRATIONS_DIR`，容器内仍默认 `/migrations`，原生执行可指向仓库目录。
- 迁移运行器（`migcontract run` → `migrate.Run`）全程持有一条数据库会话级 advisory lock（PostgreSQL `pg_try_advisory_lock(0x69616d5f6d696772)` / MySQL `GET_LOCK('iam:migrations', 0)`，`--lock-wait` 默认 2 分钟），在锁内创建 `schema_migrations` 并对每个版本重新检查 `Applied()` 后才应用，不再预先缓存迁移台账；并发的第二个运行器等待锁后跳过已应用版本。MySQL 客户端必须带 `--unbuffered`（`migrate.sh` 与 `scripts/verify-*-migrations.sh` 已带），否则锁会话读不到回复会超时报错。
- Kafka 写入与读取共用带 TLS/SASL 的 Dialer；`NewKafkaQueue` 不再静默使用默认明文连接。
- Helm 迁移 Job 保持 `pre-install,pre-upgrade`（迁移必须先于新版本 Pod），但只引用 hook 阶段存在的对象：DB 凭据来自权重更低的 hook Secret（`<fullname>-migration-secret`，成功后删除），`secrets.create=false` 时直接用 `existingSecret`；ServiceAccount 落到命名空间 `default`（可用 `migration.serviceAccountName` 覆盖）。hook 模板不得引用 `iam.secretName` / `iam.serviceAccountName` / `iam.envFrom`，由 `deploycontract` 测试守护。
- 私有环境文件与凭据不进入版本库、ECS 源码同步和 Docker 构建上下文：`.gitignore` 与 `.dockerignore` 忽略 `.env`、`.env.*`、`*.env` 及 `deploy/ecs/test-env.env*`（仅保留 `*.example` 模板），`deploy/ecs/deploy.sh` 的 `tar` 使用同一组排除项。服务器地址与 SSH 配置只存在于本机忽略的 `deploy/ecs/test-env.env`；部署脚本不再内嵌个人路径或 IP 默认值，缺少 `IAM_ECS_PAGES_HOST` / `IAM_ECS_CONSOLE_HOST` 时直接退出。由 `deploycontract` 测试守护。
- 端口与前端身份接线统一：Go 默认监听 `:8080`/`:8081` 与 Dockerfile `EXPOSE 8080 18090` / `EXPOSE 8081` 一致，Helm `containerPort` 从 `config.authAddr`/`config.adminAddr`/`config.authGRPCListenAddr`/`config.workerHealthAddr` 解析而非硬编码；`PAGES_CLIENT_ID`（默认 `pages-web`）与 `CONSOLE_CLIENT_ID`（默认 `console`）分别由 `pagesClientID`/`consoleClientID` 注入；`CONSOLE_ADMIN_BASE` 始终为空，控制台走同源 `/api` 代理；SaaS profile 的 `PAGES_BASE_URL` 为 `https://pages.example.com`；移除未生效的 `consoleOrigin`/`authGRPCTarget` values；worker 读取 `SMTP_FROM_NAME`。
- Helm 可靠性默认：各组件默认带 `requests`/`limits`；启用 HPA 时 auth/admin/pages Deployment 省略 `spec.replicas`；多副本或 HPA 组件生成 `PodDisruptionBudget`；未显式配置 `affinity` 时默认同组件软反亲和；容器配置 `preStop`；auth-service、admin-apiserver、worker 提供 `/healthz` 与 `/readyz`（worker 由 `WORKER_HEALTH_ADDR` 默认 `:8082` 提供独立健康端口），pages/console nginx 同时提供 `/readyz`；Pod 与 ServiceAccount 关闭 `automountServiceAccountToken`；`worker.auditCheckpoint.enabled` 可为只读根下的 `AUDIT_CHECKPOINT_FILE` 挂载可写卷。`values.schema.json` 校验资源、Secret 占位符、gRPC TLS 与 Ingress TLS 组合；`NOTES.txt` 列出 console。
- 邮件与联邦启动失败：auth-service 配置了 `SMTP_HOST` 但 `mail.NewSMTPMailer` 构造失败时 `Build` 直接返回错误，不静默退回 `DiscardMailer`；`SAML_SP_CERT_FILE` 与 `SAML_SP_KEY_FILE` 必须成对配置，缺一启动失败。进程入口统一走 `run() error`，错误路径先执行 `defer` 清理再退出；`gdb.DB()` 错误显式处理；`gin.SetMode(gin.ReleaseMode)` 先于任何 router 创建；`signal.Notify` 配 `defer signal.Stop`。
- ECS 部署脚本加固：不再执行全局 `docker system prune -f`；入口变量做字符集校验，ssh env 使用 shell 引号转义，前端 `/config.json` 用 Python `json.dumps` 生成，客户端登记 SQL 改用 psql 变量（`:'tenant'` 等）由 psql 安全引用；runtime.env 黑名单 `grep -v` 带 `|| true`；psql 用户/库由 `IAM_ECS_DB_USER`/`IAM_ECS_DB_NAME` 配置；迁移改由 Compose `migrate` 服务执行，不依赖宿主 `/opt/iam-dev/bin/iam-dev`；证书重签检查 30 天有效期（`-checkend 2592000`）；各业务服务带健康检查、proxy 等待 `service_healthy`，冒烟测试额外检查 `/.well-known/openid-configuration`。镜像构建先复制依赖清单并缓存下载、固定基础镜像版本、所有 Dockerfile 声明 `HEALTHCHECK`、auth/admin/worker 通过 `VERSION` 注入 `-ldflags -X main.version`。本地 `docker-compose.yml` 端口仅绑定 `127.0.0.1`、凭据对齐、固定 tag 并补 mysql/rabbitmq 健康检查。
- 运行时容器一律非 root：`Dockerfile.auth` / `admin` / `worker` / `migrate` 以镜像内 `iam` 用户运行，`pages` / `console` 以 UID `101` 运行；ECS Compose 不再覆盖 `user: "0:0"`，也不把 `seed.dev.json` 挂进常驻服务。`deploy.sh` 仅在一次性 `--initialize-only` 容器中临时以 root 读取 0600 种子文件并显式注入 `IAM_SEED_FILE`；运行期 `runtime.env` 由部署契约黑名单清除该键。Helm 迁移 Job 与各 Deployment 一样注入非 root pod/container securityContext（`runAsNonRoot`、只读根文件系统、禁止提权、drop ALL）。由 `deploycontract` 测试守护。
- Helm 安全默认：`RABBITMQ_URL` / `REDIS_URL` 含凭据，改由 Secret 注入（ConfigMap 不再出现）；`DB_DSN` 默认与 profile 均使用 `sslmode=require`。生产 profile 强制 `grpcTLS.enabled=true`：auth-service 与 admin-apiserver 以 mTLS 互认（Secret 固定键 `tls.crt`/`tls.key`/`ca.crt`，挂载到 `/etc/iam/grpc-tls`，可用 `grpcTLS.existingSecret` 或 Chart 渲染 PEM）；`appEnv=prod` 时渲染阶段拒绝未启用 gRPC TLS、Ingress 开启但 `tls` 为空、以及 `sslmode=disable` 的 DSN。管理端不再随公共 Ingress 暴露，需显式开启 `ingress.admin.enabled` 且必须提供 `ingress.admin.allowedCIDRs`（渲染为 `whitelist-source-range`），否则渲染失败。由 `deploycontract` 测试守护。

## 5. 本批边界

ECS 验收使用自签名证书的 `localhost:8443/8444` 与回环基础服务，**不是**真实公网域名/CA/云负载均衡验收；2026-12-02 另建了常驻容器测试环境（sslip.io + 自签证书，见 [remote-dev-env](../runbooks/remote-dev-env.md)，登录用户名 `admin`、租户 `t-bootstrap`、密码读取方式同文），仍不是正式域名/CA 或 ICP 备案验收。gRPC 仍为回环明文，未验 mTLS。Kafka 无真实 broker，MySQL 业务 profile 未接线；真实外部 IdP、短信/邮件、多节点 HA、K8s 集群内 Ingress/证书都未在本批宣称完成。C1/E1/E2/F1/F2 的正式进程矩阵在本批通过外部 HTTPS 入口复跑，只证明这台 ECS 上这些指定用例通过，不等于完整 IAM 功能矩阵已无穷尽覆盖。
