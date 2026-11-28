# HANDOFF — IAM 项目交接文档

> 生成时间：2026-11-28 14:36 GMT+8
> 用途：新 session 接手时读取本文档即可了解现状与待办。详细架构见 `docs/ARCHITECTURE.md`。

---

## 一、项目现状（已完成）

### 1.1 技术栈与框架

- **Go 1.27**，Go workspace（`go.work`）管理 9 个模块。
- **HTTP 框架**：gin-gonic/gin v1.12.0。`gin.Engine` 实现 `http.Handler`，各 Router 的 `ServeHTTP` 委托给 engine，184 个测试未改一行。
- **数据库**：Postgres 18（pgvector）+ MySQL 26.10，**双方言迁移脚本均已实机验证**（`migrations/pg`、`migrations/mysql`，各 12 张表）。
- **缓存/会话**：Redis 7（验证码、限流锁定、SSO Session、MFA）。
- **核心依赖（均经 GitHub 调研选定）**：

| 用途 | 依赖 | 备注 |
|---|---|---|
| JWT/JWK | lestrrat-go/jwx/v3 | 替换手写签名 |
| OIDC SDK discovery | zitadel/oidc/v3 | OpenID 认证 |
| 字符验证码 | mojocn/base64Captcha | `image` 模式 |
| 行为验证码 | wenlng/go-captcha/v2 | `behavior` 点选模式，资源代码生成 |
| MFA/TOTP | pquerna/otp | RFC 6238 |
| 邮件 | wneessen/go-mail | |
| RBAC | apache/casbin | 20k star，组织维度 |
| CLI | spf13/cobra | iamctl |

- **OIDC 流程层保留自研**（PKCE/授权码/Refresh），理由：zitadel Provider 的 Storage 接口庞大且单租户假设，与多租户动态配置冲突；fosite 更新停滞。

### 1.2 已完成模块

- **模块 0~6**：租户/组织/用户/应用/品牌管理、OIDC 核心、账密认证、SSO（静默认证 + 单点登出）、双模式验证码。
- **租户可配置策略**（用户明确诉求）：`AuthPolicy`（`sso_enabled`、`captcha_mode`、`sso_session_ttl`…）、`PasswordPolicy`、`LoginPolicy`，通过 `GET/PUT /api/v1/tenants/{id}/config` 配置，`policy_version` 对账实现即时生效。
- **模块 7~10 基础能力**：MFA（TOTP + 恢复码）、邮件发送、Casbin RBAC、SDK（OIDC 客户端）、iamctl CLI、审计日志（MQ 异步）+ 通知发送。
- **193 个测试函数**（gRPC 新增 9 个），全量 `go build` / `go vet` / `go test` 通过。
- **端到端已验证**：PG+Redis 下实测 SSO 开关即时生效、密码策略即时生效、双模式验证码、OIDC discovery、Gin 路径参数解析。

### 1.3 服务间通信现状（2026-11-28 更新）

auth-service 与 admin-apiserver 现在通过 **gRPC 同步调用**协作：admin-apiserver 的 Gin 中间件把 `Authorization: Bearer <token>` 转发给 auth-service 的 `ValidateToken`，由 auth-service 做权威判定（用户是否停用、实时角色、租户策略版本、SSO Session）。双方仍共享 Postgres + MQ 用于异步事件，但**管理面不再直接读取 auth-service 的 token/session/user 表**。详见下文。

---

## 二、已完成：gRPC 服务间权威鉴权

### 2.1 已落地内容

- **`packages/go/proto`**（新模块，已加入 `go.work`）：`auth.proto` 定义 `AuthService` 的 `ValidateToken` / `GetSession` / `CheckUsers`，用 **buf v1.75 + protoc-gen-go v1.36.10 + protoc-gen-go-grpc v1.6.2** 生成 `auth.pb.go` / `auth_grpc.pb.go`。重新生成命令见 §4。
- **auth-service gRPC Server**（`internal/grpcserver/`，默认 `:18090`，env `AUTH_GRPC_ADDR`）：
  - `ValidateToken`：先用 `oidc.KeyManager.VerifyToken` 本地验签（快速路径），再用 `GormStateReader` 查**权威状态**——用户是否 active、实时角色（`role_bindings` + `roles`）、租户 `policy_version`。角色以 DB 为准，**不合并 token 中的旧角色**，避免撤销角色后仍越权。
  - `GetSession`：复用 `sso.RedisStore.Get`，并校验用户仍 active。
  - `CheckUsers`：批量返回 `active` map，查不到的用户一律 false（fail closed）。
  - 错误码：`TOKEN_MISSING` / `TOKEN_INVALID` / `TOKEN_EXPIRED` / `TENANT_MISSING` / `TENANT_MISMATCH` / `USER_DISABLED` / `STATE_UNAVAILABLE`。
  - 与 HTTP server 并存，共享同一 `db.Store` / Redis / 密钥环；启动时监听，退出时 `GracefulStop()`。
- **admin-apiserver gRPC Client + Gin 中间件**（`internal/auth/middleware.go`）：
  - 启动 `grpc.NewClient(AUTH_GRPC_ADDR)`（默认 `localhost:18090`，内网 `insecure`，后续可换 TLS），注入 `handler.WithAuth(client)`。
  - 从 `Authorization: Bearer <token>` 提取 token，附带 `X-Tenant-ID`（可选）调用 `ValidateToken`；token 中的 `tid` 为权威租户，**覆盖**客户端传来的同名头。
  - 校验失败返回 401（统一错误码 `UNAUTHORIZED`，details 带 auth-service 的 error_code）；gRPC 不可用返回 `AUTH_UNAVAILABLE`。
  - 平台级端点 `/api/v1/tenants*` 额外要求 `superadmin` 角色，否则 403。
  - 成功时把 `userID / roles / policyVersion` 注入 `gin.Context`，并把 tenant/user 注入 `request.Context()`（供 `domain.WithTenant` 与审计使用）。
- **边界约束**：admin-apiserver 不再直接读 auth-service 的 token/session/user 表；租户级查询全部经 `db.Store.Scoped` 注入 `tenant_id`，租户版本查询走 `WithSystemCall`。
- **测试**：gRPC Server 用 bufconn 内存连接做单测（4 个测试函数）；中间件做 5 个单测（缺 token / 上下文注入 / 错误码透传 / superadmin 守卫 / gRPC 故障）。原有测试未改一行。
- **真实端到端已通过**（PG + Redis + 两个服务 + gRPC 同时运行，OIDC PKCE 取 token）：
  - 不带 token 请求 `GET /api/v1/tenants` → **401** `UNAUTHORIZED / TOKEN_MISSING`。
  - 带有效 token → **200**，返回真实租户数据；`superadmin` 角色来自 DB（实测绑定后平台端点放行，未绑定则 403）。
  - 带 token 且伪造 `X-Tenant-ID: spoofed` 请求 `/api/v1/orgs` → **200**（token 中的 `tid=t_test` 覆盖伪造头）。
  - 运行中把该用户 `status` 改为 `disabled`，旧 token 立即返回 **401 / USER_DISABLED**；恢复 `active` 后同一 token 恢复 **200**——证明用户停用实时生效。
  - 修复了 `GormStateReader.RolesForUser` 复用带 `user_id` 条件的 GORM 句柄导致角色查询报错的问题（已重新获取 scoped 句柄）。

### 2.2 后续增强（非阻塞）

- 当前 access token 未携带 `sid`/`jti`，`ValidateToken` 的用户停用与角色撤销是实时的；**access token 级别的即时撤销**（登出后旧 token 立刻失效）需要给 token 加 `sid`/`jti` 并接 Redis 撤销集合，后续再做。
- 生产跨机房部署时把 `insecure` 换成 mTLS；当前默认内网明文。
- gRPC 客户端为懒连接（服务不可用时请求返回 401 `AUTH_UNAVAILABLE`），后续可加健康检查与重试/熔断。

---

## 三、已完成：模块 7 托管页面前端（2026-11-28）

### 3.1 设计定稿

Apple 风格：左侧柔和渐变品牌区，右侧 320px 窄表单卡片；系统字族（`-apple-system / SF Pro Display / PingFang SC`），大圆角、克制留白。**所有页面强制支持 light / dark 双主题**，默认跟随系统，右上角可切换并记忆。

- Light：画布 `#F5F5F7`、卡片 `#FFFFFF`、文字 `#1D1D1F`、渐变 `#DDEBFF → #E9E4FF → #FFE3D6`。
- Dark：画布 `#0E0E10`、卡片 `#1C1C1E`、文字 `#F5F5F7`、渐变 `#1B2A44 → #2E2340 → 品牌色` + 深色遮罩；主按钮反白。
- 白标范围：**Logo、产品名、渐变末端色、版权文案**；租户改色只影响渐变末端，布局与对比度基线不可定制。

### 3.2 已落地

- `packages/ui`：`ThemeMode / BrandTheme` 类型、`applyTheme()` CSS 变量注入、`watchSystemTheme()`。`packages/sdk-js`：品牌/配置读取、登录/注册/SSO/验证码 API、OIDC PKCE 授权 URL。
- `apps/pages-web`：登录、注册、忘记密码、MFA 四个页面；`BrandShell` 品牌壳；`Captcha` 组件同时支持字符图与点选行为图（含坐标读数、键盘输入无障碍模式、换一张），移动端品牌区折叠为顶部块。
- 后端配套：`GET /api/v1/public/tenants/{tenant}/branding`、`GET /api/v1/public/tenants/{tenant}/config`；登录端点支持 `captcha_mode / captcha_x / captcha_y`，接入 `BehaviorGenerator.Verify`。
- 占位端点：`POST /api/v1/auth/forgot-password` 当前只返回统一成功文案（未接邮件 Provider）；`POST /api/v1/auth/mfa/verify` 明确返回“尚未接入”，避免前端 404。
- `pnpm-workspace.yaml` 允许 esbuild 构建脚本；`vite.config.ts` 把 `/api`、`/oauth2`、`/.well-known` 代理到 auth-service `:18080`。

### 3.3 验证

`pnpm typecheck` / `pnpm build` 全通过；真实浏览器截图验证 light/dark、桌面/移动、字符/点选验证码均正常。行为验证码的 base64 图片已做 `data:` 前缀归一化（go-captcha 返回的是裸 base64）。

---

## 四、其他已知待办（优先级低于已完成模块）

| 项 | 说明 |
|---|---|
| SAML/CAS/LDAP/WebAuthn/SCIM | M3 范围 |

### 4.1 已完成：组织树权限继承（2026-11-28）

- `packages/go/rbac/enforcer.go` 增加 `CheckInOrg(ctx, tenantID, subject, orgID, resource, action)` 与 `RolesForSubjectInOrg`；原 `Check` 保持租户级语义不变。
- 作用域判定：租户级绑定全组织生效；组织级绑定在绑定组织本身始终生效；`RoleBinding.Inherit=true` 时用组织物化路径判定目标组织是后代才继承；兄弟/祖先方向不生效，无路径信息时 fail closed。
- 角色继承：可选 `RoleHierarchyStore`（子角色→父角色）经 Casbin `g` 关系生效，带 visited 集合防环。
- 可选接口 `OrgTreeStore` / `RoleHierarchyStore` 由 `PolicyStore` 按需实现，未实现时退化为仅精确组织绑定；策略快照按「租户 + 组织作用域」缓存，`Invalidate(tenant)` 清除全部作用域。
- `org_inheritance_test.go` 新增 11 个测试：精确绑定、向下继承、不继承不外泄、跨分支拒绝、租户级全组织、角色层级、租户/组织作用域隔离、无路径 fail closed、失效重载、继承环终止。10 个 Go 模块 build/vet/test 全量通过。
- **未覆盖**：尚无生产用 GORM `PolicyStore` 适配器（`permissions` 与 `roles` 之间缺 `role_permissions` 关联表），也未接入 HTTP 中间件；本项只完善引擎语义与测试。

### 4.2 已完成：审计中心 / Webhook 消费端 worker（2026-11-28）

- `apps/worker/internal/consumer/`：`Dispatcher` 按事件类型分发；审计事件落 `audit_logs`（SHA-256 哈希链、租户上下文强制隔离、`event_id` 幂等键），通知事件调用 Mailer（邮件），Webhook 事件做 HMAC-SHA256 签名 POST（`X-IAM-Signature` / `X-IAM-Timestamp` / `X-IAM-Event`），失败按指数退避重试。
- GORM 实现：`GormAuditSink`、`GormWebhookStore`（只读 `status=active` 订阅，支持 `*` 与 `audit.*` 前缀事件匹配）。审计事件落库后自动向该租户已启用 Webhook 扇出。
- `packages/go/platform/mq/memory.go`：新增进程内 `MemoryQueue`（发布/订阅、优雅退出、缓冲满报错），供本地与测试使用；跨进程投递见 §4.4 的 RabbitMQ/Kafka 适配器。
- `apps/worker/cmd/worker/main.go` 从骨架改为真实 worker：env `DB_DRIVER` / `DB_DSN` / `SMTP_*` / `WEBHOOK_ATTEMPTS` / `WEBHOOK_BACKOFF_MS`，订阅 `audit` / `notification` / `webhook` 三个主题，收到 SIGINT/SIGTERM 优雅退出。
- 新增迁移 `migrations/{postgres,mysql}/000002_audit_event_id.{up,down}.sql`：给 `audit_logs` 加 `event_id` 与 `(tenant_id, event_id)` 唯一索引；`domain.AuditLog` 同步新增字段。
- 测试：哈希链、幂等键模型、Webhook 签名/重试/过滤/取消、事件分发与内存队列订阅闭环；全 workspace build/vet/test 通过。`000002` 迁移在 PG18 与 MySQL 26.10 上均实测升级 + 回滚成功（临时库）。
- **已知限制**：内存队列只在单进程可见；跨进程请使用 `MQ_DRIVER=rabbitmq|kafka`（见 §4.4）。

### 4.3 已完成：阿里云短信 Provider（2026-11-28）

- `packages/go/platform/sms`：`Sender` 接口 + `NoopSender` + `AliyunSender`。阿里云短信用 RPC 签名 v1.1 直连 `SendSms`（HMAC-SHA1、公网端点 `https://dysmsapi.aliyuncs.com`，可用 `ALIYUN_SMS_ENDPOINT` 覆盖）；校验 `Code=OK`，非 2xx/业务错误均返回错误。无新增 SDK 依赖。
- `notify.Notifier` 新增 `NewNotifierWithSMS` / `SetSMSSender`，`sendDirect` 支持 `channel=sms`；统一映射 `ToSMSMessage`：`To`=手机号、`Template`=模板 Code、`Data.sign_name`=签名、`Data.params`=模板变量 JSON。
- worker `Dispatcher` 用 `sms.Sender` 处理 sms 通知；`main.go` 按 `ALIYUN_SMS_ACCESS_KEY_ID` / `ALIYUN_SMS_ACCESS_KEY_SECRET` / `ALIYUN_SMS_REGION_ID` / `ALIYUN_SMS_SIGN_NAME` / `ALIYUN_SMS_TEMPLATE_CODE` 构造客户端，未配置密钥时退化为 `NoopSender` 并告警。
- 测试 10 个：RPC 请求参数与签名、API 业务错误码、HTTP 错误、字段校验、签名忽略已有 Signature、Noop、Notifier 短信直发/异步、worker 短信分发、参数 JSON 错误。全 workspace build/vet/test 通过。
- **未做真实阿里云账号发信验证**（无凭据），以 httptest 覆盖协议与错误处理。

### 4.4 已完成：Kafka / RabbitMQ 队列适配（2026-11-28）

- `packages/go/platform/mq/rabbitmq.go`：基于 `rabbitmq/amqp091-go v1.17.0`。默认 exchange + routing key=topic，每个消费者组一个持久化队列 `iam:<topic>:<group>`；发布为 persistent，消费手动 ACK/NACK（handler 失败 NACK 且不重入队，毒消息直接丢弃）。
- `packages/go/platform/mq/kafka.go`：基于 `segmentio/kafka-go v0.4.51`。topic 按事件主题发布（Key=tenantID），group 为消费者组；handler 成功才 Commit，失败不提交等待重投，毒消息提交跳过。
- worker `main.go` 按 `MQ_DRIVER` 选择实现：`memory`（默认）/`rabbitmq`（`RABBITMQ_URL`）/`kafka`（`KAFKA_BROKERS`，逗号分隔）；真实驱动下 handler 返回错误触发 NACK / 不提交。
- 测试：用可注入 channel/writer/reader 接口覆盖发布参数、队列声明绑定、ACK/NACK、offset 提交语义、毒消息、关闭与校验；另提供 `RABBITMQ_URL` / `KAFKA_BROKERS` 环境变量控制的真实 broker 连通测试（默认跳过）。**真实 RabbitMQ 4.4.1 与 Kafka（容器 `elegant_hawking`）均已实测发布/消费通过**；据此修复了默认 exchange 不能绑定（改用 `iam.events` direct exchange）和 Kafka 主题自动创建配置（`AllowAutoTopicCreation=true`，仍需 broker 侧允许或预建主题）。
- 全 workspace build/vet/test 通过。

### 4.5 已完成：Dockerfile 与私有化 Helm 包（2026-11-28）

- `deploy/docker/`：5 个多阶段 Dockerfile（`auth` / `admin` / `worker` / `pages` / `migrate`）+ `nginx-pages.conf` + `migrate.sh`；Go builder 默认 `GOPROXY=https://goproxy.cn,direct`（可用 build-arg 覆盖），运行镜像非 root。5 个镜像已实机构建成功：`iam/{auth-service,admin-apiserver,worker,pages-web,migrate}:dev`。
- `migrate.sh` 按版本顺序执行 `migrations/*/*.up.sql`，用 `schema_migrations` 表记录已执行版本；实测对 PG18 连跑两次，第二次全部 skip，幂等有效。
- `deploy/helm/iam/`：单 Chart（非 umbrella）。`values.yaml` + `values-private.yaml` / `values-saas.yaml` + `values.schema.json`；模板覆盖 ConfigMap、Secret、ServiceAccount、4 个 Deployment、3 个 Service、Ingress、HPA、迁移 Job、NOTES。迁移 Job 默认 `migration.enabled=false`，开启后以 pre-install/pre-upgrade hook 执行。
- Helm 校验：`helm lint` 通过；默认渲染 10 个资源，私有化 profile + ingress/hpa/migration 渲染 14 个资源，SaaS profile + `secrets.create=false` 渲染正常。
- 基础镜像通过 DaoCloud 镜像源拉取后 tag 成本地名；生产环境可把 Dockerfile 的 `GO_IMAGE`/`RUNTIME_IMAGE`/`NODE_IMAGE`/`NGINX_IMAGE` build-arg 指向私有仓库。

### 4.6 已完成：MySQL 业务 CRUD 实机验证（2026-11-28）

- `apps/admin-apiserver/internal/repository/mysql_integration_test.go`：env `TEST_MYSQL_DSN` 控制的集成测试，在已执行双方言迁移的 MySQL 临时库上覆盖 Tenant/Org/User 仓储的创建、按 ID/Code/双标识查询、列表、更新、软删除、组织物化路径与重写、用户-组织关联、跨租户隔离、时间字段解析。
- 实测命令：`TEST_MYSQL_DSN='root:iam_dev@tcp(127.0.0.1:3306)/iam_crudtest?parseTime=true' go test ./apps/admin-apiserver/internal/repository -run TestMySQLRepositoryCRUD`。临时库执行后已清理。
- 验证中发现并修复两个真实适配问题：
  1. `GormOrgRepository.ListDescendants` 原先不含自身，与内存仓储/GORM 其他路径语义不一致，已统一为含自身；
  2. `GormUserRepository.ListByOrg` 在 JOIN `user_orgs` 后 `tenant_id` 未限定产生 `Error 1052`，改为显式 `ResolveTenant` + `users.tenant_id` 限定。
- 至此 HANDOFF §4 待办清单全部完成；后续范围见 ARCHITECTURE §14 的 M3（SAML/CAS/LDAP/社交 IdP、WebAuthn、SCIM 等）。

---

## 五、环境与常用命令

```bash
# 启动基础设施（PG + MySQL + Redis + RabbitMQ）
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d

# 全量验证（go.work 根目录不是模块，需逐模块跑）
cd D:/Code/projects/iam
for d in apps/admin-apiserver apps/auth-service apps/worker packages/cli \
         packages/go/domain packages/go/notify packages/go/platform \
         packages/go/proto packages/go/rbac packages/go/sdk; do
  (cd "$d" && go build ./... && go vet ./... && TEST_REDIS_ADDR=localhost:6379 go test ./...) || exit 1
done

# 重新生成 proto（已安装 buf/插件时）
cd packages/go/proto && PATH=/c/Users/10460/go/bin:$PATH buf generate

# 启动服务（PG + Redis）
cd apps/auth-service
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
REDIS_ADDR=localhost:6379 AUTH_ISSUER=http://localhost:18080 AUTH_ADDR=:18080 \
AUTH_GRPC_ADDR=:18090 go run ./cmd/auth-service

cd apps/admin-apiserver
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
REDIS_ADDR=localhost:6379 ADMIN_ADDR=:18081 \
AUTH_GRPC_ADDR=localhost:18090 go run ./cmd/admin-apiserver

# 启动 worker（默认 memory；跨进程用 rabbitmq/kafka）
cd apps/worker
DB_DRIVER=postgres DB_DSN="postgres://admin:Aa123456@localhost:5432/iam?sslmode=disable" \
MQ_DRIVER=rabbitmq RABBITMQ_URL="amqp://guest:guest@localhost:5672/" go run ./cmd/worker
# MQ_DRIVER=kafka KAFKA_BROKERS=localhost:9092 go run ./cmd/worker

# 镜像构建与 Helm 部署
docker build -f deploy/docker/Dockerfile.auth -t iam/auth-service:dev .
docker build -f deploy/docker/Dockerfile.admin -t iam/admin-apiserver:dev .
docker build -f deploy/docker/Dockerfile.worker -t iam/worker:dev .
docker build -f deploy/docker/Dockerfile.pages -t iam/pages-web:dev .
docker build -f deploy/docker/Dockerfile.migrate -t iam/migrate:dev .
helm lint deploy/helm/iam
helm install iam deploy/helm/iam -n iam --create-namespace -f deploy/helm/iam/values-private.yaml

# 前端本地开发（需先 corepack enable）
cd D:/Code/projects/iam
pnpm install
pnpm typecheck && pnpm build
pnpm --filter @iam/pages-web dev --host 127.0.0.1
# http://127.0.0.1:5173/login?tenant_id=t_test
```

- 本地凭据：PG 用户 `admin` 密码 `Aa123456`，库 `iam`；MySQL 容器为 root 密码 `iam_dev`（`docker-compose.yml` 的 `MYSQL_ROOT_PASSWORD`），库 `iam`；Redis 无密码。
- MySQL 镜像 `mysql:latest` 已在 `docker-compose.dev.yml` 覆盖。

---

## 六、关键文件路径速查

| 功能 | 路径 |
|---|---|
| 架构文档 | `docs/ARCHITECTURE.md`（§17 记录了各模块实施状态） |
| 租户配置模型 | `packages/go/domain/tenant_config.go` |
| 配置即时生效（版本对账） | `apps/auth-service/internal/usecase/gorm_config_reader.go` |
| SSO Session | `apps/auth-service/internal/sso/session.go` |
| 双模式验证码 | `apps/auth-service/internal/captcha/{challenge,image_generator,behavior_generator}.go` |
| OIDC（jwx) | `apps/auth-service/internal/oidc/{keys,verify,flow}.go` |
| Gin Router（auth） | `apps/auth-service/internal/handler/{router,oidc_handler,captcha_router}.go` |
| Gin Router（admin） | `apps/admin-apiserver/internal/handler/router.go` |
| gRPC 协议与生成代码 | `packages/go/proto/{auth.proto,auth.pb.go,auth_grpc.pb.go}` |
| gRPC Server（权威校验） | `apps/auth-service/internal/grpcserver/{server.go,gorm_state_reader.go}` |
| gRPC Client 鉴权中间件 | `apps/admin-apiserver/internal/auth/middleware.go` |
| 主题与品牌 token | `packages/ui/src/index.ts` |
| 前端 SDK（品牌/认证/PKCE） | `packages/sdk-js/src/index.ts` |
| 托管页面 | `apps/pages-web/src/{App.tsx,styles.css,pages/,components/}` |
| 公开品牌/配置端点 | `apps/auth-service/internal/handler/public_router.go` |
| RBAC / 组织树继承 | `packages/go/rbac/{enforcer.go,org_inheritance_test.go}` |
| SDK / CLI | `packages/go/sdk/client.go`、`packages/cli/cmd/iamctl/` |
| 审计 / 通知 | `packages/go/notify/{audit,notifier}.go` |
| worker / 审计落库 / Webhook | `apps/worker/{cmd/worker/main.go,internal/consumer/}` |
| MQ 队列实现 | `packages/go/platform/mq/{memory,rabbitmq,kafka}.go` |
| Dockerfile / Helm | `deploy/docker/`、`deploy/helm/iam/` |
| 短信 Provider | `packages/go/platform/sms/{sms,aliyun,noop}.go` |
