# IAM 平台架构设计（通用用户管理 / 权限管理系统）

> 版本 v0.3 · 定稿 · 2026-11-27 · 目标：一套 IAM 服务多个系统产品，支持 SaaS 与私有化部署
>
> **实施交接见 `docs/HANDOFF.md`**（当前进度、gRPC 服务间交互待办、环境与命令速查）

---

## 0. 已确认决策

| 议题 | 定稿结论 |
|---|---|
| 定位 | 一家公司内部多个产品共用一套 IAM，避免重复实现；同时支持 SaaS 与私有化部署 |
| 前端 | React + shadcn/ui + TypeScript 7 + Vite |
| 通用页面 | 托管页面（Hosted UI），固定响应式布局，仅做**品牌白标**：产品名、组织名、主题色、背景、Logo、copyright |
| 管理页面 | 独立应用，不可定制；本身作为 OIDC 客户端复用托管登录页（自举） |
| 协议 | M1 只做 OIDC/OAuth2 + 账密；协议适配器接口预留 SAML/CAS/LDAP/社交 IdP |
| 身份模型 | tenant → org（树形组织）→ user；手机号 + 邮箱双主标识 |
| RBAC | Casbin，domain 需支持**组织维度**与组织树权限继承 |
| SSO | 平台核心特性：跨应用单点登录 + 静默认证 + 单点登出 |
| 通知 | 手机号/邮箱双通道；阿里云短信/邮件优先，Provider 接口可插拔 |
| 部署 | SaaS 共享实例 + 私有化单/少租户实例，同一套代码配置驱动 |
| 数据 | MySQL / PostgreSQL / Redis / RabbitMQ·Kafka·Redis 队列，全部接口抽象 |
| 工具 | JS/React/Go SDK + `iamctl` CLI |
| 合规 | 按推荐基线（见 §12） |
| 存储分层 | Session/SSO/验证码/限流 → Redis（权威）；Casbin 策略/租户配置/品牌/JWKS → 进程内存（DB 持久化 + MQ 失效 + 版本对账）；auth-service 保持无状态 |
| 会话策略 | 租户默认策略 + **用户可自行配置**（在租户允许的范围内），支持设备指纹（分步实现） |
| 验证码 | M1 自建图形验证码，Provider 化预留阿里云；不首期接阿里云 |
| 密码安全 | 密码泄露检测 + 多次错误锁定策略（可配）；私有化可关外网检测 |

---

## 1. 部署形态：一套代码，两种模式

核心场景是**一家公司多个产品共用 IAM**，因此默认所有产品共享同一个用户池（不做应用级用户隔离），SSO 是首要价值。

| 维度 | SaaS 模式 | 私有化模式 |
|---|---|---|
| 租户 | 多租户共享实例 | 单租户（或少量租户） |
| 数据库 | 共享库 + `tenant_id` 隔离 | 独立库；可启用 PG RLS 加固 |
| 域名 | `auth.example.com` + 租户自定义域 | `auth.corp.com`（Cookie domain 设为 `.corp.com`） |
| 升级 | 平台统一升级 | 客户自管，提供 Helm Chart / docker-compose 离线包 |
| 配置 | `DEPLOY_MODE=saas` | `DEPLOY_MODE=private` |

配置差异收敛到 `configs/` 下的 profile，业务代码不感知部署模式。私有化模式仍需外网访问阿里云短信/邮件；Provider 接口允许替换为本地 SMTP/其他云。

---

## 2. 总体架构

```
                   ┌───────────────────────────────────────┐
                   │   公司内多个产品应用（共享用户池 + SSO） │
                   │   Web A / Web B / Mobile / 内部系统     │
                   └────┬───────────────────────┬───────────┘
       OIDC 重定向/静默   │                       │ SDK 本地 JWKS 验签
                        ▼                       │
┌─────────────────────────────────────────────────────────────────────┐
│  认证域 auth.<domain>                                                │
│  ┌────────────────────────┐     ┌────────────────────────────────┐  │
│  │ pages-web              │◄───►│ auth-service                   │  │
│  │ 固定响应式布局           │品牌 │ OIDC Provider (M1)             │  │
│  │ Login/Register/改密/    │配置 │ SSO Session / Token / 策略       │  │
│  │ MFA/Consent/Logout     │     │ ProtocolAdapter 扩展点           │  │
│  └────────────────────────┘     └──────┬────────────┬────────────┘  │
└─────────────────────────────────────────┼────────────┼──────────────┘
                                          │            │
              ┌───────────────────────────┼────────────┼─────────────┐
              │                           ▼            ▼             │
              │  ┌──────────────────┐  ┌──────────┐  ┌────────────┐  │
              │  │ console-web      │  │  Redis   │  │    MQ      │  │
              │  │ 管理台(不定制)    │  │SSO Session│  │audit/notify│  │
              │  └────────┬─────────┘  │JWKS/限流 │  └─────┬──────┘  │
              │           │ REST       └──────────┘        │         │
              │           ▼                                ▼         │
              │  ┌──────────────────┐        ┌──────────────────────┐ │
              │  │ admin-apiserver  │───────►│ worker               │ │
              │  │租户/组织/用户/角色 │  事件   │审计落库/通知/Webhook   │ │
              │  │应用/品牌/审计      │        └──────────────────────┘ │
              │  └────────┬─────────┘                                 │
              └───────────┼───────────────────────────────────────────┘
                          ▼
          ┌────────────────────────────────────────┐
          │ PostgreSQL 16 / MySQL 8                │
          │ tenants/orgs/users/roles/apps/brandings │
          └────────────────────────────────────────┘
```

**三域名隔离**：`auth.<domain>`（认证流量）、`console.<domain>`（管理台）、`api.<domain>`（管理 API）。认证热点与管理流量物理分离。

---

## 3. 服务边界

| 服务 | 职责 | 扩展 |
|---|---|---|
| `auth-service` | OIDC 端点、登录注册、SSO Session、Token 签发、验证码/密码校验、**认证与资源鉴权（Authorize）**、策略执行 | 无持久状态（策略快照可重建），HPA 按 QPS 扩；所有 app 的鉴权入口 |
| `admin-apiserver` | 租户/组织/用户/角色/应用/品牌/审计 CRUD；策略变更后广播失效事件 | 低频，少量副本；**不做资源鉴权判定**，经 gRPC 委托 auth-service |
| `worker` | 审计落库、短信邮件、Webhook、缓存失效广播 | 按队列长度扩 |

不拆独立 user-service：用户域被 auth 与 admin 共用，拆开引入跨服务事务。采用 monorepo 共享 `packages/go/domain`，运行时隔离。

`auth-service` 内部目录：

```
internal/
├── handler/       # HTTP 层：认证端点 + OIDC Provider + 联邦回调 + introspect
├── oidc/          # OIDC 核心：授权码 / PKCE / Refresh / JWKS / TokenClaims
├── federation/    # 外部 IdP 联邦（含社交登录 Provider）
├── usecase/       # login, register, sso, token, mfa, logout
├── policysnapshot/# 策略快照 + MQ 失效 + 版本对账（集中鉴权）
├── grpcserver/    # 权威 gRPC：ValidateToken / Authorize / GetSession 等
├── tenantadmission/ # 租户地域准入 + 配置缓存 + fail-closed
├── lockout/ captcha/ mfa/ sso/ sessionissue/ ...
└── domain/        # 复用 packages/go/domain 共享领域库
```

> 目录现状（2026-11-29 审查对齐）：最初设计中的 `protocol/` 目录实际落地为
> `oidc/` + `federation/`（分协议/分联邦实现），功能已覆盖且更清晰；不强行
> 重命名代码，仅在此记录命名差异。

---

## 4. 通用页面：品牌白标 + 固定响应式布局

**不做字段/布局 Schema 编排**（已确认布局不可定制），页面结构固定，通过 CSS 变量注入品牌配置，天然响应式（移动端/桌面端）。

### 4.1 品牌配置模型

```json
{
  "tenantId": "t_01J...",
  "productName": "XX 管理平台",
  "organizationName": "XX 科技",
  "logoUrl": "https://cdn.example.com/logo.svg",
  "faviconUrl": "...",
  "copyright": "© 2026 XX 科技 版权所有",
  "primaryColor": "#4F46E5",
  "background": { "type": "image", "url": "...", "overlay": 0.3 },
  "locale": ["zh-CN", "en-US"],
  "login": { "showRegister": true, "showForgotPassword": true, "captcha": "risk" }
}
```

存 `tenant_brandings(tenant_id, config_json, version, published_at)`；公开只读接口 `/api/v1/public/tenants/{tenant}/branding`，CDN 按 `tenant+version` 缓存；管理台提供表单 + 实时预览，草稿/发布分离。

### 4.2 渲染机制

- `pages-web` 启动时/切换租户时拉取品牌配置 → 写入 CSS 变量（`--brand-primary` 等）→ shadcn 组件消费。
- 布局固定但响应式：`grid` + 断点（`sm/md/lg`），移动端单列、桌面端左右分栏。
- 页面类型：`login` `register` `forgot-password` `reset-password` `mfa` `consent` `logout` `error`。
- `copyright` 固定渲染在页面底部，文案由租户配置，支持多语言；布局位置不可定制。
- 新增字段（如企业统一社会信用代码）走**平台版本升级**，不由租户配置——避免把简单定制变成配置系统负担。

### 4.3 管理台自举

`console-web` 是平台注册的 OIDC 客户端，登录跳转到托管页面。品牌配置的每次改动对管理台和所有产品同时生效，无重复实现。

---

## 5. SSO：平台核心特性

用户在同一浏览器登录产品 A 后，访问产品 B 无需再次输入凭据。

### 5.1 机制

1. **中央 SSO Session**：认证域下 HttpOnly Cookie（`Domain=.corp.com` 私有化 / `auth.example.com` SaaS），存 Redis，跨应用共享。
2. **静默认证**：产品 B 发起 `/authorize?prompt=none`，auth-service 检测有效 SSO Session → 直接签发 code（跳过登录页）；无 Session 返回 `login_required`，SDK 再引导跳转。
3. **授权确认（可选）**：租户级开关 `consent_required`，首次跨应用登录展示 consent 页。
4. **单点登出**：OIDC RP-Initiated Logout（前端登出）+ Back-Channel Logout（通知各应用清除本地会话）。
5. **会话管理**：管理台可查看活动会话、强制下线；用户自助登出其他设备。

### 5.2 注意事项

- 第三方 Cookie 受限：SaaS 下产品应用分布在主域时，SDK 静默续期采用**顶层导航 + prompt=none** 或 Refresh Token，不依赖三方 Cookie。
- SSO Session TTL 默认 12h（可配），Access Token 15min，Refresh Token 7d（轮换 + 重放检测）。

> **实现偏离（2026-11-29 全局审查，详见 `AUDIT-GAPS.md` P2-1/P2-2）**：静默认射、Session/Refresh 生命周期已实现；但标准 OIDC 单点登出（RP-Initiated `end_session_endpoint` / Back-Channel Logout）尚未实现，当前只有自定义 `POST /api/v1/sso/logout`。`nonce` 解析后未回传进 ID Token。Cookie 的 `Domain` 配置（`COOKIE_DOMAIN`）在 Go 代码中未引用，跨子域共享尚未真正生效。

---

## 6. 组织与 RBAC

### 6.1 组织模型

`tenant → org（树）→ user`：

```
orgs(id, tenant_id, parent_id, name, code, path, sort_order, status)
user_orgs(tenant_id, user_id, org_id, is_primary)   -- 用户可属多部门，一个主部门
```

`path` 用物化路径（如 `/1/12/135`），便于子树查询与权限继承。组织 CRUD 在管理台，支持拖拽排序/移动（移动时重算 path 与权限缓存）。

### 6.2 Casbin 组织维度

- 模型：`enforce(sub, dom, obj, act)`。
- `dom` 编码：`t:{tenantID}`（租户级）或 `t:{tenantID}/o:{orgID}`（组织级）。
- 角色绑定：`role_bindings(tenant_id, org_id, user_id, role_id, inherit)`；`inherit=true` 时对子组织生效。
- 权限继承：加载策略时按物化路径前缀把父组织角色展开到子组织域（避免运行时复杂 matcher），策略版本变更发 MQ 清缓存。
- 平台超管：`dom = system`，跨租户；租户超管：`dom = t:{id}`。
- 缓存 key：`iam:{tenant}:perm:{sub}:{dom}:{obj}:{act}`，带 policy version。

> **实现偏离（2026-11-29 全局审查，详见 `AUDIT-GAPS.md` P0-3 / P2-8）**：当前 `packages/go/rbac` 的 Casbin model 是 3 参数（`sub, obj, act`）+ 每组织一个 enforcer 实例，而非上表的 4 参数 `dom` 编码；组织继承在 check-time 按物化路径过滤（语义等价，无功能缺口）。**平台超管采用方案 A**：保留 role code `superadmin` 判定但明确全局语义——命中即放行任意租户资源（跨租户能力已实现），角色数据仍在带 FK 的 `role_bindings` 中，而非独立的 `dom=system` 域；这是在数据模型约束下的务实落地。逐元组权限缓存键未实现（内存 Enforcer 判定已够快），`dom` 契约与缓存键属于设计意图与现状的差距。

### 6.3 策略内存化与同步机制（已确认）

**Casbin 策略、租户配置、品牌配置、JWKS 全部放进程内存**，DB 为持久化源，MQ 负责失效/增量同步。理由：策略数据量小（几千~几十万条）、变更低频、enforce 高频；纯内存匹配零网络开销。Session 不放内存（见 §6.4）。

1. 实例启动：从 DB 全量加载策略到进程内 enforcer（按租户）。
2. 版本字段：`tenants.policy_version`（每次角色/权限/组织变更递增）、`tenant_brandings.version`、`jwks_keys.version`。
3. 变更广播：admin-apiserver 写 DB + version++ → MQ 发 `PolicyChanged{tenantID, version, changes}`。
4. 实例消费：增量 `addPolicy`/`removePolicy`；若本地版本落后则按租户重载；同步更新本地 version。
5. **定时对账**（默认 5 分钟）：比对 DB version 与本地 version，不一致则重载——防止 MQ 丢消息导致永久不一致。
6. 用户变更（停用、删除、改角色）同样发事件，使各实例清理相关会话与策略缓存。

**落地状态（2026-11-29 更新：集中鉴权）**：策略判定已全部收口到 auth-service，符合 §3「auth-service 负责策略执行」的服务边界。

- **auth-service（唯一鉴权入口）**：`internal/policysnapshot` 持有 `rbac.Enforcer`（`GormSource` 实现四个只读 Store 接口，直读策略表）+ 30s TTL + MQ `policy.changed` 失效。gRPC `Authorize(token, resource, action, org_id, attrs)` 从 token 解析身份（不接受调用方传 userID），依次验签 → 租户一致性 → 准入 → `UserActive` DB 直读 → **角色从策略快照读** → RBAC+ABAC Enforce；判定失败 503 fail-closed，策略不放行返回 `allowed=false` + 空 error_code。superadmin 在 Authorize 内直接放行（不依赖策略表就绪，供引导期使用）。响应带回 `roles`，供调用方做平台级门禁。`ValidateToken` 保留（服务间身份校验），角色同样来自策略快照的 `AllRolesForSubject`（按 userID 取全部绑定、含组织级，不经 Casbin 组织作用域），不再是 DB 直读。见 HANDOFF §4.30/§4.31。
- **admin-apiserver（只做管理 CRUD）**：`WithAuth` 改为单跳调 `Authorize`，一次拿回身份/角色/判定；判定结果随 request context 下传，`WithABAC` 的 `ContextChecker` 只读不联网。删除本地 `GormPolicyStore` / Enforcer / `GRPCAuthorizer` / `SnapshotFreshness` / MQ 失效订阅。策略变更后只经 `PolicyEventPublisher` 广播 `policy.changed`，由各 auth-service 实例失效快照。ABAC 策略表 CRUD 保留在 admin。见 HANDOFF §4.30/§4.31。
- **其他 apps**：同样经 gRPC `Authorize` 做资源鉴权；登录统一跳通用登录页，由 auth-service 认证并签发 token。

**用户状态不进策略快照**：`UserActive` 始终走 `StateReader` 的 DB 直读（auth-service 自有 `users` 表），保留"停用立即生效"这一已端到端验证的保证——它是认证状态，不是策略，不随策略内存化退化为最终一致。

**设计第 6 条「用户变更发事件清缓存」的实现偏离（2026-11-29 审查澄清）**：admin 仍发布 `user` 主题事件，但 auth-service 不订阅——用户状态靠 DB 直读即时生效、角色变更靠 `policy` 主题 + 版本对账，该事件当前无消费者，仅作未来扩展点（见 `AUDIT-GAPS.md` P1-5）。这条设计要求实际由「DB 直读 + policy 失效」替代，而非 MQ user 事件。

**已知偏差（实现与设计文档的差异，明确记录）**：

- `policy_version` 实际只在租户地域变更与 `TenantConfig` 更新时递增；角色绑定 / 权限 / 组织树变更**不递增**（也无角色写端点）。因此第 2/5 条的"版本对账"对 RBAC 策略变更**不生效**，策略快照的兜底是自身 TTL（30s）+ MQ 失效，而非 version 对账。租户配置的版本对账仍有效（`tenantadmission`）。
- MQ `policy.changed` payload 的 `Version` 目前硬编码 1，消费者只读 `Type`/`TenantID`，未做增量 `addPolicy/removePolicy`——失效走全量重载该租户快照。

**已确认的权衡（2026-11-28）**：策略变更将从实时生效退化为 **MQ 秒级最终一致**，此退化**可接受**；用户停用不走这条路径，仍实时生效。auth-service 无持久状态、可水平扩展：新实例启动自行从 DB 加载策略，MQ 每实例独立消费组保证广播到所有副本。

### 6.4 Session 存储决策（已确认：Redis）

Session / SSO Session / Refresh Token / auth code、验证码、限流计数器、密码错误锁定全部存 **Redis**，不放进程内存（**2026-11-29 已兑现**：生产 OIDC 不再装配内存 code/refresh store，全切 `onetime.Credential` + `RedisBackend`，并有源码级装配断言守护；见 HANDOFF §4.21）：

| 场景 | 纯内存方案 | Redis 方案 |
|---|---|---|
| 滚动发布 / Pod 重启 | 所有用户被踢下线 | 会话无感 |
| 多实例水平扩展 | 需 sticky session 或全量广播；新实例无数据 | 天然共享 |
| 实例宕机 | 该实例会话全丢 | 无影响 |
| 活动写入频率 | 每次活动更新 `last_active_at`，广播形成风暴 | 直接写，无广播 |

认证路径瓶颈是 bcrypt（约 200ms），Redis 一次 GET 亚毫秒级，优化 Session 存储对整体延迟影响可忽略。保持 auth-service 无状态是其水平扩展的前提。
- 可选优化（**不建议首期做**）：本地 L1 缓存 Session，短 TTL（2~5s）+ MQ 失效，只缓存读、写直达 Redis。
- Redis 故障降级：允许账密登录，用进程内租户/JWKS 缓存兜底，限流退化为本地令牌桶。

---

## 7. 身份标识与通知 Provider

### 7.1 双主标识

- `users(username, phone, email, ...)`，`phone` 与 `email` 均 unique（租户内），均可作为登录标识；登录时按格式自动识别。
- 注册需验证：手机号短信验证码 / 邮箱验证码；可配租户策略「必须验证其一/两者」。
- 用户名可选（默认用手机号），展示名、头像等基础字段齐备。

### 7.2 可插拔 Provider

```go
type SMSProvider interface {
    SendCode(ctx context.Context, phone, code string) error
}
type EmailProvider interface {
    SendCode(ctx context.Context, email, code string) error
}
```

- M1 实现阿里云短信 + 阿里云邮件推送。
- 配置 `SMS_PROVIDER=aliyun|tencent|smtp`，新增云厂商只需加 adapter，业务代码不变。
- 验证码存 Redis（`iam:{tenant}:code:{target}`），限频 + 尝试次数限制；发送事件异步走 worker，不阻塞认证请求。

---

## 8. 协议扩展性

M1 只实现 OIDC/OAuth2（Authorization Code + PKCE、Client Credentials、Refresh Rotation）。统一内部模型 `Identity → SSO Session → Claims → Token`；协议层只做入站解析与出站映射。

```go
type ProtocolAdapter interface {
    Authorize(ctx context.Context, req AuthRequest) (AuthResult, error)
    Exchange(ctx context.Context, req TokenRequest) (TokenSet, error)
}
```

`internal/protocol/` 预留 `saml/` `cas/` `ldap/` 目录与接口定义，后续接入不改 usecase 层。

---

## 9. 数据模型（核心表）

| 表 | 关键字段 |
|---|---|
| `tenants` | id, code, name, status, domain, storage_mode, auth_policy, password_policy, **policy_version** |
| `orgs` | id, tenant_id, parent_id, path, name, code, sort_order |
| `users` | id, tenant_id, username, phone, email, password_hash, status, mfa_enabled, last_login_at |
| `user_orgs` | tenant_id, user_id, org_id, is_primary |
| `identities` | tenant_id, user_id, provider, external_id（预留联邦身份） |
| `roles` / `permissions` / `role_bindings` | tenant_id, org_id, code, resource, action, inherit |
| `apps` | tenant_id, client_id, secret_hash, redirect_uris, grant_types, allowed_origins |
| `tenant_brandings` | tenant_id, config_json, version, published_at |
| `sessions` / `sso_sessions` / `refresh_tokens` / `auth_codes` | tenant_id, user_id, hash, expires_at |
| `audit_logs` | tenant_id, actor, action, target, ip, created_at |
| `webhooks` | tenant_id, url, events, secret |

所有租户表带 `tenant_id` 与复合索引 `(tenant_id, ...)`；迁移用 Goose/Atlas，与代码同仓。

---

## 10. 基础设施抽象

```go
type Store interface { Tenant(ctx context.Context) ... }       // GORM, MySQL/Postgres 方言
type Cache interface { Get/Set/Del(ctx, key, val, ttl) ... }   // go-redis
type Queue interface { Publish/Subscribe(ctx, topic, event) }  // rabbitmq / kafka / redis-stream
```

驱动由配置选择：`DB_DRIVER=postgres|mysql`、`MQ_DRIVER=rabbitmq|kafka|redis`。业务代码只依赖接口。密码哈希 bcrypt cost ≥ 12（可选 Argon2id），密钥 KMS/AES-GCM 加密，不落日志。

**存储分层**（见 §6.3/§6.4）：Redis 存有状态的热数据（Session、验证码、限流）；进程内存存只读的策略快照（Casbin、租户配置、品牌、JWKS），DB 持久化 + MQ 失效 + 版本对账。由 `packages/go/platform/cache` 封装 L1（进程内 LRU）+ L2（Redis）两层与失效广播。

---

## 11. SDK 与 CLI

| 包 | 能力 |
|---|---|
| `@iam/sdk-js` | OIDC PKCE、Token 存储/刷新、`prompt=none` 静默登录、租户发现 |
| `@iam/sdk-react` | `<IamProvider>`、`useAuth()`、路由守卫；`AuthTransaction` 提交事务深模块（`submit(intent)` 三态，含 needs_mfa 分支，2026-11-29 落地，见 HANDOFF §4.22；needs_mfa 后端协议待定稿） |
| `@iam/ui` | shadcn 品牌组件（租户自托管页面可选复用） |
| `iam-sdk-go` | 本地 JWKS JWT 校验中间件、introspection、tenant/org context |
| `iamctl` | 租户初始化、client 注册、品牌配置 pull/push、migrate、secret rotate |

`iamctl` 支持配置即代码：租户把品牌配置纳入自己仓库，GitOps 管理。

> **实现偏离（2026-11-29 全局审查与修复，详见 `AUDIT-GAPS.md` P0-2 / P1-6）**：上表是目标能力清单。Go SDK 已补 `Authorizer`（gRPC `Authorize`/`ValidateToken`，可选 mTLS）与 `examples/sdk-authorize` 示例，§3 在**服务端 app** 层已贯通。仍未实现：本地 JWKS 验签中间件、introspection；JS/React SDK 因浏览器无法直连 gRPC，需 HTTP introspect 端点（P1-6）+ CORS（P2-6）+ 限流（P2-3）后才能封装，前端层尚未贯通。

---

## 12. 安全与合规基线（推荐值）

| 项 | 基线 |
|---|---|
| 审计日志 | 在线 180 天，冷归档 2 年（租户可配） |
| 密码 | bcrypt cost 12 / Argon2id；不强制 90 天更换（NIST），等保场景可开关 |
| 登录保护 | 5 次失败锁定 15 分钟；风险触发验证码 |
| 传输 | 全站 HTTPS + HSTS |
| 存储 | 手机号/邮箱加密存储（AES-GCM）或脱敏展示；密钥 KMS 管理 |
| 会话 | Access 15min / Refresh 7d（轮换+重放检测）/ SSO 12h |
| Web | PKCE 强制、禁用 implicit、state/nonce、HttpOnly+Secure+SameSite Cookie |
| 开发 | 参数化 SQL、输入白名单、输出编码、日志脱敏、生产关闭详细错误 |
| 对齐 | 等保二级：身份鉴别、访问控制、安全审计、数据完整性与保密性 |

---

## 13. Monorepo 目录

```
iam/
├── apps/
│   ├── auth-service/        # Go 认证服务（热路径）
│   ├── admin-apiserver/     # Go 管理 API
│   ├── worker/              # Go 异步消费者
│   ├── console-web/         # React 管理台（不定制）
│   └── pages-web/           # React 托管通用页面（品牌白标、响应式）
├── packages/
│   ├── go/
│   │   ├── domain/          # 租户/组织/用户/权限领域模型
│   │   ├── platform/        # db/cache/mq 抽象与实现
│   │   ├── rbac/            # Casbin 封装（组织维度）
│   │   ├── notify/          # SMS/Email Provider（阿里云等）
│   │   └── sdk/             # Go SDK
│   ├── sdk-js/  sdk-react/  ui/  cli/
├── api/                     # OpenAPI 规范
├── migrations/              # Goose/Atlas 迁移
├── configs/                 # saas/private profile、docker-compose、Helm
└── docs/                    # 本文档及后续 ADR
```

---

## 14. 演进路线

| 阶段 | 范围 |
|---|---|
| M1 | 租户+组织模型、OIDC/账密、托管通用页面（品牌白标）、SSO 静默认证与单点登出、用户/角色/应用/品牌管理、Postgres+Redis、阿里云通知、Go/JS SDK、iamctl |
| M2 | MFA、审计中心、Webhook、RabbitMQ 抽象、组织树权限继承完善、私有化 Helm 包 |
| M3 | 全部完成：SAML/CAS/LDAP/社交 IdP + 标准 SCIM 2.0、WebAuthn、Kafka/Redis 队列适配、MySQL 适配 |
| M4 | 细粒度 ABAC、运营分析基础、企业定制基础、多区域地域亲和 **已完成**（2026-11-28）；跨区复制/流量调度/故障切换属部署拓扑，待云厂商方案确定 |

---

## 15. 下一步

设计已定稿。可立即进入 M1 工程落地：

1. 搭建 monorepo 骨架（Go workspace + pnpm workspace + docker-compose）。
2. 定义 OpenAPI 规范与数据库迁移（租户/组织/用户/RBAC/应用/品牌/Session）。
3. 实现 auth-service 的 OIDC 核心 + 托管页面登录闭环。
4. 管理台最小集 + SDK/CLI 雏形。

如需调整优先级或范围，告诉我即可。

---

## 16. 常见 IAM 议题补充（讨论底稿）

> 标注说明：**【需拍板】**影响数据模型或协议设计；**【推荐默认】**无异议即按此实现；**【远期】**后续阶段再议。

### 16.1 会话与设备策略（回应"同设备是否只允许一个登录"）

**【已确认 v0.3】** 不做一刀切硬限制——浏览器多标签、多浏览器、Web 与 App 同时在线都是正常场景。**租户设置默认策略与允许范围，终端用户可在个人中心自行配置**（如 `multi ↔ latest_only`），设备指纹分模块逐步实现。策略矩阵：

| 策略 | 含义 | 适用 |
|---|---|---|
| `multi`（默认） | 允许多设备在线，限制并发会话总数（默认 10，超出踢最旧） | 一般企业应用 |
| `latest_only` | 新登录踢掉该用户所有旧会话 | 高安全 / 财务系统 |
| `one_per_device` | 同一 `device_id` 新登录踢旧会话，不同设备互不影响 | 中等安全，需设备指纹 |

- 设备识别：客户端首次登录生成 `device_id`（UUID，存本地），服务端记录 `fingerprint_hash`（UA/时区/语言等，需隐私合规评估）、`last_ip`、`last_active_at`。
- 租户级配置 `login_policy`：`max_sessions`、`session_policy`、`idle_timeout`、`absolute_timeout`、`remember_me`。
- 用户自助「活动设备」列表 + 手动下线；管理台可强制下线、全局登出。
- 数据模型：`sso_sessions` 增加 `device_id` / `fingerprint_hash` / `last_active_at` / `status` 字段。

**【已确认 v0.3】** 默认 `multi`（上限 10）；租户可配允许范围；用户可自行调整；`device_id` 记录 M1 做，指纹采集与 `one_per_device` 后续模块做。

### 16.2 账号生命周期

- **【需拍板】** 注册方式：开放注册 / 邀请制 / 管理员创建 / 审批制（建议默认"管理员创建 + 可选开放注册"）。
- **【推荐默认】** 软删除 + 数据保留期（默认 180 天）；账号停用即时失效所有会话；离职停用对接 SCIM/HR 同步（M3）。
- **【推荐默认】** 用户自助：改密、改绑手机/邮箱（需原凭据 + 新凭据双重验证）、找回账号；首登强制改密（可配）。
- **【推荐默认】** 锁定后自助解锁走验证码，或管理员解锁；解锁事件进审计。

### 16.3 凭据与密码

- **【已确认 v0.3】** 密码策略：长度 ≥ 8，复杂度可配，禁止最近 5 次重用，弱密码黑名单，无强制 90 天更换。
- **【已确认 v0.3】** 密码泄露检测：本地弱密码/常见泄露密码哈希集（离线可用）+ 可选 HIBP k-anonymity（默认关，私有化兼容）。
- **【已确认 v0.3】** 错误锁定：默认 5 次失败锁定 15 分钟，次数/时长/递增倍数租户可配；锁定事件进审计并通知用户；支持管理员解锁与自助验证码解锁。
- **【已确认 v0.3】** 重置 Token 一次性、15 分钟有效、用后即焚；重置成功自动踢下线所有会话并通知用户。
- **【已确认 v0.3】** 哈希算法支持配置切换（bcrypt → Argon2id），登录成功时按需透明升级哈希。

### 16.4 MFA（M2 阶段，但数据模型预留）

- **【推荐默认】** 因子：TOTP、短信、邮件、WebAuthn（M3）；备用恢复码（10 个，一次性）。
- **【需拍板】** 强制 MFA 的粒度：租户级 / 组织级 / 角色级？建议支持租户级 + 组织级，按角色预留。
- **【推荐默认】** 风险触发 MFA：新设备、异地 IP、敏感操作时要求二次验证；绑定/解绑 MFA 需已登录 + 密码/短信复核。

### 16.5 风控与账号枚举防护

- **【推荐默认】** 限流三维：IP、账号、租户；递增延迟 + 验证码；异地登录告警（纯规则，不上 ML）。
- **【已确认 v0.3】** M1 自建图形验证码（Go 生成 PNG + Redis 校验，5 分钟有效），实现 `CaptchaProvider` 接口；阿里云无痕/滑块作为后续 adapter，配置切换。触发时机：登录失败 N 次后、注册、找回密码、改绑、高风险操作。
- **【重要·推荐默认】** **账号枚举防护**：
  - 登录失败统一返回"账号或密码错误"，不区分账号是否存在。
  - 注册/改绑/找回密码无论账号存在与否返回相同提示，发送动作异步化以抹平耗时差异。
  - 错误日志不记录明文账号与密码。

### 16.6 授权进阶：数据权限（企业系统高频需求）

功能权限（RBAC）之外，企业系统普遍需要"**只能看本部门及子部门数据**"这类数据范围控制。

- **【需拍板】** IAM 是否提供数据权限能力？建议提供**标准数据范围模型**，IAM 不持有业务数据，只下发范围声明，由业务系统 SDK 执行过滤：
  - `ALL` / `DEPT` / `DEPT_AND_CHILD` / `SELF` / `CUSTOM`
  - 结合组织物化路径 `org.path` 生成过滤条件（如 `org_id IN (子部门集合)`）。
- **【远期】** 权限申请审批流、临时提权（带过期时间）、职责分离 SoD、委托代办、ABAC/ReBAC。

### 16.7 审计与合规

- **【推荐默认】** 审计日志防篡改（哈希链）、不可删除；敏感操作二次确认；登录/登出/权限变更/品牌发布全量记录。
- **【推荐默认】** 用户协议与隐私政策版本化，记录同意时间/IP（consent 留痕），页面可配。
- **【远期】** 合规报表导出、GDPR 数据导出与遗忘权流程。

### 16.8 联邦与协议（预留，M3 落地）

- **【推荐默认】** 支持 IdP 发起与 SP 发起 SSO；JIT 首次登录自动建号（可关）；Claim → 本地属性/角色映射配置化。
- **【推荐默认】** 同一自然人多 IdP 账号可通过已登录态绑定关联到同一 `user_id`。
- **【重要·推荐默认】** **签名密钥轮换**：JWKS 多 key 并存（`kid` 区分），90 天轮换，旧公钥保留至所有 Token 过期；SDK 缓存 JWKS 并支持失败重试与应急吊销。
- **【已确认 v0.3】** 权限变更生效：Token 带 `policy_version`，变更时递增，业务 SDK 检测版本后强制刷新 Token。

### 16.9 租户运营与配额

- **【推荐默认】** 租户级配额：用户数、应用数、API QPS、短信/邮件条数；超限告警与限流。
- **【推荐默认】** 平台默认配置 → 租户覆盖的继承链；租户数据导出（JSON/CSV）与停用后归档。
- **【远期】** 租户自助开通/降级、平台运营后台（区别于租户管理台）。

### 16.10 可用性与运维

- **【已确认 v0.3】** 降级策略：Redis 故障时允许账密登录（进程内租户/JWKS 缓存兜底，限流退化为本地令牌桶）；短信/邮件失败异步重试不阻塞注册。详见 §6.4。
- **【推荐默认】** 策略/品牌配置发布走版本号 + MQ 广播失效；多实例最终一致（秒级）。
- **【远期】** 异地多活、单元化；认证服务跨区部署。

### 16.11 体验细节

- **【推荐默认】** 国际化（zh-CN / en-US）、无障碍 WCAG 2.1 AA、错误码规范（人可读 + 机器码）。
- **【推荐默认】** Webhook 签名（HMAC）、指数退避重试、死信队列；`iamctl` 提供 Webhook 调试命令。

---

### 确认结论（汇总 · v0.3）

| # | 议题 | 定稿 |
|---|---|---|
| 1 | 设备会话策略 | 租户设默认与允许范围，**用户可自行配置**；默认 `multi` + 上限 10 |
| 2 | 设备指纹 | 做，但分模块逐步实现：`device_id` M1，指纹采集 + `one_per_device` 后续 |
| 3 | 注册方式 | 管理员创建 + 可选开放注册 |
| 4 | 密码泄露检测 | 做（本地离线库 + 可选 HIBP）；同时做多次错误锁定策略 |
| 5 | 验证码 | M1 自建图形验证码，Provider 化预留阿里云（不首期接入） |
| 6 | 强制 MFA 粒度 | 租户级 + 组织级 |
| 7 | 数据权限 | IAM 提供范围声明 + SDK，业务侧执行过滤 |
| 8 | 权限变更生效 | Token 带 `policy_version`，SDK 检测后强制刷新 |
| 9 | Redis 故障降级 | 允许账密登录（本地缓存兜底），通知类异步重试不阻塞 |

---

## 17. M1 模块拆解（逐模块实现）

按依赖关系逐个交付，每个模块可独立验收：

| 序 | 模块 | 交付内容 | 依赖 |
|---|---|---|---|
| 0 | 工程骨架 | monorepo（`go.work` + pnpm workspace）、docker-compose、saas/private 配置 profile、CI 基础 | — |
| 1 | 数据模型与迁移 | tenants/orgs/users/user_orgs/apps/roles/permissions/role_bindings/tenant_brandings/sso_sessions/audit_logs 建表；仓储层 tenant 强制注入 | 0 |
| 2 | 租户与组织 | admin-apiserver 租户/组织 CRUD、组织树物化路径维护、管理台页面 | 1 |
| 3 | 用户与账号生命周期 | 用户 CRUD、管理员创建、软删除/停用、双标识、个人中心（改密/改绑/活动设备/会话策略） | 2 |
| 4 | 认证核心 | 账密登录/注册、图形验证码、密码泄露检测、错误锁定、账号枚举防护 | 1, 3 |
| 5 | OIDC Provider | `/authorize` `/token` `/userinfo` `/jwks` `/logout`、PKCE、Refresh 轮换、Client 管理 | 4 |
| 6 | SSO | 中央 SSO Session、`prompt=none` 静默认证、单点登出、用户会话策略生效 | 5 |
| 7 | 托管通用页面 | pages-web 登录/注册/改密/找回（MFA 占位）、品牌白标注入、响应式、管理台品牌配置 | 5 |
| 8 | RBAC | Casbin 组织维度、角色权限 CRUD、数据权限范围声明 SDK | 2, 3 |
| 9 | SDK 与 CLI | sdk-js / sdk-react / sdk-go 基础能力、iamctl 基础命令 | 5 |
| 10 | 审计与通知 | 审计事件、worker、短信/邮件 Provider（阿里云预留）、Webhook 基础 | 1 |

> 模块 4–7 构成最小登录闭环，是最优先打通的主链路；模块 8–10 随后并行补齐。

### 模块 0 / 1 实施状态

- **模块 0（工程骨架）已完成**：go.work + pnpm workspace、三服务 + CLI 骨架、saas/private 配置 profile、docker-compose、前后端最小应用。
- **模块 1（数据模型与迁移）已完成**：
  - `migrations/postgres/000001_init.{up,down}.sql` 与 `migrations/mysql/000001_init.{up,down}.sql`（12 张表，含 `tenants.policy_version`；Session 类数据不建表，存 Redis）。
  - `packages/go/domain`：租户/组织/用户/角色/权限/应用/品牌/身份/审计实体 + 上下文工具（租户/用户/组织注入、系统调用标记）。
  - `packages/go/platform/db`：`Store.Query(ctx, spec)` 强制 `tenant_id` 过滤（构造子 `Tenant()`/`TenantOf(ctx,table)`/`System(reason)`，字段私有、表限定正则校验、System reason 必填），`ResolveTenant` 守卫可独立测试；**旧的 `Store.Scoped`/`Store.Raw` 导出已删除**（2026-11-29 深化，见 HANDOFF §4.22），全仓生产 `.Raw(`/`.Scoped(` 为 0；单元测试已通过。
  - `packages/go/platform/cache`：L1 内存 + L2 Redis 双层缓存（`Layered`）、RedisOnly（Session/验证码）、MQ 失效接口。
  - `packages/go/platform/mq`：`Event` 信封与事件类型常量、`Queue` 接口；适配器见本文件后续小节（`memory` / `rabbitmq` / `kafka`）。
  - 验证：`go build` / `go vet` / `go test` 全模块通过。双方言迁移脚本已在 PG18 与 MySQL 26.10 上实机验证升级 + 回滚。

- **模块 2（租户与组织管理）已完成**：
  - `admin-apiserver` 分层：`internal/response`（统一响应 + 错误码）、`internal/repository`（接口 + GORM 实现 + 内存桩）、`internal/service`（TenantService/OrgService）、`internal/handler`（ServeMux 路由 + httptest 集成测试）、`cmd`（真实 HTTP 服务启动 + 优雅关闭）。
  - 组织树物化路径（`internal/repository/orgpath`）：RootPath/ChildPath/Depth/IsDescendantOf/Reparent/RewriteDescendantPath 纯函数。
  - 组织约束：创建校验父节点与深度上限（8）、移动防环（不能移到自己或后代下）并批量重写后代 path、删除检查子组织与用户占用。
  - 端点：`POST/GET /api/v1/tenants`、`GET/PATCH/DELETE /api/v1/tenants/{id}`；`POST/GET /api/v1/orgs`、`GET /api/v1/orgs/{id}`、`PATCH /api/v1/orgs/{id}/move`、`GET /api/v1/orgs/{id}/descendants`、`DELETE /api/v1/orgs/{id}`（组织端点要求 `X-Tenant-ID` 头）。
  - 租户隔离：`GormOrgRepository` 等仓储全部经 `Store.Query(ctx, spec)` 注入 `tenant_id`（`TenantOf` 对 JOIN 显式表限定，消除 HANDOFF §292 歧义故障）；系统级查询经 `System(reason)` 豁免（内部 `WithSystemCall`）；LIKE 前缀全部参数绑定。`Store.Raw`/`Store.Scoped` 已不再是公开接口（2026-11-29，HANDOFF §4.22）。
  - **测试**：41 个测试函数覆盖响应格式、错误处理、物化路径、仓储约束、Service 业务规则、Handler 全链路 CRUD。全量 `go test` 通过。
  - 注意：admin-apiserver 的 go.mod 用 `replace` 指向本地 workspace 模块路径，避免 `go get @latest` 解析私有 GitHub 路径失败。

- **模块 3（用户与账号生命周期）已完成**：
  - `repository`：UserRepository 接口 + GORM 实现（双标识查询、软删除、组织关联批量替换）+ 内存测试桩。
  - `service/password.go`：密码策略（长度/大小写/数字/符号/离线泄露字典）、bcrypt cost 12 哈希与校验、哈希透明升级判定。
  - `service/user_service.go`：用户创建（双标识格式+唯一性校验、密码强度、可选组织分配）、查询、更新、启用/停用（发事件）、管理员解锁、软删除、修改密码（验旧+强度+事件）、改绑手机/邮箱、组织关联（主部门校验+去重）。定义 `EventPublisher` 接口供模块 10 的 MQ 实现注入。
  - `handler`：13 个用户端点（CRUD/status/unlock/password/phone/email/orgs/org-users），全部经 `X-Tenant-ID` 租户注入。
  - **测试**：新增 37 个测试函数，累计 72 个；覆盖密码策略全部分支、bcrypt 哈希、双标识唯一性、改绑、事件发布、组织分配与全链路 HTTP CRUD。全量 `go build`/`go vet`/`go test` 通过。
  - 注意：Handler 测试中 orgSvc 与 userSvc 必须共享同一内存仓储实例，否则用户看不到组织（已修正并注释）。

- **模块 4（认证核心）已完成**：
  - 共享响应包提取到 `packages/go/platform/response`，两个服务统一引用。
  - `auth-service/internal/captcha`：标准库生成 PNG 图形验证码（5x7 点阵字模 + 干扰线），`Store` 接口 + 内存实现，一次性消费、大小写不敏感。
  - `auth-service/internal/lockout`：失败计数与锁定策略（默认 5 次锁 15 分钟、递增倍数、24h 上限），`Store` 接口 + 内存实现。
  - `auth-service/internal/usecase`：AuthUsecase 登录（账密校验、账号枚举防护——不存在/停用/密码错统一返回同一错误、锁定检查、失败 3 次后验证码、成功后清零计数）、注册（双标识唯一性、密码强度）、GormUserStore（租户隔离查询）。
  - `auth-service/internal/handler`：`POST /api/v1/auth/login`、`/register`、`GET /api/v1/auth/captcha`（返回 PNG + `X-Captcha-ID` 头），均要求 `X-Tenant-ID`。
  - **测试**：累计 100 个测试函数，全量 build/vet/test 通过。
  - **真实 Postgres 端到端验证通过**：迁移脚本在 PG18 容器（`pgvector`）执行成功，12 张表与 `policy_version` 就位；启动 auth-service 实测注册（201）+ 登录（200）。过程中发现外键约束需先建租户（符合预期设计），已记录。
  - 注意：验证码与锁定存储当前为进程内实现（模块 4 临时方案），生产需换 Redis 实现以支持多实例共享（见 §6.4 存储分层）。
  - **后续已升级**：模块 5 开始时已实现 Redis 版存储（`captcha.RedisStore` 用 GETDEL 原子消费、`lockout.RedisStore` 用 Hash + 事务管道），main.go 通过 `REDIS_ADDR` 接入；真实 Redis 集成测试通过。

- **模块 5（OIDC Provider）已完成**：
  - `internal/oidc/keys.go`：RSA 2048 密钥环、多 key 并存 + `kid`（支持 90 天轮换）、RS256 JWT 签发、标准 JWKS 输出。
  - `internal/oidc/flow.go`：Authorization Code + PKCE（S256）、授权码一次性消费、Refresh Token 轮换 + **重放检测自动撤销该用户**（经 `credentialrevocation`，见 HANDOFF §4.21）。**CodeStore/RefreshStore 生产已改用 Redis**（`onetime.Credential` + `RedisBackend`，2026-11-29 兑现 §6.4 决策，不再有内存实现生产装配）；refresh 轮换读侧强制校验 C3 user marker（唯一真相源），查询失败 fail-closed 503。
  - `internal/oidc/verify.go`：本地 JWT 验签与 exp/iss 校验（供 SDK 与 userinfo 复用）。
  - `internal/handler/oidc_handler.go`：5 个端点——`GET /.well-known/openid-configuration`、`GET /oauth2/jwks`、`GET /oauth2/authorize`（简化版直接用账密，模块 6 改 SSO Session）、`POST /oauth2/token`（authorization_code / refresh_token）、`GET /oauth2/userinfo`（Bearer 验签）。`GormClientReader` 校验 client_id 与 redirect_uri。
  - `CombinedRouter` 把认证端点与 OIDC 端点挂到同一进程。
  - 环境变量：`AUTH_ISSUER`（默认 `http://localhost{AUTH_ADDR}`）。触发验证码的失败次数阈值**没有环境变量**：唯一来源是租户配置 `LoginPolicy.CaptchaAfter`（默认 3，设 0 表示禁用），由 `tenantadmission` 准入 seam 提供。
  - **测试**：累计 122 个测试函数；含 OIDC 全链路 httptest（discovery → authorize → token → userinfo → refresh）。
  - **真实端到端验证通过**：连真实 Postgres + Redis，curl 实测 discovery/JWKS → authorize（302 + code + state）→ token（RS256 JWT）→ userinfo（Bearer 验签）→ refresh 轮换，全部成功。
  - 本地开发：`docker-compose.dev.yml` 使用已预下载镜像（pgvector:pg18 / mysql:latest / redis:latest / rabbitmq:latest / apache/kafka / mongodb）。

- **模块 6（SSO + 租户可配置策略）已完成**：
  - **租户可配置策略**（用户诉求）：`packages/go/domain/tenant_config.go` 定义 `AuthPolicy`（含 `sso_enabled` 开关、`sso_session_ttl`、`allow_register`）、`PasswordPolicy`（长度/复杂度/泄露检测全部可配）、`LoginPolicy`（验证码阈值/锁定阈值/时长/递增倍数）。空配置或 `{}` 用安全基线默认值；部分字段缺失自动补齐。
  - 管理端点：`GET/PUT /api/v1/tenants/{id}/config`，更新时校验策略合法性并递增 `policy_version`。创建租户时写入默认 JSON 配置。
  - **配置新鲜度与准入（2026-11-29 统一，见 HANDOFF §4.20；2026-11-30 去可选化，见 HANDOFF §4.23）**：auth-service 的 `tenantadmission.Service` 在每次 `Admit` 时轻量查询 `policy_version` 与 L1 缓存对账，不一致即重载，另有 30s TTL 兜底与 `Invalidate` 主动失效——MQ 失效消息丢失也能在下次请求生效（落实 §6.3 的版本对账）。**DB 故障且缓存过期时 fail-closed 返回 503 `STATE_UNAVAILABLE`，不再降级用默认值放行**（安全不变量优先；旧的「DB 故障降级用缓存或默认值」已废弃）。跨区返回 403 且在四个认证入口统一生效、不可降级。region 变更由管理端递增 `policy_version` 触发对账，属最终一致（非实时）。
  - **准入是唯一 port 且构造必需（2026-11-30）**：`TenantAdmission` 是租户配置/地域/策略版本的**唯一** seam，并行存在的第二个配置读取 port 已删除。全部消费者（`AuthUsecase`、`oidc.Flow`、`passwordreset.Service`、`grpcserver.Server`、`CaptchaRouter`、`PublicRouter`、`OIDCRouter`）在**构造函数**上要求 admission，nil 属装配错误并启动期 panic；因此代码里不存在 `admission != nil` 这类分支，`Admit` 的 403/503 只能原样上抛。`policy_version` 也只有一个来源（`Admission.PolicyVersion()`）与一处归一化（`0 → 1` 在 module `Admit` 出口），gRPC 侧不再为「查不到版本」保留沿用 token 旧值的回退。`GET /api/v1/captcha` 与 `GET /api/v1/public/tenants/:t/config` 这两个只读端点同样 fail-closed：**返回 503 而不是默认策略**（改动前它们会退到 `image` 模式 / 默认策略，渲染出与租户真实策略不符的表单，提交后仍会被拒——错误信息比 503 更差）。
  - `AuthUsecase` 经准入 seam 取策略：注册开关、密码强度、验证码阈值全部按租户配置执行，无「配置未注入则用默认值」的降级路径。
  - **SSO 实现**（`internal/sso`）：中央 Session 存 Redis（key `iam:sso:{tenant}:{sid}`，user 索引 Set 便于批量撤销）、滑动续期、HttpOnly Cookie（`iam_sso`）、单点登出撤销全部会话。
  - SSO 端点：`POST /api/v1/sso/login`（创建 Session）、`POST /api/v1/sso/logout`（单点登出）。`authorize` 支持 `prompt=none` 静默认证：无有效 Session 返回 `error=login_required`，有 Session 直接签发 code。
  - **测试**：累计 145 个测试函数，全量 build/vet/test 通过。
  - **真实端到端验证**：PG+Redis 下实测——SSO 登录写 Cookie + Redis Session；`prompt=none` 无 Cookie 返回 login_required、带 Cookie 直接签发 code；租户关闭 SSO 后 login 返回 403；密码策略改为 12 位后 11 位被拒、16 位成功。开关与策略均**即时生效无需重启**。
  - **MySQL 迁移实测通过**：MySQL 26.10.0 容器执行 `migrations/mysql/000001_init.up.sql` 成功，12 张表全部创建。至此 PG18 与 MySQL 8+ 双方言迁移均已实机验证。
  - **access token 即时撤销（2026-11-28；2026-11-29 深化）**：token 增加 `jti`/`sid`；Redis 保存 jti 单点撤销与 sid/user 级撤销时间点；SSO 登出、`/oauth2/revoke`、管理面停用/删除/改密（经 gRPC `RevokeUserTokens`）均使旧 token 立即失效，撤销后重新登录的 token 不受影响。登出增加 Cookie/Bearer 身份校验，防止伪造 `X-User-ID` 把他人下线。**撤销编排已收进 `credentialrevocation` 深模块（HANDOFF §4.21）**：调用方只声明「主体已作废」并原样上抛错误；关键步骤失败 fail-closed 503 且不落库，非关键失败内部聚合；改密/停用等改为 revoke-before-write，旧的 `_ =`/warn-only 吞错全删。详见 HANDOFF §2.3、§4.21。
  - **登录阶段强制 MFA（needs_mfa 端到端，2026-11-29）**：密码正确但用户 `MFAEnabled || RequireMFA` 时，`Login`/`ssoLogin` 返回 401 `NEEDS_MFA` + `mfa_token`（不签 token）；`POST /api/v1/auth/mfa/verify` 接受 `{code, mfa_token?}`，有 token 时经 `mfachallenge` 深模块（复用 C2 `onetime`）原子消费挑战、跨租户校验、验证因子后建立 SSO Session + Cookie；无 token 维持既有 Session step-up。挑战 TTL 300s、重放拒绝、存储不可用 503 fail-closed。设计见 `docs/needs-mfa-design.md`，详见 HANDOFF §4.22。

- **依赖选型（GitHub 实测调研，2026-11-28）**：
  | 功能 | 选定依赖 | Stars | License | 理由 |
  |---|---|---|---|---|
  | JWT/JWK | lestrrat-go/jwx/v3 | 2447 | MIT | 最活跃 JOSE 实现，替换手写 RSA 签名/JWKS |
  | OIDC 流程 | 自研（保留） | — | — | zitadel/oidc 的 Storage 接口 32KB+ 单租户假设，与多租户动态配置冲突；fosite 近一年未更新 |
  | OIDC SDK Discovery | zitadel/oidc/v3 | 1929 | Apache-2.0 | OpenID Foundation 认证，用于客户端 discovery |
  | 字符验证码 | mojocn/base64Captcha | 2363 | Apache-2.0 | 图形模式 |
  | 行为验证码 | wenlng/go-captcha/v2 | 2486 | Apache-2.0 | 点选模式，资源用代码生成避免外部文件 |
  | MFA/TOTP | pquerna/otp | 2979 | Apache-2.0 | RFC 6238 事实标准 |
  | 邮件 | wneessen/go-mail | 1514 | MIT | 活跃维护 |
  | RBAC | apache/casbin | 20515 | Apache-2.0 | 行业标准 |
  | CLI | spf13/cobra | — | Apache-2.0 | Go CLI 事实标准 |
  - **双模式验证码**：租户 `AuthPolicy.CaptchaMode`（image/behavior）配置默认模式，前端 `?mode=` 可覆盖。`GET /api/v1/captcha` 返回 Challenge JSON，`POST /api/v1/captcha/verify` 校验（图形验字符 / 行为验点击坐标容差 15px）。

- **模块 8 组织树权限继承完善（2026-11-28）**：
  - `packages/go/rbac/enforcer.go`：新增 `CheckInOrg` / `RolesForSubjectInOrg`，策略快照按「租户 + 组织作用域」缓存；`Check` 保留原租户级语义。
  - 继承规则：租户级绑定在所有组织生效；组织级绑定在绑定组织本身生效；`RoleBinding.Inherit=true` 且目标组织是绑定组织的后代（按物化路径 `/root/child/...` 判断）时继承。兄弟组织、祖先方向不生效；无路径信息时 fail closed。
  - 角色继承：可选 `RoleHierarchyStore`（子角色→父角色）映射为 Casbin `g` 关系，带环检测；`OrgTreeStore` / `RoleHierarchyStore` 均为可选接口，不实现时退化为仅精确组织绑定。
  - `org_inheritance_test.go` 新增 11 个测试覆盖上述规则；10 个 Go 模块全量 build/vet/test 通过。详见 `docs/HANDOFF.md` §4.1。
  - 尚未接入生产 GORM `PolicyStore`（`permissions` 与 `roles` 缺 `role_permissions` 关联表）和 HTTP 鉴权中间件，属于后续工作。

- **审计中心 / Webhook 消费端 worker 已完成（2026-11-28）**：
  - `apps/worker/internal/consumer`：`Dispatcher` 分发 `audit.logged`、`notification.send`、`webhook.deliver`；审计落 `audit_logs`（SHA-256 哈希链 + `event_id` 幂等键 + 租户上下文隔离），通知走 Mailer，Webhook 走 HMAC-SHA256 签名 POST + 指数退避重试；审计落库后自动按租户订阅扇出 Webhook。
  - `packages/go/platform/mq/memory.go`：进程内 `MemoryQueue`（本地/测试用）；跨进程适配器见 §17 后续小节（RabbitMQ/Kafka）。
  - `apps/worker/cmd/worker/main.go`：真实 worker 启动、订阅三主题、优雅关闭；`migrations/{postgres,mysql}/000002_audit_event_id.{up,down}.sql` 增审计幂等键。
  - 限制：默认内存队列不跨进程；可用 `MQ_DRIVER=rabbitmq|kafka` 切换真实适配器（见下文）。详见 `docs/HANDOFF.md` §4.2。

- **阿里云短信 Provider 已完成（2026-11-28）**：
  - `packages/go/platform/sms`：`Sender` 接口、`NoopSender` 与 `AliyunSender`（阿里云 RPC 签名 v1.1 / HMAC-SHA1 直连 `SendSms`，无 SDK 依赖）；`notify.Notifier` 与 worker `Dispatcher` 均已支持 `channel=sms`。
  - 环境变量：`ALIYUN_SMS_ACCESS_KEY_ID` / `ALIYUN_SMS_ACCESS_KEY_SECRET` / `ALIYUN_SMS_REGION_ID` / `ALIYUN_SMS_SIGN_NAME` / `ALIYUN_SMS_TEMPLATE_CODE` / `ALIYUN_SMS_ENDPOINT`；未配置密钥时 worker 使用 `NoopSender`。
  - 协议与错误路径以 httptest 覆盖，未做真实阿里云账号发信验证。详见 `docs/HANDOFF.md` §4.3。

- **Kafka / RabbitMQ 队列适配已完成（2026-11-28）**：
  - `packages/go/platform/mq/rabbitmq.go`（amqp091-go）：默认 exchange + routing key=topic，消费者组队列 `iam:<topic>:<group>`，persistent 发布 + 手动 ACK/NACK。
  - `packages/go/platform/mq/kafka.go`（kafka-go）：topic 发布、消费者组订阅、成功 Commit、失败不提交；毒消息提交跳过。
  - worker 按 `MQ_DRIVER` 选择 `memory` / `rabbitmq` / `kafka`；提供可注入 client 接口的单测及环境变量控制的真实 broker 连通测试（默认跳过）。真实 RabbitMQ 4.4.1 与 Kafka 均已实测通过，并修复了默认 exchange 不能绑定（改用 `iam.events` direct exchange）与 Kafka 主题自动创建配置。详见 `docs/HANDOFF.md` §4.4。

- **Dockerfile 与私有化 Helm 包已完成（2026-11-28）**：
  - `deploy/docker/`：5 个多阶段 Dockerfile（Go 服务 / pages-web nginx / migrate）+ `migrate.sh`（`schema_migrations` 记录版本，实测幂等）；5 个 `iam/*:dev` 镜像已实机构建成功。
  - `deploy/helm/iam/`：单 Chart，4 个组件 Deployment + Service、ConfigMap/Secret/ServiceAccount、Ingress/HPA/迁移 Job；`values-private.yaml` / `values-saas.yaml` 两套 profile，迁移默认关闭。
  - `helm lint` 与默认/私有化/SaaS 三种 values 渲染均通过。详见 `docs/HANDOFF.md` §4.5。

- **MySQL 业务 CRUD 实机验证已完成（2026-11-28）**：
  - `mysql_integration_test.go`（env `TEST_MYSQL_DSN` 控制）在临时 MySQL 库上覆盖 Tenant/Org/User 仓储 CRUD、组织树、用户组织关联与租户隔离；实测通过。
  - 修复两个适配问题：`ListDescendants` 与内存仓储语义不一致（现含自身）；`ListByOrg` JOIN 后 `tenant_id` 歧义（现显式限定 `users.tenant_id`）。详见 `docs/HANDOFF.md` §4.6。

- **WebAuthn / Passkey 已完成（2026-11-28，M3）**：
  - `apps/auth-service/internal/webauthn` 基于 go-webauthn v0.18.2 实现注册/断言仪式：Redis `GETDEL` 一次性 session（5 分钟，按租户+仪式隔离）、GORM 凭据仓储（`Store.Scoped` 强制租户隔离）、真实签名计数器更新；注册须有效 SSO Session，登录成功后创建 SSO Session + HttpOnly Cookie。
  - 端点：`/api/v1/webauthn/register/begin|finish`、`/login/begin|finish`、`GET/DELETE /credentials`；RP 由 `AUTH_ISSUER` 推导，`WEBAUTHN_RP_ID/RP_DISPLAY_NAME/RP_ORIGINS` 可覆盖。
  - 新增 `webauthn_credentials` 表与双方言 `000003` 迁移（PG/MySQL 实测升级+回滚）；`domain.WebAuthnCredential.TableName()` 固定表名避免 GORM 复数化。
  - 前端 `sdk-js` 增加 ceremony/凭据 API 与 `createPasskey/getPasskey` base64url 转换；`pages-web` 增加 `/passkey` 页面。虚拟 ES256 认证器真实 roundtrip 与 PG/MySQL 仓储集成测试通过，全 workspace 回归通过。详见 `docs/HANDOFF.md` §4.7。

- **外部 IdP 联邦 + SCIM 2.0 已完成（2026-11-28，M3 收尾）**：
  - 依赖：crewjam/saml（SAML SP）、go-ldap/ldap/v3、go-cas/cas、x/oauth2（GitHub）；OIDC 复用 `packages/go/sdk` 并新增 `Userinfo`。
  - `apps/auth-service/internal/federation` 统一 `Provider` 适配 OIDC/GitHub/SAML/CAS/LDAP；state 一次性（Redis GETDEL），OIDC PKCE、SAML RelayState 与 CAS service URL 均绑定 state；`UserResolver` 用 `identities` 表做绑定/邮箱关联/JIT 建号（bcrypt cost 12），成功后创建 SSO Session。
  - 管理：`/api/v1/identity-providers`、`/api/v1/scim-tokens`；联邦端点 `/api/v1/federation/*`、`/saml/{key}/metadata`、`/saml/{key}/acs`。
  - `apps/admin-apiserver/internal/scim` 独立 Bearer Token 路由 `/scim/v2/*`；SCIM 是身份供应协议，不参与登录。初版 Users/Groups 映射到现有用户/组织仓储，后已于 2026-11-28 完成 RFC 7643/7644 标准化改造（独立 Group 表、externalId/meta/ETag、filter/投影/PUT/嵌套组），详见 `docs/HANDOFF.md` §4.10。
  - 新增 `identity_providers` / `scim_tokens` 表与双方言 `000004` 迁移（PG/MySQL 实测 up/down）；`packages/go/platform/secret` 用 AES-256-GCM + `IDP_ENCRYPTION_KEY` 加密 Provider 配置（兼容旧明文）。
  - 测试：HTTP 路由单测、Redis 一次性 state/session 集成、MySQL 仓储集成、三项 env 控制 E2E（`scripts/e2e-m3.sh`）：WebAuthn 注册/断言、OIDC 联邦登录+JIT+SSO、SCIM 用户/组生命周期。限制：SAML/LDAP/CAS 未实机对接外部服务器。详见 `docs/HANDOFF.md` §4.8 与 §4.10。

- **标准 SCIM 2.0 已完成（2026-11-28）**：
  - `000005_scim_standard` 双方言迁移新增 `scim_groups` / `scim_group_members` / `scim_user_ext`；Group 独立于组织树，`member_type=User|Group` 支持嵌套组，用户扩展表 `user_id` 外键 `ON DELETE CASCADE`。
  - `internal/scim` 拆分为 router/errors/filter/schema/users/groups 六个文件；补齐 `externalId`、完整 `meta` + `ETag`、If-Match（412 `invalidVers`）、filter 操作符与属性投影、`PUT` 整体替换、标准 `scimType` 错误；`/Me` 返回 `noTarget`，`/Bulk` 声明不支持。
  - 新增 PG/MySQL 双仓储集成测试与 RFC 7644 断言 E2E，全部通过；详见 `docs/HANDOFF.md` §4.10。

- **微信 / 支付宝社交登录 Provider 已完成（2026-11-28）**：
  - `apps/auth-service/internal/federation/social_cn.go` 新增 `wechat_mp`（公众号 `snsapi_userinfo`）、`wechat_web`（开放平台扫码 `snsapi_login`）、`alipay`（网站登录）三类 `Provider` 适配器；仅在 `service.go` 注册，state 一次性、JIT 建号、`identities` 绑定与 SSO Session 全部复用既有联邦链路，无需新迁移。
  - 支付宝用 `smartwalle/alipay/v3 v3.2.31` 做 RSA2 签名/验签；微信用标准库 `net/http` 实现（该 SDK 端点硬编码且全局状态不便多租户测试），支持 `auth_url` / `api_base_url` 覆盖。微信 unionid 优先、无则 openid（应用维度由 provider key 提供）；支付宝以 `user_id` 为 subject。
  - `domain.IdPConfig` 增加三类配置，`admin-apiserver` 的 `validateProvider` 增加必填与验签材料校验，配置继续走 `IDP_ENCRYPTION_KEY` 加密。
  - 测试：5 个 httptest 闭环/错误路径单测、配置校验单测，以及真实 PG+Redis 下 `TestE2ESocialCNProvidersWithRealInfrastructure`（本地模拟授权端点）；详见 `docs/HANDOFF.md` §4.11。未做真实微信/支付宝账号联调。

- **低优先级技术债清理完成（2026-11-28）**：
  - gRPC 传输安全：env 驱动 TLS/mTLS（未配置仍内网明文），标准 health 服务，客户端重试（仅传输类错误）与三态熔断；详见 `docs/HANDOFF.md` §2.4。
  - RBAC 生产适配：`000006_role_permissions` 双方言迁移、`GormPolicyStore` 实现全部三个存储接口、`WithRBAC` 组织维度授权中间件（可选注入，superadmin 放行，fail closed）；详见 §4.12。策略快照 TTL 与 MQ 失效已补齐，详见 §4.15。
  - SCIM 剩余缺口：`000007_scim_gaps` 双方言迁移（Core 属性落 users、Token 绑定 user_id）、sort/not/If-None-Match、User.groups 反查、Token 绑定的 `/Me`；`bulk` 按 RFC 7644 明确声明不支持；详见 §4.13。
  - **M4 细粒度 ABAC 已完成**：`000008_abac_policies` 双方言迁移 + `domain.ABACPolicy`；`rbac.Condition` JSON DSL（all/any/not、eq/in/gt/contains/pr 等、${path} 替换）与 `CheckWithAttributes`（deny 优先于 RBAC allow）；`WithABAC` 中间件注入 request/user/org 属性；`/api/v1/abac-policies` CRUD 与策略快照失效。详见 `docs/HANDOFF.md` §4.14。
  - **策略快照 TTL + MQ 失效完成**：`NewWithTTL` 提供 30s 兜底过期；`mq.Open` 统一驱动；`policy` topic 广播 `policy.changed`，admin 各实例订阅后 `Invalidate`，ABAC CRUD 与组织树变更均发布。详见 §4.15。
  - **运营分析基础完成**：`/api/v1/analytics/overview` 聚合用户/身份/Passkey/SCIM Token/审计数据，返回总量、按日趋势与 Top 操作；只读租户持久化数据，无新迁移。详见 `docs/HANDOFF.md` §4.16。
  - **企业定制基础完成**：租户 `auth_policy` 新增功能开关与自定义 Claim（保留字段校验），OIDC token 注入 `custom` claim，公开配置暴露 `auth.features`；无新迁移。详见 §4.17。
  - **多区域地域亲和完成**：`000009_tenant_region` 双方言迁移；租户可绑定 region，`AUTH_REGION` 不匹配时由统一准入 seam 返回 403，在账密登录/找回密码/OIDC 签发/gRPC ValidateToken 四入口一致阻断且不可降级（2026-11-29 深化，旧的「仅配置读取入口 gate，403 可在调用方降级」已废弃）。跨区复制/全局流量调度属部署拓扑，不在代码层实现。详见 §4.18 与 §4.20；设计见 `docs/tenant-admission-design.md`。

- **模块 7-10 已完成（基础能力）**：
  - `internal/mfa`：TOTP（pquerna/otp）+ 一次性恢复码 + 租户隔离，SecretStore 接口。
  - `packages/go/platform/mail`：SMTP 邮件发送 + HTML 模板 + NoopMailer（测试用）。
  - `packages/go/rbac`：Casbin 引擎，租户隔离 + 组织维度角色绑定 + 策略缓存与失效。
  - `packages/go/sdk`：OIDC 客户端（zitadel discovery + 授权码/Refresh 流程 + PKCE URL）。
  - `packages/cli`：iamctl（cobra），tenant/org/user 的 create/list/get/delete/move/config/status 子命令。
  - `packages/go/notify`：审计日志（MQ 异步投递 + 失败缓冲重试）+ 通知发送（邮件/短信接口）。
  - **测试**：累计 184 个测试函数，全量 build/vet/test 通过。
  - **真实端到端**：PG+Redis 下实测双模式验证码（图形 PNG base64 / 行为点选图）均返回成功并写入 Redis；OIDC discovery 正常。修复了 ImageGenerator 传 nil context 导致 go-redis panic 的 bug。

- **模块 7 托管页面前端已完成（2026-11-28）**：
  - `apps/pages-web` 实现登录、注册、忘记密码、MFA 四个页面，Apple 风格定稿：左侧柔和渐变品牌区 + 右侧 320px 表单卡片，系统字族与大圆角；**所有页面支持 light/dark 双主题**，默认跟随系统并可手动切换/记忆。
  - `packages/ui` 提供主题与品牌 token，`packages/sdk-js` 提供品牌/配置读取、认证 API 与 OIDC PKCE 授权 URL；`Captcha` 组件支持字符图与点选行为图（含坐标读数与键盘输入模式）。
  - 后端配套公开端点 `GET /api/v1/public/tenants/{tenant}/branding|config`，登录端点支持行为验证码坐标；找回密码与 MFA 校验为明确标注的占位端点。
  - `pnpm typecheck` / `pnpm build` 通过，真实浏览器验证 light/dark、桌面/移动与双模式验证码。详见 `docs/HANDOFF.md` §3。

- **HTTP 框架切换到 Gin（2026-11-28）**：
  - auth-service 与 admin-apiserver 的 HTTP 层从标准库 `net/http.ServeMux` 切换到 **gin-gonic/gin v1.12.0**（`gin.Engine`。
  - 迁移策略：Router 的 `ServeHTTP` 委托给 `gin.Engine`（gin.Engine 实现 `http.Handler`），因此 184 个测试**一行未改**全部通过；handler 签名改 `gin.Context`，主体用 `w, req := c.Writer, c.Request` 保持；路径参数从 `req.PathValue("id")`（ServeMux 专有）改为 `c.Param("id")`（20 处），路由从 `{id}` 改 `:id`。
  - 两个服务都启用 `gin.Recovery()` 中间件，使用 `gin.ReleaseMode`。
  - **服务间通信（2026-11-28 更新）**：已引入 gRPC（`packages/go/proto/auth.proto`，`AuthService.ValidateToken/GetSession/CheckUsers`）。auth-service 在 `:18090` 暴露权威校验；admin-apiserver 的 Gin 中间件经 `AUTH_GRPC_ADDR` 调用 `ValidateToken`，失败返回 401，`/api/v1/tenants*` 额外要求 `superadmin`。管理面不再直接读 auth-service 的 token/session/user 表。实现见 `apps/auth-service/internal/grpcserver/` 与 `apps/admin-apiserver/internal/auth/`，交接见 `docs/HANDOFF.md` §2。
  - **Gin 切换真实端到端验证**：两个服务同时启动，实测 OIDC discovery、双模式验证码、`/tenants/t_test` 与 `/tenants/t_test/config` 路径参数解析均正常。全量 build/vet/test 通过，184 个测试函数。
