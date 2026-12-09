# IAM 集成方式与认证授权方式全面 Review 及设计方案

> 日期：2026-12-09
> 范围：auth-service / admin-apiserver / packages/go/sdk / packages/sdk-js / apps/demo-rp 的集成面与判定链路
> 立场：开发阶段，不考虑兼容旧版本；目标是「按业界标准重新定义集成方式」，不是打补丁
> **实施规格见 [implementation-spec.md](implementation-spec.md)**（含批次落点、迁移编号、验收口径、易踩的坑）。本文是设计论证，规格书是执行依据。
> **迁移编号注意**：本文 §4.3/§4.4 写的 `000035_app_permission_points` / `000036_app_verified_domains` **已过时**——`000035_app_builtin` 已被占用。正确编号是 **000036** / **000037**，以规格书为准。
> 结论摘要：**现有实现的安全纪律明显高于一般项目，问题集中在授权面的标准符合性与一处实现缺陷。** 三个核心问题：
> 1. 权限点（scope）从未参与鉴权判定，只是一串被原样透传的字符串——OAuth 授权面实际未生效
> 2. OAuth 标准面缺少 PAR / RFC 8414 / RFC 9728 / RFC 7662 合规实现，第三方应用无法自描述
> 3. 集中式判定路径存在全局串行点（单锁 + 锁内 DB 往返），吞吐上限由所有租户共享
>
> **集中式判定本身不是问题。** IAM 集中注册权限点、auth-service 集中判定，与 ADR-0004 的撤销即时性要求自洽，本方案保持不变。要修的是判定路径的实现细节，不是范式。

---

## 1. 现状盘点

### 1.1 端点全貌（auth-service）

| 类别 | 端点 | 状态 |
|---|---|---|
| OIDC 核心 | `/.well-known/openid-configuration`、`/oauth2/jwks`、`/oauth2/authorize`、`/oauth2/token`、`/oauth2/userinfo` | 已实现，均有 `/t/:tenantID` per-tenant 变体 |
| 撤销/登出 | `/oauth2/revoke`、`/oauth2/end_session`、back-channel logout | 已实现 |
| 集中判定 | `POST /api/v1/introspect` | 已实现，但**语义不是 RFC 7662** |
| gRPC | `Authorize` / `ValidateToken` / `GetSession` / `CheckUsers` / `RevokeUserTokens` / `ClearLockout` | 已实现 |
| 授权同意 | `/api/v1/consent/decision`、`/api/v1/me/grants` | 已实现 |
| 会话自助 | `/api/v1/sso/sessions*`、`logout`、`logout-all` | 已实现 |
| 账密/恢复 | `/api/v1/auth/*`、`/api/v1/sso/login` | 已实现 |
| **缺失** | PAR（RFC 9126）、Device Authorization（RFC 8628）、Token Exchange（RFC 8693）、JAR（RFC 9101）、CIBA | **全部缺失** |
| **缺失** | Protected Resource Metadata（RFC 9728）、Authorization Server Metadata（RFC 8414） | **全部缺失** |

`discovery` 手工拼装的 JSON 里，`revocation_endpoint` / `end_session_endpoint` 用的是 `r.issuer`（根），而 `authorization_endpoint` / `token_endpoint` 用的是 per-tenant `issuer`。同一个文档里混用两个 issuer 根，是元数据自相矛盾。

### 1.2 Token 形态

- Access Token：RS256 JWT，`typ: at+jwt`，claims 含 `iss` / `sub` / `aud` / `exp` / `iat` / `jti` / `client_id` / `scope` / `token_use` / `tid` / `pv` / `cv` / `sid` / `fid` / `roles` / `cnf.jkt` / `actor_type` / `amr` / `acr` / `auth_time`
- ID Token：`typ: JWT`，audience 为 RP
- Refresh Token：**不透明**（Redis/DB 存储，走轮换链 + family + 30s 结果回取），非 JWT
- 密钥环：**per-tenant 独立 RSA 密钥**，JWKS 按租户过滤，跨租户验签被 `HasTenantKey` 阻断
- 验签：`verify()` 强制 `alg == RS256`（防 alg confusion）、`typ` 与 purpose 绑定、`iss` 与租户 issuer 精确匹配

**Token 层的密码学纪律是这套系统最好的部分**：typ 绑定、alg 白名单、per-tenant keyring、issuer 精确匹配、撤销状态机（generation + jti + family）都做对了，且都 fail-closed。这部分不建议改。

### 1.3 判定链路

```
资源端请求
  └─ packages/go/sdk（HTTPIntrospector 或 gRPC Authorizer）
      └─ POST /api/v1/introspect  或  gRPC Authorize
          └─ identity.Resolve(token)          → VerifyToken + 撤销 + 租户准入 + 用户状态
              └─ platform.Authorize(...)      → 平台授权分支
                  └─ policies.Evaluate(...)   → rbac.Enforcer（Casbin 进程内快照）
```

策略快照：`getSnapshot` **每次判定都先 `LoadVersion` 读主库**，版本一致才用缓存；不一致就重载，最多重试 3 次。这是 ADR-0004「权威权限收回」的落地——撤销后下一次判定即生效，不等 TTL/MQ。

### 1.4 三条集成路径

| 路径 | 使用者 | 机制 |
|---|---|---|
| gRPC `Authorize` | admin-apiserver | 每次请求一跳 RPC，语义权限码经 `attrs` 传递 |
| HTTP `/api/v1/introspect` | 资源端 Go SDK | 每次请求一次 HTTP，Basic 认证调用方 |
| JS `introspect()` | 浏览器 | **Bearer 传被检 token，与服务端要求的 Basic 调用方认证冲突** |

---

## 2. 问题清单

按严重度排序。P0 = 正确性/安全，P1 = 标准符合性与可用性，P2 = 架构演进。

### P0-1　`introspect` 不是 RFC 7662，且与 SDK 契约矛盾

`introspect_handler.go` 强制 `BasicAuth()` 认证调用方（RFC 7662 要求，正确）；但 `packages/sdk-js/src/client.ts` 的 `introspect()` 用 `Authorization: Bearer <被检token>`。**这两个契约互斥——JS SDK 的 introspect 在生产配置下必然 401。**

同时响应体是 `{"success":true,"data":{"allowed":...}}` 的自定义 envelope，而非 RFC 7662 的 `{"active":true, "scope":..., "client_id":..., "sub":..., "exp":...}` 顶层结构。第三方应用按标准写的验证器无法对接。

### P0-2　scope 从未参与鉴权判定

这是你最初问题的病根。完整追踪 scope 的生命周期：

1. `authorize`：`client.Check()` 只校验「scope ⊆ app.scopes 注册列表」，**不校验用户是否拥有该权限**
2. `exchange`：`scope` 原样写入 token claim
3. `introspect` / `Authorize`：判定只走 `policies.Evaluate(subject, org, resource, action)`，**`claims.Scope` 一次都没被读**
4. `token` 端点 `client_credentials`：scope 只是禁止含 "admin" 的字符串

结论：**当前 scope 是装饰性的**。用户在 OAuth 同意页勾选的 scope，既不缩小 token 能力，也不参与任何判定。所谓「第三方应用请求鉴权时带上权限点」，在现有实现里是**不生效的**——真正生效的是 RBAC 角色 + `resource`/`action` 语义坐标。

而 `resource`/`action` 从哪来？由资源端自己报（`IntrospectInput.Resource` / `.Action`，或 admin 侧 `admincontract.PermissionFor` 从 route ID 推导）。**这才是实际的权限点通道，但它绕过了 OAuth 授权模型**：应用无法声明「我要这个权限」，只能每次请求时说出「我在做这个动作，请判定」。

### P0-3　`resource_audiences` 白名单锁死，第三方应用无法自描述

`app_service.go`：

```go
allowedResources = map[string]bool{"iam-userinfo": true}
allowedScopes    = map[string]bool{"openid": true, "profile": true, "email": true, "phone": true}
```

任何通过管理 API 注册的应用，只能登记 `iam-userinfo` 一个 audience、四个 OIDC scope。service account 虽有 scope 例外，但 `resource_audiences` **仍然**受 `checkList("resource", ..., allowedResources)` 约束（`app_service.go:218`，对所有应用生效）。

**这意味着第三方应用在架构上无法获得指向自己的 token audience。** 而 RFC 8707（Resource Indicators）的整个价值就是让客户端声明目标资源、AS 签发对应 audience 的 token。现在 `Client.Check` 里的 `invalid_target` 检查存在，但能通过检查的 audience 只有 `iam-userinfo`。

### P0-4　JS SDK 的 `introspect()` 对浏览器暴露了不该有的能力

`client.ts` 的 `introspect()` 让**浏览器**把自己的 access token 交给 auth-service 做资源鉴权判定。这条路径有两个问题：调用方认证（Basic secret）无法在浏览器安全持有；且资源端鉴权是服务端职责，不该由前端发起。

### P1-1　缺少 PAR（RFC 9126）

`authorize` 直接接受 URL query 参数。OAuth 2.1 草案与 FAPI 2.0 都要求 PAR：授权请求参数先 POST 到 AS 拿到 `request_uri`，再跳转。缺失 PAR 的后果：

- 长 scope 列表受 URL 长度限制
- 授权参数可被浏览器扩展/Referer/日志泄露
- 无法强制 `require_pushed_authorization_requests`

对一个要承载第三方应用权限点的系统，scope 列表会变长，PAR 是必需项。

### P1-2　缺少 RFC 9728 Protected Resource Metadata

第三方应用（资源服务方）没有任何标准方式声明「我需要哪些 scope、我的 resource identifier 是什么」。这正是上一轮讨论的核心诉求。RFC 9728 已正式发布，MCP 规范已采用它。

### P1-3　缺少 RFC 8414 Authorization Server Metadata

现在只有 OIDC Discovery（`/.well-known/openid-configuration`），没有 `/.well-known/oauth-authorization-server`。纯 OAuth 客户端（含 M2M service account 场景）缺少标准发现入口。

### P1-4　`discovery` 元数据自相矛盾

`revocation_endpoint` / `end_session_endpoint` 用根 issuer，其余用 per-tenant issuer。客户端按 discovery 拼出的 revoke URL 与 authorize 不在同一 issuer 根下。

### P1-5　`client_credentials` 缺 scope 交集语义

`Flow.ClientCredentials` 直接把请求的 `scope` 原样写入 token，不与该 service account 被授予的权限求交集。对比 RFC 6749 §4.4.2：AS 可以缩小请求的 scope，但**不得**发放超出授权范围的 scope。当前机器主体的权限完全靠 `role_bindings`（`svc_` subject）表达，scope 与 role 是两套并行且互不校验的机制。

### P1-6　`id_token_hint` / `login_hint` 接受但未使用

`ParseStepUp` 读取了这两个参数，但 `Satisfied()` 不使用 `IDTokenHint`。OIDC Core §3.1.2.1 定义 `id_token_hint` 用于静默认证时标识目标用户，忽略它不影响安全（不伪造主体），但声明接受又不使用，属于契约噪音。

### P2-1　判定路径存在全局串行点（集中式架构下的实现缺陷）

**结论先说：集中式判定是本系统的架构选择，不改。** ADR-0004 要求撤销即时生效，IAM 集中注册所有权限点、集中判定，是自洽的设计。本条只指出实现层面的一个串行缺陷。

`packages/go/rbac/enforcer.go` 的 `getSnapshot`：

```go
func (e *Enforcer) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	// Serialize loading/publication so an older loader cannot overwrite a newer one.
	e.loadMu.Lock()          // ← Enforcer 上的单个 sync.Mutex，非 per-tenant
	defer e.loadMu.Unlock()
	...
	version, err = authority.LoadVersion(ctx, tenantID)   // ← 持锁期间做主库往返
```

两个问题叠加：

1. **锁粒度过粗**：`loadMu` 是 `Enforcer` 结构体上的单个 `sync.Mutex`，所有租户共用。注释声明的意图是「防止旧 loader 覆盖新 loader」——这个保证只需要 **per-tenant** 粒度，跨租户串行是纯粹的副作用。
2. **锁内做 DB 往返**：锁在读 `policy_version` **之前**获取，整个主库查询期间持有，没有 fast path。

后果：**全进程所有租户的每一次鉴权判定串行通过同一把锁，且每人在锁内做一次主库主键查询。** 若 DB 往返 2ms，全局判定吞吐上限约 500 QPS，且这个上限由所有租户共享——租户数增加不缓解，只把队列拉长。

值得注意的是这个开销本不必要：MQ `policy.changed` → `Invalidate(tenantID)` 的推送失效路径已经存在，每次判定再读版本是双保险。双保险符合 ADR-0004 的权威性要求，但用全局锁实现就错了。

修法见 §4.2。

### P2-2　`permissionCode()` 的语义推导脆弱

`admincontract.permissionCode()` 从 camelCase route ID 推导权限码，靠 `actionAliases` 表 + 复数变位规则（`ies`→`y`、`s` 剥离、`ics` 例外）。这在 route ID 改名时会静默改变权限坐标，进而改变策略语义。权限码应当是**显式声明**的稳定标识，不是从标识符形态推断的派生值。

### P2-3　`attrs` 承载语义权限坐标，绕过 proto 契约

`admincontract.PermissionResourceAttr` / `PermissionActionAttr` 通过 `AuthorizeRequest.attrs` 传递语义坐标，注释说「避免为了新增两个字段改动 proto 线格式」。attrs 本是 ABAC 的开放属性通道，现在承载了授权判定的主键。`grpcserver/server.go:421-426` 里 attrs 可以被调用方覆盖语义坐标——注释说「调用方显式声明语义坐标时优先」，这是**允许资源端自行声明权限坐标**，虽然 admin 侧由 `PermissionFor` 强制覆盖，但 gRPC 直连方不受此约束。

---

## 3. 业界标准对照

### 3.1 OAuth 2.0 / OIDC 家族

| 标准 | 状态 | 用途 |
|---|---|---|
| RFC 6749 OAuth 2.0 | 已有 | 授权框架 |
| RFC 6750 Bearer Token | 已有 | Bearer 使用 |
| RFC 7009 Token Revocation | 部分 | 撤销端点存在，但响应是自定义 envelope |
| RFC 7636 PKCE | ✅ 完整 | 强制 S256 |
| RFC 7662 Token Introspection | ❌ 名不副实 | 端点存在但语义不同 |
| RFC 8414 AS Metadata | ❌ 缺 | 纯 OAuth 发现 |
| RFC 8628 Device Authorization | ❌ 缺 | 无输入设备/CLI 场景 |
| RFC 8693 Token Exchange | ❌ 缺 | 服务间委托、跨 audience 换票 |
| RFC 8705 mTLS Client Auth | ❌ 缺 | 高安全客户端认证 |
| RFC 8707 Resource Indicators | ❌ 被白名单架空 | 多 audience token |
| RFC 9068 JWT Access Token Profile | 部分 | 形态接近，但资源端不做本地验签 |
| RFC 9101 JAR | ❌ 缺 | 签名授权请求 |
| RFC 9126 PAR | ❌ 缺 | 授权参数前置 POST |
| RFC 9396 Rich Authorization Requests | ❌ 缺 | **结构化权限请求，替代扁平 scope** |
| RFC 9449 DPoP | ✅ 完整 | 持有证明，含 introspect 校验 |
| RFC 9728 Protected Resource Metadata | ❌ 缺 | **资源方自描述** |
| RFC 9700 OAuth 2.0 Security BCP | 部分 | PKCE/精确回调/无隐式流，符合；但缺 PAR、缺 sender-constraining 默认 |
| OpenID Connect Core | ✅ 大部分 | claims/amr/acr/auth_time 齐备 |
| OpenID Connect Back-Channel Logout | ✅ 完整 | E2 已实施 |

### 3.2 资源端集成模式的三种范式

**范式 A：自包含 JWT + 本地验签（主流默认）**
资源端用 AS 的 JWKS 本地验签，检查 `iss` / `aud` / `exp` / `scope`。判定在资源端进程内，AS 不可用不影响已签发 token 的使用。撤销靠短 TTL（5–15 分钟）+ refresh 时的权威校验。
代表：RFC 9068、Auth0、Okta、Keycloak 默认、AWS Cognito。

**范式 B：Token Introspection（RFC 7662）**
资源端每次调 AS 的 introspection 端点。撤销即时生效，但每次请求都有网络往返。
代表：RFC 7662、GitHub API、OAuth 1.0 时代遗留系统。

**范式 C：OPA / 策略引擎本地化**
AS 下发策略 bundle，资源端本地跑 OPA。兼顾即时性与本地性，但策略分发一致性复杂。
代表：OPA bundles、Styra、Envoy ext_authz + OPA。

**你们现在是范式 B 的变体**——且比标准范式 B 更重：不只是问「token 有效吗」，而是问「这个主体对 resource 做 action 是否放行」，把整个策略判定都推给 AS。这是「集中式 PDP」设计，不是 introspection。

**范式选择不是本方案要改的事。** IAM 集中注册所有权限点、由 auth-service 集中判定，与 ADR-0004 的「撤销即时生效」是自洽的一套设计，本方案保持它不变。范式 A 的收益（可用性解耦、延迟、吞吐）在「撤销必须即时」这个架构约束下不成立——它是拿架构一致性换性能，而你们已经明确选了架构一致性。真正的性能问题在集中式路径的实现细节里（见 §2 P2-1），修实现就够，不需要换范式。

### 3.3 权限点归属的三种范式

| 范式 | 权限点归属 | 代表 |
|---|---|---|
| 资源方注册 | 资源服务方向 AS 注册自己的权限点目录 | UMA 2.0 Resource Set Registration、RFC 9728 |
| AS 内建 | AS 维护全局权限目录，资源方从目录里选 | Auth0 APIs、Okta、AWS Cognito Resource Server |
| 策略即代码 | 权限语义在资源方代码里，AS 只做身份 | Zanzibar、OPA、SpiceDB |

---

## 4. 设计方案

### 4.1 目标架构

三个核心决策：

**决策一：保持集中式判定，修复判定路径的串行点**
- IAM 集中注册所有权限点、auth-service 集中判定，**不变**。这与 ADR-0004 的撤销即时性要求自洽
- 不引入资源端本地判定模式：它的收益（可用性解耦、延迟、吞吐）在这个架构约束下不成立，代价是撤销延迟与「谁权威」分叉风险
- 修的是 `getSnapshot` 的全局锁粒度与锁内 DB 往返（见 §4.2）

**决策二：权限点归属资源方，IAM 做注册表**
- 新增 `app_permission_points` 表，权限点带 `app_id` 归属
- 应用通过 `PUT /apps/{id}/permission-points` **全量替换**自己的权限点目录
- scope 通道真正参与判定：token 内的 scope ∩ 用户拥有的权限点

**决策三：补齐 OAuth 标准面**
- PAR（RFC 9126）+ RFC 8414 + RFC 9728
- introspect 重写为 RFC 7662 合规，保留独立的授权判定端点

### 4.2 判定路径：消除全局串行点

现状（`packages/go/rbac/enforcer.go`）：

```go
type Enforcer struct {
	mu        sync.RWMutex
	loadMu    sync.Mutex          // ← 全局单锁，所有租户共用
	snapshots map[string]*tenantSnapshot
}

func (e *Enforcer) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	e.loadMu.Lock()               // ← 在 DB 读取之前获取
	defer e.loadMu.Unlock()
	...
	version, err = authority.LoadVersion(ctx, tenantID)   // ← 持锁做主库往返
```

**改法一：锁改为 per-tenant（必做）**

```go
type Enforcer struct {
	mu        sync.RWMutex
	loadLocks sync.Map          // tenantID → *sync.Mutex
	snapshots map[string]*tenantSnapshot
}

func (e *Enforcer) tenantLoadLock(tenantID string) *sync.Mutex {
	lock, _ := e.loadLocks.LoadOrStore(tenantID, &sync.Mutex{})
	return lock.(*sync.Mutex)
}
```

语义完全不变：原注释声明的意图是「防止旧 loader 覆盖新 loader」，这个保证只需要 per-tenant 粒度——不同租户的快照互不相关，跨租户串行是纯副作用。消除后判定吞吐不再由所有租户共享一个上限。

**改法二：版本读取加极短进程内缓存（可选，需决策）**

`LoadVersion` 是主库主键查询，本身不贵；真正的成本是持锁往返。加 200ms 级进程内缓存可让同租户并发判定共享一次版本读取。

代价：撤销延迟上限从「即时」变为「200ms」。**这需要在 ADR-0004 中显式记录为有意的预算**，与 [ARCHITECTURE §18.1](../../ARCHITECTURE.md) 的集中式判定预算同一思路。若要求严格即时，跳过此条，只做改法一。

> 注意：MQ `policy.changed` → `Invalidate(tenantID)` 的推送失效路径已存在，版本校验是双保险。改法二不会削弱推送路径的即时性，只影响「推送丢失」这个兜底场景的延迟上限。

**验收口径**
- 并发压测：N 个租户各 M 并发判定，总吞吐应随租户数近似线性增长，而非停留在单锁上限
- 撤销即时性回归：撤销后第一次判定必须失败（改法一不变；改法二允许 200ms 窗口，需显式断言）

**资源端集成面保持单一路径**：`Authorize`（gRPC）与 `/oauth2/authorize-check`（HTTP，§4.4 拆出）是仅有的两个判定入口，两者共用同一份 `grpcserver.Authorize` 逻辑，不新增第三条路径。资源端 SDK 不引入本地验签器。

### 4.3 权限点模型

**数据模型**

```sql
-- 新迁移 000035_app_permission_points
CREATE TABLE app_permission_points (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL,
    app_id        VARCHAR(36) NOT NULL,
    code          VARCHAR(128) NOT NULL,   -- 应用内唯一，如 orders:read
    name          VARCHAR(255) NOT NULL,   -- 展示名，供同意页
    description   VARCHAR(512),
    risk_level    VARCHAR(16) NOT NULL DEFAULT 'low',  -- low/medium/high
    status        VARCHAR(16) NOT NULL DEFAULT 'active', -- active/deprecated
    manifest_hash VARCHAR(64) NOT NULL,   -- 本次清单内容哈希
    version       BIGINT NOT NULL DEFAULT 1,
    created_at    DATETIME(6) NOT NULL,
    updated_at    DATETIME(6) NOT NULL,
    UNIQUE KEY uk_app_point (tenant_id, app_id, code),
    CONSTRAINT fk_point_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);
```

**命名空间**：`code` 在应用内唯一；跨应用隔离靠 `app_id`。与现有 `permissions` 表（IAM 管理面权限点）**分表**，避免与 `console:admin` 等管理权限混命名空间。

**注册接口（全量替换语义，应用自助）**

已定案（2026-12-09）：**应用自助注册**，用自身 `client_credentials` token 调用。理由：权限点语义归应用所有，应用发版时权限点变更是应用自己的生命周期事件，不应依赖租户管理员人工同步。

```
PUT /api/v1/apps/{appID}/permission-points
Authorization: Bearer <app 自身 client_credentials token>
Content-Type: application/json

{
  "manifest_version": "2026-12-09T10:00:00Z",
  "points": [
    {"code": "orders:read",  "name": "读取订单", "description": "...", "risk_level": "low"},
    {"code": "orders:write", "name": "创建/修改订单", "risk_level": "medium"}
  ]
}
```

- **全量替换**，不是增量 add/delete。应用删掉某个权限点后，IAM 必须知道它消失了；增量接口会让残留权限点继续被授权。
- 幂等：相同 manifest 重复提交返回相同结果，不递增 version。
- **软删除**：从清单消失的权限点标记 `status=deprecated`，立即从新 token 签发中排除；被角色引用时不允许物理删除。
- 响应返回 `manifest_hash` 与 IAM 实际生效的权限点列表，供应用对账。

**自助注册的授权边界（关键）**

应用只能改**自己**的权限点目录，因此调用方身份与路径参数必须绑定：

1. 调用方 token 的 `client_id` 必须等于路径 `{appID}` 对应的应用；`actor_type=service` 且 `sub` 是该 app 的 `svc_` subject。不匹配返回 403，**不返回 404**（避免应用枚举其他 app 的存在）。
2. 租户管理员 token 仍可代注册（运维兜底），走管理面 `Authorize` 的既有权限点判定。
3. **scope 自举防护**：注册接口本身不得通过「注册新权限点」获得新能力——应用注册权限点只是声明目录，能否授予用户由租户管理员的角色配置决定。权限点 `status=active` 只表示「目录中已声明」，不表示「任何用户已拥有」。

**`risk_level` 是纯展示元数据，不设上限**

已定案（2026-12-09）：**不设 `high` 权限点数量上限，应用自行管理**。

`risk_level` 的唯一作用是同意页差异化展示（`high` 需二次确认），**不参与任何授权判定**。理由：

- 权限点数量多少本身不是风险——它只是目录声明，不授予任何能力（见上面的 scope 自举防护）
- 应用自助注册的场景下，IAM 不知道某个权限点对用户的真实敏感度，这个判断只有应用自己能做
- 平台侧硬上限会诱导应用把权限点塞进同一个 code 绕过限制，反而降低语义清晰度

**保留的兜底（不是风险门槛）**：`code` 格式校验（`^[a-z0-9][a-z0-9._:-]{0,127}$`，禁空白与控制字符）+ 单应用总权限点数量的**技术上限**（建议 1024，超出返回 422）。后者是防存储膨胀与同意页渲染性能问题的工程边界，不是安全策略——取值可以放宽到应用实际需要的量级。

**同意页的展示处理**：`risk_level` 由应用自报，IAM 不验证其真实性。同意页按 `high` 数量分档展示（0 个直接展示；1–5 个折叠；>5 个显示摘要 + 展开），避免应用注册大量权限点把同意页撑到用户无法阅读。

**授权链路变化**

```
authorize 请求 scope=orders:read orders:write
  ↓
Client.Check：scope 必须在 app 已注册的 active 权限点目录内（fail-closed）
  ↓
用户授权判定：用户实际拥有的权限点 ∩ 请求的 scope
  ↓
签发 token，scope claim = 交集
  ↓
资源端调 Authorize：IAM 用 scope ∩ 用户权限点 ∩ 语义坐标综合判定
```

**交集签发**（降级而非整体拒绝）：应用多要一个用户没有的权限点，不应导致用户完全登不进。签发交集，并在 token 响应中通过 `scope` 回显实际签发的范围（OAuth 允许 AS 缩小 scope）。

**判定时 scope 的作用**：集中式判定下，scope 不再是装饰性的。它在 `Authorize` 内作为**能力上界**参与判定——资源端请求的语义坐标必须落在 token 签发的 scope 覆盖范围内。这样 OAuth 授权面（用户同意了什么）与 RBAC 授权面（角色实际授予什么）形成两道独立的门，而不是现在这样只有后者生效。

判定伪代码：

```
allowed = (resource/action 语义坐标 ∈ scope 覆盖范围)      // OAuth 授权面
       && policies.Evaluate(subject, org, resource, action)  // RBAC/ABAC 授权面
```

第一道门失败返回 `allowed=false` + `error_code=SCOPE_INSUFFICIENT`，与策略拒绝区分，便于资源端诊断。

### 4.4 补齐 OAuth 标准面

**PAR（RFC 9126）** — 优先级最高

```
POST /oauth2/par
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <client>

response_type=code&client_id=...&redirect_uri=...&scope=...&code_challenge=...&state=...&nonce=...

→ 201 {"request_uri": "urn:ietf:params:oauth:request_uri:...", "expires_in": 60}
```

`/oauth2/authorize` 改为**只接受** `client_id` + `request_uri`，其余参数从 PAR 记录读取并逐项校验。租户级配置 `require_pushed_authorization_requests`（FAPI 2.0 要求）。`request_uri` 一次性消费，TTL 60 秒。

**RFC 8414 Authorization Server Metadata**

新增 `GET /.well-known/oauth-authorization-server`（及 `/t/:tenantID` 变体），内容与 OIDC Discovery 对齐但不含 OIDC 专有字段。修掉 `revocation_endpoint` / `end_session_endpoint` 的 issuer 不一致问题——所有端点用同一个 per-tenant issuer 根。

**RFC 9728 Protected Resource Metadata**

资源方发布 `GET /.well-known/oauth-protected-resource`：

```json
{
  "resource": "https://api.example",
  "authorization_servers": ["https://iam.example/t/tenant-a"],
  "scopes_supported": ["orders:read", "orders:write"],
  "bearer_methods_supported": ["header"],
  "resource_documentation": "https://docs.example/auth"
}
```

IAM 在应用注册时可选填 `resource_metadata_uri`，**启动期与低频后台任务**拉取，用于：
- 校验应用注册的权限点与自描述是否漂移（不一致写审计 + 告警）
- 应用注册权限点时预填（减少手工录入）

**明确不做**：授权热路径上不拉取。应用不可用不应导致 IAM 鉴权失败。

**RFC 7662 合规的 introspect + 独立授权判定端点**

拆成两个端点：

```
POST /oauth2/introspect        （RFC 7662 标准）
  Authorization: Basic <resource server credentials>
  token=<...>
  → 200 {"active": true, "scope": "...", "client_id": "...", "sub": "...",
         "exp": ..., "iat": ..., "aud": "...", "iss": "...", "token_type": "Bearer",
         "permissions": ["orders:read"], "actor_type": "user", "tid": "...", "pv": 3}
  → 200 {"active": false}   （无效/过期/撤销）

POST /oauth2/authorize-check  （保留现有语义，显式命名）
  Authorization: Basic <resource server credentials>
  {"token": "...", "resource": "...", "action": "...", "org_id": "...", "attrs": {...}}
  → 200 {"allowed": true, "user_id": ..., "tenant_id": ..., "roles": [...],
         "policy_version": ..., "actor_type": ...}
```

**删除** `packages/sdk-js` 的 `introspect()`——浏览器不做资源端鉴权。

**`client_credentials` scope 交集**

`Flow.ClientCredentials` 改为：请求 scope ∩ 该 service account 通过 `role_bindings`（`svc_` subject）获得的权限点。空交集返回 `invalid_scope`。这消除「scope 与 role 两套并行机制」的现状。

**resource_audiences 开放 + 域名所有权验证**

已定案（2026-12-09）：删除 `allowedResources = {"iam-userinfo"}` 硬编码，**限定在已验证域名下**。`iam-userinfo` 保持为默认值，OIDC 登录场景不受影响；`iam-admin` 等 IAM 内部 audience 仍需平台授权，不走域名验证。

**为什么需要域名验证（攻击面）**

RFC 8707 §2 与 RFC 9728 §7.3/§7.4 明确了 audience 的作用：「An audience-restricted access token that is legitimately presented to a resource cannot then be taken by that resource and presented elsewhere for illegitimate access to other resources.」

若 `resource_audiences` 完全开放，攻击者可以注册 `https://api.victim.com` 作为自己应用的 audience，拿到 `aud=https://api.victim.com` 的 token。若 victim 的 API 信任本 IAM 签发的 token（同一信任域内的第三方应用正是这个场景），攻击者就能凭自己应用的 token 访问 victim 的 API——这是**audience confusion / token redirection**，不是理论风险。

RFC 8707 对此的立场是：resource 值的可接受性「at its sole discretion based on local policy or configuration」，**规范本身不提供注册机制，验证责任在部署方**。RFC 9728 §7.6 更直接：「Secure determination of appropriate authorization servers to use with a protected resource for all use cases is out of scope for this specification.」

所以域名验证是本系统必须自己建的能力，不是可选加固。

**RFC 给出的三条可复用约束**

| 约束 | 出处 | 本系统用法 |
|---|---|---|
| resource identifier 必须是绝对 URI，**禁止 fragment** | RFC 8707 §2 | 注册校验：`https` scheme、无 fragment |
| query 组件 SHOULD NOT 包含（确有必要时允许） | RFC 8707 §2 | 默认拒绝 query，需显式声明例外 |
| metadata 的 `resource` 值必须与请求它的 URL **逐码点精确相等**，不等则 MUST NOT 使用 | RFC 9728 §3.3 / §6 | 域名验证走 metadata 端点比对，不用「同源」这类宽松判断 |
| 多 audience token 削弱隔离，需高度互信 | RFC 8707 §5 | 单次授权请求只签一个 audience；多资源场景走多次授权 |

**验证方式：仅 well-known 端点（方式 B，唯一路径）**

已定案（2026-12-09）：**只保留方式 B**，不做 DNS TXT，不做人工审核。

应用在 `https://<domain>/.well-known/oauth-protected-resource` 发布元数据，IAM 拉取并按 RFC 9728 §3.3 精确比对 `resource` 字段：

```json
{
  "resource": "https://api.example.com",
  "authorization_servers": ["https://iam.example/t/tenant-a"],
  "scopes_supported": ["orders:read", "orders:write"],
  "bearer_methods_supported": ["header"]
}
```

**B 的安全强度足够。** 它证明的是「该应用控制了这个域名的 HTTPS 端点，且该端点自己声明自己是这个 resource」——这正是 audience 隔离需要的全部证明。DNS TXT 能证明的东西更弱（只证明域名所有权，不证明这个域名上跑的是谁的服务），而 B 直接由服务本身自证。RFC 9728 §3.3 的精确相等要求（逐码点比较、不做 Unicode 归一化、不等则 MUST NOT 使用）正是为这个场景设计的。

**B 的唯一覆盖盲区：应用无法在公网提供 HTTPS 端点**

这类应用拿不到自定义 audience，只能用默认的 `iam-userinfo`。具体包括：

| 场景 | 说明 | 影响 |
|---|---|---|
| 纯后端服务 / CLI / 内部工具 | 只有内网地址，无公网 HTTPS | 用 `iam-userinfo` audience，无自定义 audience |
| 客户自托管 / 私有部署 | 域名与证书归客户，IAM 拉不到或证书不在信任链 | 同上 |
| 域名归第三方（如部署在 GitHub Pages 等平台） | 应用无法控制该域名的 `.well-known` 路径 | 同上 |

这是可接受的：**拿不到自定义 audience 不影响应用接入，只影响它能否被 audience 隔离**。这些应用的 token 仍可正常签发、scope 仍参与判定、RBAC 仍生效，只是它们的 token 不带专属 `aud`，跨资源重放的防线弱一些。

若某个具体应用确实需要 audience 隔离但无公网 HTTPS，正确做法是让它提供公网 HTTPS 端点（哪怕只是发布元数据的静态页），而不是给 IAM 加人工审核通道——**人工审核会让域名验证的信任根从密码学证明降级为人工判断，这是安全性的净损失**。

**验证状态机**

```
unverified ──(提交验证请求)──> pending ──(校验通过)──> verified
                                  │
                                  └──(超时/失败)──> unverified（可重试）

verified ──(定期复验失败)──> expired ──(宽限期后)──> suspended
```

- 挑战值由 IAM 签发，一次性，TTL 24 小时；应用需在元数据中同时回显挑战值（建议字段 `iam_challenge`），防止第三方在应用未授权时替其完成验证
- `verified` 状态绑定「域名 + 应用」二元组；同一域名可被多个应用验证，但每个应用需独立完成验证
- **复验周期 30 天**（well-known 内容可能变），失败进入 `expired` 宽限 7 天，宽限期后 `suspended`：新 token 不再签发该 audience，已签发 token 在 TTL 内仍有效
- 域名验证通过 ≠ 允许任意 path。`resource_audiences` 登记的完整 URI 必须落在已验证域名的 host 下，path 可不同（如验证了 `api.example.com` 后可登记 `https://api.example.com/v1`、`https://api.example.com/v2`）

**`resource` 参数的运行时校验（注册后仍需校验）**

即使 audience 已登记，授权请求时的 `resource` 参数仍需逐项校验：

1. 是绝对 URI、`https` scheme、无 fragment、无 query（除非显式登记例外）
2. 精确等于该 client 已登记的某个 `resource_audiences` 值（字符串精确匹配，不做 URI 归一化——RFC 9728 §6 明确要求逐码点比较，不做 Unicode 归一化）
3. 不匹配返回 `invalid_target`（RFC 8707 §2 定义的错误码）

**SSRF 防护（拉取 well-known 时）**

IAM 主动出网拉取应用域名，必须防护：
- 只允许 `https`，拒绝 IP 直连、私网段（`10/8`、`172.16/12`、`192.168/16`、`127/8`、`::1`、link-local）、云元数据地址（`169.254.169.254`）
- DNS 解析后校验实际 IP，防 DNS rebinding（解析与连接使用同一 IP，或连接后复核）
- 响应体大小上限 64KB，超时 5 秒，不跟随跨域重定向
- 不携带任何 IAM 内部凭据；仅 GET，Content-Type 必须为 `application/json`

**数据模型**

```sql
-- 新迁移 000036_app_verified_domains
CREATE TABLE app_verified_domains (
    id             VARCHAR(36) PRIMARY KEY,
    tenant_id      VARCHAR(36) NOT NULL,
    app_id         VARCHAR(36) NOT NULL,
    domain         VARCHAR(253) NOT NULL,      -- 小写归一化，不含端口
    challenge      VARCHAR(255) NOT NULL,
    status         VARCHAR(16) NOT NULL,       -- pending / verified / expired / suspended
    verified_at    DATETIME(6),
    expires_at     DATETIME(6),
    created_at     DATETIME(6) NOT NULL,
    UNIQUE KEY uk_app_domain (tenant_id, app_id, domain),
    CONSTRAINT fk_vd_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);
```

无 `method` 列——验证方式唯一（well-known），不存在多路径信任根差异需要区分。

`apps.resource_audiences` 登记的每个 URI，其 host 必须在 `app_verified_domains` 中存在 `status IN ('verified','expired')` 的记录，否则注册被拒。

**与 introspect 的关系**：`/oauth2/authorize-check` 的 `resource` 字段是资源端自报的作用域，与 token audience 是两个独立校验——token 的 `aud` 必须包含调用方登记的 audience（防跨资源重放），`resource`/`action` 是策略判定坐标（防越权）。两者不能互相替代。

### 4.5 显式权限码（替换推导式）

`admincontract` 的 `Route` 增加显式 `Permission` 字段：

```go
var Routes = []Route{
    {ID: "createOrg", Method: MethodPost, Path: "/api/v1/orgs",
     Scope: ScopeTenant, Permission: Permission{Resource: "org", Action: "create"}},
    ...
}
```

保留 `PermissionFor(method, fullPath)` 作为传输层映射，但权限坐标来自显式声明而非 `permissionCode(routeID)` 推导。删除 `actionAliases` 与复数变位规则。好处：改 route ID 不再静默改变权限语义。

`attrs` 承载权限坐标的现状改为 proto 显式字段：

```proto
message AuthorizeRequest {
  string token = 1;
  string tenant_id = 2;
  string resource = 3;
  string action = 4;
  string org_id = 5;
  map<string, string> attrs = 6;
  // 新增：语义权限坐标，attrs 不再承载授权主键
  string permission_resource = 7;
  string permission_action = 8;
}
```

### 4.6 实施顺序

| 批次 | 内容 | 依赖 | 理由 |
|---|---|---|---|
| **A** | 显式权限码（4.5）+ proto 字段 | 无 | 后续所有批次的基础；先消除推导式语义漂移 |
| **B** | `app_permission_points` 表 + 应用自助全量替换注册接口 + 软删除 + 授权边界（4.3 数据层） | A | 权限点目录是 scope 判定的前提 |
| **C** | scope 参与判定 + 交集签发（4.3 授权链路） | B | 核心：让权限点真正生效 |
| **D** | 判定路径 per-tenant 锁（4.2 改法一） | 无（可并行） | 独立于其他批次的性能修复，风险低 |
| **E** | RFC 7662 introspect 重写 + 删除 JS introspect + `client_credentials` 交集（4.4） | C | 契约合规与安全收口 |
| **F** | PAR + RFC 8414 + discovery 修正（4.4） | 无（可并行） | 标准符合性 |
| **G** | RFC 9728 资源方元数据 + 漂移检测（4.4） | B | 资源方自描述 |
| **H** | 域名验证（`app_verified_domains` + 状态机 + SSRF 防护）+ `resource_audiences` 开放（4.4） | B, C, G | 第三方应用获得自己的 audience；G 的 well-known 端点是 H 唯一验证路径的前提 |

**A、D、F 可并行**；C 依赖 B；E 依赖 C；G 依赖 B；H 依赖 B/C/G。**G 与 H 建议合并为同一批次**——H 的唯一验证方式就是 G 的 well-known 端点，两者拆开没有意义，且 H 单独实施会留下「元数据端点存在但未用于验证」的中间态。D 建议尽早做——它不依赖任何其他批次，且当前全局锁是所有租户共享的吞吐上限。

> H 依赖 G 的顺序值得注意：若先做 H 再做 G，域名验证只能走 DNS TXT，应用需额外配置 DNS；先做 G 则 well-known 端点同时服务自描述与域名验证，应用一次部署满足两件事。**已定案只做 well-known，因此 G+H 合并实施。**

### 4.7 明确不做

- **资源端本地判定（JWKS 验签 + 本地 RBAC）**：收益是可用性解耦/延迟/吞吐，代价是撤销延迟与「谁权威」分叉。在「撤销必须即时生效」的架构约束下不成立——拿架构一致性换性能，而本系统已明确选择架构一致性（ADR-0004）。集中式判定的性能问题修实现即可（§4.2），不需要换范式。
- **Device Authorization（RFC 8628）**：无 CLI/输入设备场景需求。出现需求时按 RFC 排期。
- **Token Exchange（RFC 8693）**：跨服务委托场景可由 service account + 权限点覆盖。真出现跨 audience 换票需求时再做。
- **CIBA**：无解耦认证场景需求。
- **JAR（RFC 9101）**：PAR 已覆盖参数完整性与保密性；JAR 的额外价值是签名授权请求，仅 FAPI 2.0 级场景需要。
- **mTLS Client Auth（RFC 8705）**：DPoP 已提供 sender-constraining，且 mTLS 在多云/容器环境运维成本高。
- **OPA bundle 下发**：引入第二种策略分发机制会让「谁权威」再次分叉。

### 4.8 风险与缓解

| 风险 | 缓解 |
|---|---|
| per-tenant 锁改造引入并发缺陷 | 语义不变（仅缩小锁粒度）；补充并发测试断言「旧 loader 不覆盖新 loader」在同租户内仍然成立 |
| 版本读取加缓存削弱撤销即时性 | 改法二为可选，需 ADR-0004 显式记录预算；MQ 推送路径不受影响 |
| 权限点全量替换误删导致授权中断 | 软删除 + deprecated 保留；被角色引用的权限点拒绝物理删除；注册接口返回生效列表供对账 |
| scope 判定上线后存量应用权限收缩 | 开发阶段不兼容旧数据；应用重新注册权限点目录是必需的接入步骤 |
| 应用自助注册越权修改其他应用的权限点 | 调用方 `client_id` 必须匹配路径 `{appID}`；不匹配返回 403（非 404）；补充跨应用越权测试 |
| 域名验证被 DNS rebinding / SSRF 绕过 | 拉取时拒绝私网段与云元数据地址；DNS 解析后校验实际 IP；不跟随跨域重定向；响应体 64KB 上限 |
| 域名所有权变更后旧 audience 仍被签发 | 30 天复验 + 7 天宽限 + `suspended` 停发；复验失败写审计事件 |
| 第三方替应用完成域名验证 | 挑战值由 IAM 签发且应用需在元数据中回显；一次性 TTL 24 小时 |
| 无公网 HTTPS 的应用拿不到自定义 audience | 接受该降级：用默认 `iam-userinfo`，token 不带专属 `aud`，跨资源重放防线弱于其他应用；不引入人工审核换取覆盖 |
| 应用注册大量权限点撑爆同意页 | `risk_level` 分档展示（0 直显 / 1–5 折叠 / >5 摘要+展开）；单应用总量技术上限 1024 |
| PAR 引入状态存储 | 复用现有 `authtxn` 一次性事务存储，语义一致（一次性消费 + TTL） |
| 移除 JS introspect 破坏 console | console 走管理 API（已有 `Authorize` 中间件），不使用 JS introspect |

---

## 5. 现有实现中不建议改动的部分

Review 也应当指出做对了什么。以下设计质量高于常见实现，保留：

1. **Token 密码学纪律**：`typ` 与 purpose 绑定、`alg` 白名单、per-tenant keyring、`iss` 精确匹配、`tid` 仅作密钥环索引（篡改只会选错环）
2. **撤销模型**：credential generation + jti + session + family 四层撤销，全局下线先递增代际再写加速标记
3. **策略快照一致性**：`LoadVersion` → `LoadSnapshot` → 二次 `LoadVersion` 校验，不一致重试（最多 3 次），保证版本与数据同视图
4. **fail-closed 一致性**：状态不可确认一律 503，绝不降级为「没有会话」/「空角色」/「允许」
5. **Deep module 构造期完整性**：`NewOIDCRouter` / `NewServer` 在依赖缺失时 panic，不存在「先注册 no-op、后注入」的降级路径
6. **tenant 强制注入**：仓储层 `db.BindTenant` / `db.Scoped`，租户隔离在存储层而非调用方自觉
7. **PKCE 强制 S256 + 精确 redirect_uri 匹配 + 拒绝 `client_secret_post`**
8. **DPoP 完整链路**：token 端点签发 `cnf.jkt`，introspect 强制持有证明，bearer token 带 DPoP 头反而拒绝

---

## 6. 决策定案与待确认

### 6.1 已定案（2026-12-09 讨论确认）

1. **集中式判定保持不变**，不引入资源端本地判定模式。IAM 集中注册所有权限点、auth-service 集中判定，与 ADR-0004 的撤销即时性自洽；本地判定的收益（可用性解耦、延迟、吞吐）在这个约束下不成立。
2. **补齐 OAuth 标准面**：PAR / RFC 8414 / RFC 9728 / RFC 7662 合规 introspect 均要做。
3. **权限点归属资源方**：新增 `app_permission_points`，全量替换注册，scope 真正参与判定。
4. **权限点由应用自助注册**，用自身 `client_credentials` token。理由：权限点语义归应用所有，权限点变更是应用发版事件，不应依赖租户管理员人工同步。授权边界见 §4.3（调用方 `client_id` 必须匹配路径 `{appID}`，不匹配返回 403 而非 404；注册权限点不等于获得权限）。
5. **`resource_audiences` 限定在已验证域名下**。理由：完全开放会引入 audience confusion 攻击（攻击者注册 victim 的 API URI 作为自己的 audience，拿到可在 victim API 使用的 token）。RFC 8707/9728 明确把 resource 值的验证责任交给部署方（RFC 9728 §7.6：「Secure determination of appropriate authorization servers... is out of scope」），因此域名验证是本系统必须自建的能力。
6. **域名验证只保留 well-known 端点（方式 B）**，不做 DNS TXT、不做人工审核。B 的安全强度足够：它证明「该应用控制了这个域名的 HTTPS 端点，且该端点自证是这个 resource」——比 DNS TXT（只证明域名所有权）更直接。人工审核会让信任根从密码学证明降级为人工判断，是安全性净损失。代价是无公网 HTTPS 的应用拿不到自定义 audience，只能用默认 `iam-userinfo`（不影响接入，只影响 audience 隔离强度）。设计见 §4.4。
7. **不设 `high` 风险权限点数量上限**，应用自行管理。`risk_level` 是纯展示元数据，不参与授权判定。保留的只有 `code` 格式校验与单应用总数量技术上限（1024，防存储与同意页性能问题，非安全策略）。设计见 §4.3。

### 6.2 待确认

无。五项设计决策已全部定案，可以进入实施。

实施前建议先确认一件事：**目标第三方应用中，有多少无法提供公网 HTTPS 端点？** 若占比高，需要重新评估「无自定义 audience」这个降级对这些应用是否可接受——它们的 token 将不带专属 `aud`，跨资源重放防线弱于其他应用。这不影响本方案的正确性，但影响接入方沟通预期。
