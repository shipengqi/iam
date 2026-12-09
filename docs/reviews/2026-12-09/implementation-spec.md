# IAM 认证授权改造实施规格书

> 日期：2026-12-09
> 设计来源：[integration-authz-review.md](integration-authz-review.md)（设计评审，含攻击面论证与业界标准对照）
> 本文档定位：**可直接执行的实施规格**。设计决策已在评审中定案，本文不重复论证，只给落点、验收与顺序。
> 项目约定：开发阶段不兼容旧数据、不留兼容壳；deep module（小接口 + 深实现）；租户隔离在存储层强制。

---

## 0. 实施前必读

### 0.1 已定案的设计决策（不再讨论）

| # | 决策 | 状态 |
|---|---|---|
| 1 | **保持集中式判定**，不引入资源端本地 JWKS 验签模式 | 定案 |
| 2 | **补齐 OAuth 标准面**：PAR / RFC 8414 / RFC 9728 / RFC 7662 合规 introspect | 定案 |
| 3 | **权限点归属资源方**，新增 `app_permission_points`，scope 真正参与判定 | 定案 |
| 4 | **权限点由应用自助注册**（自身 `client_credentials` token） | 定案 |
| 5 | **`resource_audiences` 限定已验证域名**，验证方式**只有 well-known 端点**（不做 DNS TXT、不做人工审核） | 定案 |
| 6 | **不设 `high` 风险权限点上限**，`risk_level` 是纯展示元数据不参与判定 | 定案 |

### 0.2 不可动摇的现有约束

实施中**不得破坏**以下已验证正确的设计（详见评审 §5）：

- **ADR-0004 权威权限收回**：撤销成功返回后，新授权判定必须使用新状态。`getSnapshot` 每次判定读主库 `policy_version` 是这个保证的实现，**不可移除**。
- **fail-closed 一致性**：状态不可确认一律 503，绝不降级为「没有会话」/「空角色」/「允许」。
- **Token 密码学纪律**：`typ` 与 purpose 绑定、`alg` 白名单（仅 RS256）、per-tenant keyring、`iss` 精确匹配、`tid` 仅作密钥环索引。
- **deep module 构造期完整性**：`NewOIDCRouter` / `NewServer` 在依赖缺失时 panic，不存在「先注册 no-op、后注入」的降级路径。
- **租户隔离**：`db.BindTenant` / `db.Scoped` 强制注入，不依赖调用方自觉。

### 0.3 迁移编号现状（重要）

**当前最新迁移是 `000035_app_builtin`（已占用）**，评审文档中写的 `000035_app_permission_points` / `000036_app_verified_domains` **编号需顺延**：

| 用途 | 正确编号 | 文件名 |
|---|---|---|
| 应用权限点目录 | **000036** | `000036_app_permission_points` |
| 应用已验证域名 | **000037** | `000037_app_verified_domains` |

每新增一个迁移，必须同步三处（否则 `make check-deploy-contract` 与 migrate plan 测试失败）：
1. `migrations/postgres/0000NN_xxx.{up,down}.sql`
2. `migrations/mysql/0000NN_xxx.{up,down}.sql`
3. `packages/go/platform/migrate/declaration.go` 的 `Migrations` 列表追加 `{Version: NN, Name: "0000NN_xxx"}`

参照 `000035_app_builtin` 的双库写法：PG 用 `ADD COLUMN IF NOT EXISTS`，MySQL 用 `information_schema` 条件 DDL（MySQL DDL 非事务，需可重入）。

---

## 1. 批次总览与依赖

| 批次 | 名称 | 依赖 | 可并行 |
|---|---|---|---|
| **A** | 显式权限码 + proto 字段 | 无 | A / D / F |
| **B** | 权限点目录（表 + 自助注册接口） | A | — |
| **C** | scope 参与判定 + 交集签发 | B | — |
| **D** | 判定路径 per-tenant 锁 | 无 | A / D / F |
| **E** | introspect 合规重写 + 端点拆分 | C | — |
| **F** | PAR + RFC 8414 + discovery 修正 | 无 | A / D / F |
| **G** | RFC 9728 资源方元数据 + 域名验证 + audience 开放 | B, C | — |

**推荐执行顺序**：`D → A → F → B → C → E → G`

- **D 最先做**：无依赖、风险最低、收益立即可见（当前全局锁是所有租户共享的吞吐上限）。
- **G 是 B/C 的下游**，且**不可拆分为两个批次**——域名验证的唯一方式就是 RFC 9728 的 well-known 端点，拆开会留下「元数据端点存在但未用于验证」的中间态。

---

## 2. 批次 D：判定路径 per-tenant 锁

### 2.1 问题

`packages/go/rbac/enforcer.go`：

```go
type Enforcer struct {
	store     PolicyStore
	ttl       time.Duration
	mu        sync.RWMutex
	loadMu    sync.Mutex          // ← 全局单锁，所有租户共用
	snapshots map[string]*tenantSnapshot
}

func (e *Enforcer) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	e.loadMu.Lock()               // ← 在 DB 读取之前获取
	defer e.loadMu.Unlock()
	authority, authoritative := e.store.(AuthoritativePolicyStore)
	for attempt := 0; attempt < 3; attempt++ {
		var version int64
		if authoritative {
			version, err = authority.LoadVersion(ctx, tenantID)   // ← 持锁做主库往返
		}
		...
	}
}
```

**两个缺陷叠加**：锁粒度是全局单锁（非 per-tenant），且锁在 `LoadVersion` 之前获取、整个主库查询期间持有、无 fast path。

**后果**：全进程所有租户的每一次鉴权判定串行通过同一把锁。DB 往返 2ms 时全局吞吐上限约 500 QPS，且由所有租户共享——租户数增加不缓解，只把队列拉长。

**锁的原始意图只需 per-tenant 粒度**：注释声明是「Serialize loading/publication so an older loader cannot overwrite a newer one」，不同租户快照互不相关，跨租户串行是纯副作用。

### 2.2 改法（必做）

`packages/go/rbac/enforcer.go`：

```go
type Enforcer struct {
	store     PolicyStore
	ttl       time.Duration
	mu        sync.RWMutex
	loadLocks sync.Map          // tenantID(string) → *sync.Mutex；替换 loadMu
	snapshots map[string]*tenantSnapshot
}

// tenantLoadLock 返回该租户专属的加载锁。语义与原 loadMu 完全一致
// （防旧 loader 覆盖新 loader），只是不再跨租户串行。
func (e *Enforcer) tenantLoadLock(tenantID string) *sync.Mutex {
	lock, _ := e.loadLocks.LoadOrStore(tenantID, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

func (e *Enforcer) getSnapshot(ctx context.Context, tenantID string) (*tenantSnapshot, error) {
	loadLock := e.tenantLoadLock(tenantID)
	loadLock.Lock()
	defer loadLock.Unlock()
	// 以下逻辑不变：LoadVersion → 快照命中判断 → loadView → 二次 LoadVersion 校验 → 发布
}
```

**保持不变**：`LoadVersion` 每次判定仍读主库（ADR-0004 要求，不可移除）；3 次重试逻辑；版本与数据同视图校验。

### 2.3 可选改法（需你决策，默认**不做**）

给 `LoadVersion` 加 200ms 进程内缓存，让同租户并发判定共享一次版本读取。

**代价**：撤销延迟上限从「即时」变为「200ms」，需在 ADR-0004 中显式记录为有意的预算。
**不做的影响**：per-tenant 锁已消除跨租户串行，同租户内仍是「每判定一次主库查询」。若压测显示单租户吞吐不足再启用此项。

> 注意：MQ `policy.changed` → `Invalidate(tenantID)` 推送路径已存在，版本校验是双保险。缓存只影响「推送丢失」这个兜底场景。

### 2.4 验收

1. **并发吞吐**：N 个租户各 M 并发判定，总吞吐应随租户数近似线性增长，而非停留在单锁上限。测试用例建议 N=8、M=50。
2. **同租户串行保证仍在**：同租户并发判定下，最终发布的快照版本必须等于 `LoadVersion` 返回的最新版本（不能出现旧 loader 覆盖新 loader）。
3. **撤销即时性回归**：撤销角色绑定后，下一次判定必须失败（`allowed=false`）。
4. **fail-closed 回归**：`LoadVersion` 返回错误时，`getSnapshot` 必须返回错误，不得返回旧快照。
5. `go test ./packages/go/rbac/...` 全绿；`go vet` 干净。

---

## 3. 批次 A：显式权限码 + proto 字段

### 3.1 问题

`packages/go/platform/admincontract/contract.go` 的 `permissionCode(routeID)` 从 camelCase route ID 推导权限码：

```go
func permissionCode(routeID string) (string, string) {
	parts := camelParts(routeID)          // 驼峰切分
	first := strings.ToLower(parts[0])
	action, ok := actionAliases[first]    // create/add/bind/grant → create；get/list/export → read ...
	if !ok { action = first }
	domainParts := parts[1:]
	// 复数变位：ies→y、s 剥离、ics 例外
	return strings.ToLower(strings.Join(domainParts, "-")) + ":" + action, action
}
```

**风险**：route ID 改名会静默改变权限坐标，进而改变策略语义（角色绑定的权限码失效）。权限码应是**显式声明的稳定标识**，不是从标识符形态推断的派生值。

### 3.2 改法

**第一步：`Route` 增加显式 `Permission` 字段**

`packages/go/platform/admincontract/contract.go`：

```go
type Route struct {
	ID     string
	Method Method
	Path   string
	Scope  Scope
	Intent string
	// Permission 是显式声明的语义权限坐标，替代从 ID 推导。
	// 权限码是稳定业务标识，改 route ID 不得改变它。
	Permission Permission
}

// Permission 返回显式声明的权限坐标。
func (r Route) Permission() Permission { return r.Permission }
```

**第二步：`routes.go` 的 `route()` 辅助函数增加权限参数**

当前有 97 个 route 声明（`grep -c "route(" packages/go/platform/admincontract/routes.go`），每个都需要补权限坐标：

```go
// 改前
func route(id string, method Method, path string, scope Scope, intent string) Route {
	return Route{ID: id, Method: method, Path: path, Scope: scope, Intent: intent}
}

// 改后
func route(id string, method Method, path string, scope Scope, intent string,
	resource, action string) Route {
	return Route{
		ID: id, Method: method, Path: path, Scope: scope, Intent: intent,
		Permission: Permission{Resource: resource, Action: action},
	}
}
```

调用示例：

```go
route("createOrg", MethodPost, "/api/v1/orgs", ScopeTenant, "ORG_CREATE", "org", "create"),
route("listOrgs", MethodGet, "/api/v1/orgs", ScopeTenant, "", "org", "read"),
route("moveOrg", MethodPatch, "/api/v1/orgs/:id/move", ScopeTenant, "", "org", "update"),
route("deleteOrg", MethodDelete, "/api/v1/orgs/:id", ScopeTenant, "ORG_DELETE", "org", "delete"),
route("setMembershipStatus", MethodPatch, "/api/v1/orgs/:id/users/:membership_id/status",
	ScopeTenant, "", "membership", "update"),
```

**迁移原则**：新声明的 `(resource, action)` 必须与当前 `permissionCode(id)` 的输出**逐字一致**，保证策略语义不变。逐条对照现有推导结果填写，不要顺手"修正"命名。

**第三步：删除推导逻辑**

删除 `permissionCode()`、`camelParts()`、`isUpper()`、`actionAliases` 表。`PermissionFor(method, fullPath)` 保持不变（它按 path+method 查 Routes，然后读显式 Permission）。

**第四步：proto 显式字段（语义权限坐标不再走 attrs）**

`packages/go/proto/auth.proto`：

```proto
message AuthorizeRequest {
  string token = 1;
  string tenant_id = 2;
  string resource = 3;     // transport path，保留给平台授权分支
  string action = 4;       // 小写 HTTP method
  string org_id = 5;
  map<string, string> attrs = 6;   // 仅 ABAC 属性，不再承载授权主键
  // 新增：语义权限坐标。attrs 不再承载授权主键。
  string permission_resource = 7;
  string permission_action = 8;
}
```

`apps/auth-service/internal/grpcserver/server.go` 的 `Authorize`（约 417-426 行）改为读显式字段：

```go
// 改前：attrs 可被调用方覆盖语义坐标
resource := req.GetResource()
action := strings.ToLower(req.GetAction())
if code := strings.TrimSpace(req.GetAttrs()[admincontract.PermissionResourceAttr]); code != "" {
	resource = code
}
if semantic := strings.TrimSpace(req.GetAttrs()[admincontract.PermissionActionAttr]); semantic != "" {
	action = semantic
}

// 改后：显式字段优先，attrs 中的旧 key 一律忽略
resource := req.GetResource()
action := strings.ToLower(req.GetAction())
if pr := strings.TrimSpace(req.GetPermissionResource()); pr != "" {
	resource = pr
}
if pa := strings.TrimSpace(req.GetPermissionAction()); pa != "" {
	action = pa
}
```

`apps/admin-apiserver/internal/auth/middleware.go` 的 `Authorize` 调用改用新字段（`attrs` 不再放 `permission.Attrs()`）。

**proto 重新生成**：本机无 `protoc` 二进制，用 `buf` 生成（参照 R-09 实施记录）。

### 3.3 验收

1. **权限码零漂移**：写一个测试，遍历 `Routes`，断言每个 route 的 `Permission()` 与旧 `permissionCode(routeID)` 的输出完全一致（迁移期测试，迁移完成后删除）。
2. **改 ID 不改权限**：改一个 route 的 ID，断言其 `Permission()` 不变。
3. **未声明路由 fail-closed**：`PermissionFor` 对未声明的 method+path 返回 `false`，中间件返回 403。
4. **attrs 不能覆盖权限坐标**：构造 `attrs` 含 `iam.permission.resource` 的请求，断言其不生效（只读显式字段）。
5. `go test ./packages/go/platform/admincontract/...`、`go test ./apps/admin-apiserver/...`、`go test ./apps/auth-service/...` 全绿。
6. `make gen-contract` 后 `apps/console-web/src/admin-contract.generated.ts` 无漂移（`admincontract` 有 drift 测试）。

---

## 4. 批次 F：PAR + RFC 8414 + discovery 修正

### 4.1 F-1：discovery issuer 不一致修正

**问题**：`apps/auth-service/internal/handler/oidc_handler.go` 约 436-453 行：

```go
"authorization_endpoint": issuer + "/oauth2/authorize",     // ← per-tenant issuer
"token_endpoint":         issuer + "/oauth2/token",         // ← per-tenant issuer
"revocation_endpoint":    r.issuer + "/oauth2/revoke",      // ← 根 issuer，不一致
"end_session_endpoint":   r.issuer + "/oauth2/end_session", // ← 根 issuer，不一致
"introspection_endpoint": issuer + "/api/v1/introspect",    // ← per-tenant issuer
```

`issuer` 是 per-tenant（`m.IssuerForTenant(tenantID)`），`r.issuer` 是根。同一文档混用两个 issuer 根。

**改法**：`revocation_endpoint` / `end_session_endpoint` 改为 `issuer + ...`；同时在 `s.Routes(...)` 中为 `/oauth2/revoke` 和 `/oauth2/end_session` 补 `pathTenant` 变体（当前只有根路径，per-tenant issuer 拼出的 URL 会 404）：

```go
pathTenant(http.MethodPost, "/oauth2/revoke", r.revokeToken),
pathTenant(http.MethodGet, "/oauth2/end_session", r.endSession),
pathTenant(http.MethodPost, "/oauth2/end_session", r.endSession),
```

**验收**：per-tenant discovery 文档中所有端点的 origin 与 `issuer` 一致；按 discovery 拼出的每个 URL 都能访问（不 404）。

### 4.2 F-2：RFC 8414 Authorization Server Metadata

新增端点（根 + per-tenant）：

```
GET /.well-known/oauth-authorization-server
GET /t/:tenantID/.well-known/oauth-authorization-server
```

内容与 OIDC Discovery 对齐但**不含 OIDC 专有字段**（无 `id_token_signing_alg_values_supported`、`claims_supported`、`subject_types_supported` 等）。至少包含：

```json
{
  "issuer": "https://iam.example/t/tenant-a",
  "authorization_endpoint": ".../oauth2/authorize",
  "token_endpoint": ".../oauth2/token",
  "jwks_uri": ".../oauth2/jwks",
  "revocation_endpoint": ".../oauth2/revoke",
  "introspection_endpoint": ".../oauth2/introspect",
  "pushed_authorization_request_endpoint": ".../oauth2/par",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials"],
  "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
  "code_challenge_methods_supported": ["S256"],
  "scopes_supported": ["openid", "profile", "email", "phone"],
  "authorization_details_types_supported": [],
  "dpop_signing_alg_values_supported": ["RS256", "ES256"]
}
```

**实现建议**：抽一个 `metadataMap(issuer string, oidc bool)` 函数，`discovery` 与新端点共用，避免两份字段列表漂移。

**验收**：两个端点返回的 `issuer` 与请求的 issuer 根一致；OIDC Discovery 与 AS Metadata 的共有字段值相同。

### 4.3 F-3：PAR（RFC 9126）

**端点**（根 + per-tenant）：

```
POST /oauth2/par
POST /t/:tenantID/oauth2/par
```

**流程**：

```
POST /oauth2/par
Content-Type: application/x-www-form-urlencoded
Authorization: Basic <client>          （confidential 必填；public 用 client_id）

response_type=code&client_id=...&redirect_uri=...&scope=...&
code_challenge=...&code_challenge_method=S256&state=...&nonce=...

→ 201 {"request_uri": "urn:ietf:params:oauth:request_uri:<random>", "expires_in": 60}
→ 400 {"error": "invalid_request", "error_description": "..."}
```

**`/oauth2/authorize` 改为只接受 `client_id` + `request_uri`**：

1. 收到 `request_uri` 后从 PAR 存储取出完整参数
2. 逐项校验与请求一致（`client_id` 必须匹配）
3. **一次性消费**（消费后立即删除），TTL 60 秒
4. 不接受裸参数（除 `client_id` + `request_uri`）——FAPI 2.0 要求

**存储**：复用现有 `apps/auth-service/internal/authtxn` 的一次性事务存储，语义一致（一次性消费 + TTL）。若 `authtxn` 的键类型不适合存 PAR 记录，新增一个 `parstore` seam（deep module：接口只有 `Save` / `Take`）。

**客户端校验**：`client.Check(grant, scope, resource)` 必须在 PAR 阶段就执行，不等到 authorize（提前失败）。PKCE 也在 PAR 阶段校验格式。

**租户级开关**：`require_pushed_authorization_requests`（布尔，默认 `true`）。为 `true` 时 `/oauth2/authorize` 拒绝裸参数；为 `false` 时兼容裸参数（供受控内部客户端使用）。这个开关存租户配置（`tenantadmission` 的 `Config()` 链路）。

**客户端 SDK 改动**：
- `packages/go/sdk`：`AuthCodeURL` 增加 PAR 分支（先 POST PAR 拿 `request_uri`，再拼 authorize URL）
- `packages/sdk-js/src/client.ts`：`hostedLoginURL` 同理
- `apps/console-web/src/oidc.ts`：走 PAR（当前硬编码 `resource: "iam-admin"`）

**验收**：
1. PAR 成功后 `request_uri` 可用于 authorize，换发 token 正常。
2. `request_uri` 第二次使用必须失败（一次性）。
3. `request_uri` 超过 60 秒后失败。
4. `request_uri` 与 `client_id` 不匹配时失败。
5. PAR 阶段就拒绝未注册的 scope / redirect_uri / grant_type（`invalid_scope` / `invalid_request` / `unauthorized_client`）。
6. `require_pushed_authorization_requests=true` 时裸参数 authorize 返回 `invalid_request`。
7. 超长 scope 列表（50 个权限点）能通过 PAR 正常授权——这是 PAR 的核心价值之一。

---

## 5. 批次 B：权限点目录

### 5.1 迁移 000036

`migrations/postgres/000036_app_permission_points.up.sql`：

```sql
CREATE TABLE IF NOT EXISTS app_permission_points (
    id            VARCHAR(36) PRIMARY KEY,
    tenant_id     VARCHAR(36) NOT NULL,
    app_id        VARCHAR(36) NOT NULL,
    code          VARCHAR(128) NOT NULL,
    name          VARCHAR(255) NOT NULL,
    description   VARCHAR(512),
    risk_level    VARCHAR(16) NOT NULL DEFAULT 'low',
    status        VARCHAR(16) NOT NULL DEFAULT 'active',
    manifest_hash VARCHAR(64) NOT NULL,
    version       BIGINT NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_point_risk CHECK (risk_level IN ('low','medium','high')),
    CONSTRAINT ck_point_status CHECK (status IN ('active','deprecated')),
    CONSTRAINT fk_point_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uk_app_point ON app_permission_points (tenant_id, app_id, code);
CREATE INDEX IF NOT EXISTS idx_point_app ON app_permission_points (tenant_id, app_id, status);
```

`000036_app_permission_points.down.sql`：`DROP TABLE IF EXISTS app_permission_points;`

`migrations/mysql/000036_app_permission_points.up.sql`：`ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`，`DATETIME(6)` 替 `TIMESTAMPTZ`，CHECK 约束按 MySQL 8 语法。参照 `000027_oauth_grants.up.sql` 的 MySQL 写法。

**注意**：`apps` 表当前是否有 `(tenant_id, id)` 唯一约束？`000001_init.up.sql` 只有 `UNIQUE KEY uk_apps_tenant_client (tenant_id, client_id)`。外键需要被引用列有唯一索引——若缺，先在 000036 补：

```sql
ALTER TABLE apps ADD CONSTRAINT uk_apps_tenant_id UNIQUE (tenant_id, id);
```

（参照 `000017_authorization_scopes.up.sql` 对 `roles` / `role_bindings` 补 `uk_roles_tenant_id` / `uk_bindings_tenant_id` 的做法。）

`packages/go/platform/migrate/declaration.go` 追加：

```go
{Version: 36, Name: "000036_app_permission_points"},
```

### 5.2 Domain 实体

`packages/go/domain/entity.go` 新增：

```go
// AppPermissionPoint 是应用自助注册的权限点。code 在应用内唯一，
// 跨应用隔离靠 app_id。与 permissions 表（IAM 管理面权限点）分表，
// 避免与 console:admin 等管理权限混命名空间。
type AppPermissionPoint struct {
	ID           string    `json:"id" gorm:"primaryKey;size:36"`
	TenantID     string    `json:"tenant_id" gorm:"size:36;not null"`
	AppID        string    `json:"app_id" gorm:"size:36;not null"`
	Code         string    `json:"code" gorm:"size:128;not null"`
	Name         string    `json:"name" gorm:"size:255;not null"`
	Description  string    `json:"description,omitempty" gorm:"size:512"`
	RiskLevel    string    `json:"risk_level" gorm:"size:16;not null;default:low"`
	Status       string    `json:"status" gorm:"size:16;not null;default:active"`
	ManifestHash string    `json:"manifest_hash" gorm:"size:64;not null"`
	Version      int64     `json:"version" gorm:"not null;default:1"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}
```

### 5.3 注册接口

```
PUT /api/v1/apps/:appID/permission-points
Authorization: Bearer <app 自身 client_credentials token>
Content-Type: application/json

{
  "manifest_version": "2026-12-09T10:00:00Z",
  "points": [
    {"code": "orders:read",  "name": "读取订单", "description": "...", "risk_level": "low"},
    {"code": "orders:write", "name": "创建/修改订单", "risk_level": "medium"}
  ]
}

→ 200 {
    "manifest_hash": "sha256:...",
    "version": 3,
    "active":   ["orders:read", "orders:write"],
    "deprecated": ["orders:export"],
    "rejected": []
  }
→ 403 调用方不是该 app（不返回 404，防枚举）
→ 422 code 格式错误 / 超过总量上限
```

**授权边界（关键）**：

1. **调用方身份必须匹配路径 appID**：token 的 `client_id` 必须等于 `apps.id = :appID` 的 `client_id`；`actor_type=service`。不匹配返回 **403 而非 404**（404 会让应用枚举其他 app 的存在）。
2. **租户管理员可代注册**（运维兜底）：走管理面 `Authorize` 的既有权限点判定（`app` 资源的 `update` action）。
3. **防 scope 自举**：权限点 `status=active` 只表示「目录中已声明」，**不表示任何用户已拥有**。注册接口不得让应用获得新能力——能否授予用户由租户管理员的角色配置决定。

**全量替换语义**：

- 不是增量 add/delete。应用删掉某个权限点后 IAM 必须知道它消失了；增量接口会让残留权限点继续被授权。
- 幂等：相同 `manifest_hash` 重复提交返回相同结果，**不递增 version**。
- **软删除**：从清单消失的权限点标记 `status=deprecated`，立即从新 token 签发中排除。被角色引用时**不允许物理删除**。
- 响应返回 `manifest_hash` 与 IAM 实际生效的权限点列表，供应用对账。

**校验规则**：

| 项 | 规则 | 错误 |
|---|---|---|
| `code` 格式 | `^[a-z0-9][a-z0-9._:-]{0,127}$`（禁空白与控制字符） | 422 |
| `code` 重复 | 清单内重复 | 422 |
| `name` | 非空，≤255 字符 | 422 |
| `risk_level` | `low` / `medium` / `high`；缺省 `low` | 422 |
| 总量 | 单应用 active + deprecated ≤ **1024**（技术上限，防存储膨胀与同意页性能，非安全策略） | 422 |
| `manifest_version` | 非空字符串，仅用于审计记录 | 422 |

**`risk_level` 定位**：**纯展示元数据，不参与任何授权判定**。唯一作用是同意页差异化展示（`high` 需二次确认）。IAM 不验证其真实性。同意页按 `high` 数量分档：0 个直接展示 / 1–5 个折叠 / >5 个显示摘要 + 展开。

**审计**：注册与变更写审计事件（应用身份 `svc_` subject、`manifest_hash`、增删集合、`manifest_version`）。

### 5.4 路由注册

`apps/admin-apiserver` 的路由需要新增 `PUT /api/v1/apps/:appID/permission-points`。这是**自助接口**，不走 `admincontract` 的管理面权限推导（因为调用方是应用自身，不是租户管理员）。

**实现建议**：在 admin-apiserver 中新增独立的 `apppermission` handler 包，路由注册在**不经 `auth.Middleware` 的公开组**上，但自身实现 token 校验（用 `auth-service` 的 `ValidateToken` 或本地验签 + `client_id` 匹配）。

### 5.5 验收

1. 应用用自身 `client_credentials` token 注册成功；用另一个 app 的 token 注册返回 403。
2. 用不存在的 appID 返回 403（不是 404）。
3. 相同 manifest 重复提交：version 不变、幂等。
4. 删掉一个权限点后：该 code 状态变 `deprecated`；新 token 的 scope 不再包含它；被角色引用的权限点拒绝物理删除。
5. `code` 格式错误、重复、超过 1024 个 → 422。
6. 租户管理员 token 可代注册。
7. 注册权限点后，用户**并未**获得该权限（防自举）——必须通过角色绑定才获得。
8. 审计事件记录了 `manifest_hash` 与增删集合。
9. 迁移在 PG 与 MySQL 双库 up → down → up 通过。

---

## 6. 批次 C：scope 参与判定 + 交集签发

### 6.1 当前问题

**scope 从未参与鉴权判定**。完整链路：

1. `authorize`：`client.Check()` 只校验「scope ⊆ `app.scopes` 注册列表」，**不校验用户是否拥有该权限**
2. `exchange`：scope 原样写入 token claim
3. `introspect` / `Authorize`：判定只走 `policies.Evaluate(subject, org, resource, action)`，**`claims.Scope` 一次都没被读**
4. `client_credentials`：scope 只是禁止含 "admin" 的字符串

结论：scope 是装饰性的。真正生效的是 RBAC 角色 + 资源端自报的 `resource`/`action`。

### 6.2 改法一：scope 作为能力上界参与集中判定

`apps/auth-service/internal/grpcserver/server.go` 的 `Authorize`：

```go
// 在 policies.Evaluate 之前增加 OAuth 授权面判定
// 语义坐标必须落在 token 签发的 scope 覆盖范围内
if !scopeCovers(claims.Scope, resource, action) {
	return &authpb.AuthorizeResponse{
		Allowed: false, UserId: resolved.Claims.Subject, TenantId: tenantID,
		ErrorCode: "SCOPE_INSUFFICIENT",
	}, nil
}
decision, err := s.policies.Evaluate(ctx, tenantID, resolved.Claims.Subject,
	req.GetOrgId(), resource, action, attrs)
```

**`scopeCovers(scope, resource, action)` 的语义**：token 的 scope 列表中是否存在一个权限点，其 `(resource, action)` 覆盖请求的语义坐标。

覆盖规则（保持与 RBAC 的 keyMatch2 一致，避免两套语义）：
- 精确匹配：`resource == code` 且 `action == point.action`
- 通配：仅 IAM 内建权限点可通配（`console:admin` → `*`）；**应用注册的权限点一律不支持通配**（防止应用注册 `*` 获得全量能力）

`SCOPE_INSUFFICIENT` 与策略拒绝区分：前者是 OAuth 授权面拒绝，后者是 RBAC 拒绝。资源端可据此诊断。

### 6.3 改法二：交集签发（authorize / token 阶段）

`apps/auth-service/internal/oidc/flow.go`：

**authorize 阶段**：请求 scope ∩ 用户实际拥有的权限点 = 签发 scope。

```
authorize 请求 scope=orders:read orders:write orders:delete
  ↓
Client.Check：scope 必须在 app 已注册的 active 权限点目录内（fail-closed）
  ↓
用户授权判定：用户实际拥有的权限点 ∩ 请求的 scope
  ↓
签发 token，scope claim = 交集
```

**交集签发（降级而非整体拒绝）**：应用多要一个用户没有的权限点，不应导致用户完全登不进。签发交集，并在 token 响应中通过 `scope` 字段回显实际签发的范围（OAuth 允许 AS 缩小 scope）。

**用户实际拥有的权限点从哪来**：`policies.RolesFor(tenantID, subject)` → 角色 → `role_permissions` → 权限码。需要一个把「角色集合」展开为「权限码集合」的查询（新增 `policysnapshot` 的 `PermissionsFor` 方法）。

**`client_credentials`**（`Flow.ClientCredentials`，约 192-225 行）：请求 scope ∩ 该 service account 通过 `role_bindings`（`svc_` subject）获得的权限点。空交集返回 `invalid_scope`。这消除「scope 与 role 两套并行机制」的现状。

### 6.4 `apps.scopes` 与权限点目录的关系

**`apps.scopes` 不再是自由字符串列表**，改为从权限点目录派生：授权时可用的 scope = 该 app 的 `active` 权限点 ∪ OIDC 内建 scope（`openid` / `profile` / `email` / `phone`）。

`Client.Check` 的 scope 校验改为查权限点目录（fail-closed）：未在目录中的 scope 返回 `invalid_scope`。

**`allowedScopes` 白名单**（`apps/admin-apiserver/internal/service/app_service.go:77`）的处理：
- OIDC 内建 scope（`openid` / `profile` / `email` / `phone`）保留白名单校验
- 业务权限点 scope **不再走 `checkList`**，改为查权限点目录
- service account 的「禁 admin 词」检查保留（`strings.Contains(lower, "admin")`）

### 6.5 验收

1. **scope 真正生效**：用户只有 `orders:read` 权限，应用请求 `orders:read orders:write` → token 的 scope 只有 `orders:read`；资源端用该 token 请求 `orders:write` 的语义坐标 → `SCOPE_INSUFFICIENT`。
2. **交集而非拒绝**：应用请求用户完全没有的权限点，授权仍成功（签发空交集或部分交集），不整体拒绝。
3. **应用注册了未拥有的权限点不导致提权**：注册 `orders:delete` 但用户无该权限 → 判定拒绝。
4. **通配防护**：应用注册 `*` 或 `orders:*` 作为权限点 → 注册被拒（422）或判定不通配。
5. **`client_credentials` 交集**：service account 请求超出其角色权限的 scope → `invalid_scope`。
6. **未注册 scope fail-closed**：请求的 scope 不在应用权限点目录中 → `invalid_scope`。
7. `go test ./apps/auth-service/...` 全绿。

---

## 7. 批次 E：introspect 合规重写 + 端点拆分

### 7.1 现状问题

1. **契约互斥**：`apps/auth-service/internal/handler/introspect_handler.go` 强制 `BasicAuth()` 认证调用方（RFC 7662 要求，正确），但 `packages/sdk-js/src/client.ts` 的 `introspect()` 用 `Authorization: Bearer <被检token>`。**生产配置下 JS SDK 的 introspect 必然 401。**
2. **语义不是 RFC 7662**：响应是 `{"success":true,"data":{"allowed":...}}` 自定义 envelope，不是 `{"active":true, ...}` 顶层结构。
3. **浏览器不该发起资源端鉴权**：JS SDK 的 `introspect()` 让前端把 token 交给 auth-service 做资源判定，调用方 secret 无法在浏览器安全持有。

### 7.2 拆成两个端点

**端点一：RFC 7662 合规 introspect**

```
POST /oauth2/introspect            （新增；根 + per-tenant）
Authorization: Basic <resource server credentials>
Content-Type: application/x-www-form-urlencoded

token=<...>&token_type_hint=access_token

→ 200 {"active": true, "scope": "orders:read", "client_id": "...",
        "sub": "u_...", "exp": 1733212800, "iat": 1733212200,
        "aud": "https://api.example", "iss": "https://iam.example/t/t-a",
        "token_type": "Bearer", "permissions": ["orders:read"],
        "actor_type": "user", "tid": "t-a", "pv": 3, "jti": "..."}
→ 200 {"active": false}     （无效 / 过期 / 撤销 / audience 不符 —— 一律 200 + active:false）
```

**关键要求**：
- 顶层 JSON 字段，**不用 envelope**（OAuth 标准响应）
- 调用方认证：`client_secret_basic`，与现有 `ClientIntrospectAuthenticator` 一致
- 无效 token 返回 200 + `active:false`，**不是 401**（401 保留给调用方认证失败）
- 响应 `Cache-Control: no-store`
- `resource_audiences` 校验保留：调用方只能 introspect 自己登记的 audience 的 token

**端点二：集中式策略判定（保留现有语义，显式命名）**

```
POST /oauth2/authorize-check      （新路径；根 + per-tenant）
Authorization: Basic <resource server credentials>
Content-Type: application/json

{"token": "...", "resource": "...", "action": "...", "org_id": "...", "attrs": {...}}

→ 200 {"allowed": true, "user_id": ..., "tenant_id": ..., "roles": [...],
        "policy_version": ..., "actor_type": ...}
→ 200 {"allowed": false, "error_code": "SCOPE_INSUFFICIENT"}
→ 401 {"error": "invalid_client"}     （调用方认证失败）
```

沿用现有 `introspect` 的实现逻辑，路径改名并支持标准 OAuth 错误格式。

**删除**：`/api/v1/introspect`（旧路径）与其 envelope 响应。

**删除**：`packages/sdk-js/src/client.ts` 的 `introspect()` 方法——浏览器不做资源端鉴权。同步删除 `packages/sdk-js/src/introspect.test.ts`。

**SDK 改动**：`packages/go/sdk/introspect.go` 的 `HTTPIntrospector` 指向新路径 `/oauth2/authorize-check`，响应解析保持 envelope 兼容（或改标准 OAuth 错误）。

### 7.3 验收

1. `/oauth2/introspect` 对有效 token 返回 `active:true` + 标准字段；对无效/过期/撤销 token 返回 `active:false`（200）。
2. 调用方未认证返回 401；public client / `none` 认证方法返回 401。
3. 调用方 introspect 非自己登记 audience 的 token → 401 或 `active:false`。
4. `/oauth2/authorize-check` 判定结果与 gRPC `Authorize` 一致（同一组用例跑两条路径断言）。
5. `packages/sdk-js` 不再有 `introspect` 导出。
6. DPoP-bound token 的持有证明校验在两个端点都生效（现有逻辑不丢）。

---

## 8. 批次 G：RFC 9728 + 域名验证 + audience 开放

> **G 不可拆分**：域名验证的唯一方式就是 RFC 9728 的 well-known 端点，拆开会留下「元数据端点存在但未用于验证」的中间态。

### 8.1 为什么需要域名验证

RFC 8707 §5：「An audience-restricted access token that is legitimately presented to a resource cannot then be taken by that resource and presented elsewhere for illegitimate access to other resources.」

若 `resource_audiences` 完全开放，攻击者可注册 `https://api.victim.com` 作为自己应用的 audience，拿到 `aud=https://api.victim.com` 的 token。若 victim 的 API 信任本 IAM 签发的 token（同一信任域内的第三方应用正是这个场景），攻击者就能凭自己应用的 token 访问 victim 的 API——**audience confusion / token redirection**。

**两份 RFC 都不提供 resource 值的注册机制**：RFC 8707 说可接受性「at its sole discretion based on local policy or configuration」；RFC 9728 §7.6 直接说「Secure determination of appropriate authorization servers to use with a protected resource for all use cases is out of scope for this specification」。**域名验证是本系统必须自建的能力。**

### 8.2 迁移 000037

`migrations/postgres/000037_app_verified_domains.up.sql`：

```sql
CREATE TABLE IF NOT EXISTS app_verified_domains (
    id          VARCHAR(36) PRIMARY KEY,
    tenant_id   VARCHAR(36) NOT NULL,
    app_id      VARCHAR(36) NOT NULL,
    domain      VARCHAR(253) NOT NULL,
    challenge   VARCHAR(255) NOT NULL,
    status      VARCHAR(16) NOT NULL,
    verified_at TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT ck_vd_status CHECK (status IN ('pending','verified','expired','suspended')),
    CONSTRAINT fk_vd_app FOREIGN KEY (tenant_id, app_id) REFERENCES apps(tenant_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uk_app_domain ON app_verified_domains (tenant_id, app_id, domain);
```

**无 `method` 列**——验证方式唯一（well-known），不存在多路径信任根差异需要区分。

`declaration.go` 追加 `{Version: 37, Name: "000037_app_verified_domains"}`。

### 8.3 验证流程

**应用侧发布**（RFC 9728）：

```
GET https://api.example.com/.well-known/oauth-protected-resource

{
  "resource": "https://api.example.com",
  "authorization_servers": ["https://iam.example/t/tenant-a"],
  "scopes_supported": ["orders:read", "orders:write"],
  "bearer_methods_supported": ["header"],
  "iam_challenge": "<IAM 签发的一次性挑战值>"
}
```

**IAM 侧流程**：

```
POST /api/v1/apps/:appID/domains/:domain/verify
Authorization: Bearer <app 自身 client_credentials token>

→ 202 {"status": "pending", "challenge": "...", "expires_in": 86400}
   IAM 签发一次性挑战值（TTL 24 小时），状态 pending

GET /api/v1/apps/:appID/domains/:domain/verify-status
→ 200 {"status": "verified", "verified_at": "...", "expires_at": "..."}
```

**校验步骤**（IAM 拉取后）：

1. URL 构造：`https://<domain>/.well-known/oauth-protected-resource`（RFC 9728 §1.2 的构造规则：host 后若有 path 则插入到 path 之前）
2. TLS 校验按 RFC 9525，证书必须对该 domain 有效
3. 响应 `resource` 字段必须与被验证的 resource identifier **逐码点精确相等**（RFC 9728 §3.3 / §6：不做 Unicode 归一化，不等则 MUST NOT 使用）
4. 响应 `iam_challenge` 必须等于 IAM 签发的挑战值（**防第三方替应用完成验证**）
5. 校验通过 → `status=verified`，`verified_at=now`，`expires_at=now+30d`

**状态机**：

```
unverified ──(提交验证请求)──> pending ──(校验通过)──> verified
                                  │
                                  └──(超时/失败)──> unverified（可重试）

verified ──(定期复验失败)──> expired ──(宽限期后)──> suspended
```

- **复验周期 30 天**（well-known 内容可能变），失败进入 `expired` 宽限 7 天，宽限期后 `suspended`：新 token 不再签发该 audience，已签发 token 在 TTL 内仍有效
- `verified` 状态绑定「域名 + 应用」二元组；同一域名可被多个应用验证，但每个应用需独立完成验证
- **域名验证通过 ≠ 允许任意 path**：`resource_audiences` 登记的完整 URI 必须落在已验证域名的 host 下，path 可不同（验证了 `api.example.com` 后可登记 `https://api.example.com/v1`、`/v2`）

### 8.4 SSRF 防护（IAM 主动出网，必须做）

- 只允许 `https`；拒绝 IP 直连
- 拒绝私网段：`10/8`、`172.16/12`、`192.168/16`、`127/8`、`::1`、link-local（`169.254/16`）
- 拒绝云元数据地址：`169.254.169.254`（AWS/GCP/Azure）、`fd00:ec2::254`
- **DNS rebinding 防护**：解析后校验实际 IP，解析与连接使用同一 IP（或连接后复核 IP）
- 响应体大小上限 64KB；超时 5 秒
- **不跟随跨域重定向**（同域重定向最多 2 次，且每次重新做 IP 校验）
- 不携带任何 IAM 内部凭据；仅 GET；`Content-Type` 必须为 `application/json`

### 8.5 `resource_audiences` 开放

`apps/admin-apiserver/internal/service/app_service.go`：

```go
// 改前
allowedResources = map[string]bool{"iam-userinfo": true}
if err := checkList("resource", out.ResourceAudiences, allowedResources); err != nil { ... }

// 改后
// 业务 resource identifier 不再走静态白名单，改为域名验证 + 运行时校验。
// IAM 内部 audience（iam-userinfo / iam-admin）保留特殊处理。
```

**注册校验规则**：

| 校验 | 规则 | 错误 |
|---|---|---|
| 绝对 URI | RFC 8707 §2：MUST 是绝对 URI | 422 |
| scheme | `https`（开发环境可配置允许 loopback http） | 422 |
| fragment | **MUST NOT** 包含 | 422 |
| query | SHOULD NOT 包含；确有必要时需显式登记例外 | 422 |
| host 已验证 | 该 app 的 `app_verified_domains` 中存在 `status IN ('verified','expired')` 的同 host 记录 | 422 |
| IAM 保留字 | `iam-admin` 等 IAM 内部 audience 需平台授权，不走域名验证 | 403 |

**运行时校验**（授权请求的 `resource` 参数，即使 audience 已登记仍需逐项校验）：

1. 是绝对 URI、`https` scheme、无 fragment、无 query（除非显式登记例外）
2. **精确等于**该 client 已登记的某个 `resource_audiences` 值（字符串精确匹配，**不做 URI 归一化**——RFC 9728 §6 明确要求逐码点比较、不做 Unicode 归一化）
3. 不匹配返回 `invalid_target`（RFC 8707 §2 定义的错误码）

**默认值**：`iam-userinfo` 保持为默认值，OIDC 登录场景不受影响。`iam-admin` 等 IAM 内部 audience 仍需平台授权，不走域名验证。

### 8.6 覆盖盲区（设计已知并接受）

**应用无法提供公网 HTTPS 端点时拿不到自定义 audience**，只能用默认 `iam-userinfo`：

| 场景 | 影响 |
|---|---|
| 纯后端服务 / CLI / 内部工具（只有内网地址） | 用 `iam-userinfo` audience，无自定义 audience |
| 客户自托管 / 私有部署（域名与证书归客户） | 同上 |
| 域名归第三方平台（应用控制不了 `.well-known` 路径） | 同上 |

**这个降级是可接受的**：不影响接入（token 正常签发、scope 参与判定、RBAC 生效），只影响 audience 隔离强度（token 不带专属 `aud`，跨资源重放防线弱于其他应用）。

**不引入人工审核兜底**——人工审核会让域名验证的信任根从密码学证明降级为人工判断，是安全性的净损失。某个应用确实需要 audience 隔离但无公网 HTTPS，正确做法是让它提供公网 HTTPS 端点（哪怕只是发布元数据的静态页）。

### 8.7 验收

1. 应用发布 well-known + 回显挑战值 → 验证成功，`status=verified`。
2. `resource` 字段与被验证 identifier 不精确相等（如末尾多一个 `/`）→ 验证失败。
3. 挑战值不匹配 → 验证失败（防第三方替验证）。
4. 30 天后复验失败 → `expired`；7 天宽限后 → `suspended`，新 token 不再签发该 audience。
5. 私网地址 / 云元数据地址 / IP 直连 / DNS rebinding → 拉取被拒。
6. 应用登记未验证域名的 audience → 422。
7. 已验证域名下可登记多个 path（`/v1`、`/v2`）。
8. 运行时 `resource` 参数不等于登记值 → `invalid_target`。
9. 单次授权只签一个 audience（RFC 8707 §5：多 audience 削弱隔离）。
10. `iam-userinfo` 默认值不受影响；`iam-admin` 仍需平台授权。
11. 迁移双库 up → down → up 通过。

---

## 9. 全局验收清单

所有批次完成后：

1. **ADR 更新**：新增 ADR 记录「权限点归属资源方 + scope 参与判定 + audience 域名验证」的决策与理由；ADR-0004 补充「若启用版本缓存，撤销延迟上限 200ms」条款（仅当做了批次 D 的可选改法）。
2. **文档更新**：
   - `docs/ARCHITECTURE.md` 追加实施记录章节
   - `docs/TODO.md` 移除已完成项
   - `docs/contracts/OIDC-C1-CONTRACT.md` 更新 scope / audience / discovery 契约
   - 新增 `docs/contracts/PERMISSION-POINT-CONTRACT.md`（应用接入契约：如何注册权限点、如何发布 well-known、如何完成域名验证）
3. **部署契约**：`make check-deploy-contract` 通过（新增迁移需在 `deploycontract/contract_test.go` 的清单中登记）。
4. **测试**：全部 Go module `build` / `vet` / `test` 全绿；`pnpm -r typecheck` / `test` 全绿。
5. **真库验收**：PG 与 MySQL 双库迁移实跑；权限点注册、scope 交集、域名验证、introspect 端点端到端跑通。
6. **e2e**：`apps/demo-rp`（最小第三方 RP）能跑通完整链路——这是「外部接入真的能跑通」的验证对象。

---

## 10. 实施时容易踩的坑

1. **迁移编号**：最新是 `000035_app_builtin`，新增迁移从 **000036** 开始（评审文档中的编号已过时）。
2. **`apps` 表缺 `(tenant_id, id)` 唯一约束**：000036 的外键需要它，若缺先补（参照 `000017` 对 roles/role_bindings 的做法）。
3. **proto 重新生成**：本机无 `protoc`，用 `buf`（参照 R-09 实施记录）。
4. **`admincontract` 改权限码必须逐字对齐**：`permissionCode(id)` 的现有输出是新显式声明的基线，不要顺手"修正"命名，否则策略语义漂移。
5. **`make gen-contract`**：改 `admincontract` 后必须重新生成 TS，否则 drift 测试失败。
6. **`getSnapshot` 的 `LoadVersion` 不可移除**：这是 ADR-0004 的实现，per-tenant 锁改造只改锁粒度。
7. **应用注册的权限点不支持通配**：只有 IAM 内建权限点（`console:admin`）可通配，防止应用注册 `*` 或 `orders:*` 获得超范围能力。
8. **RFC 9728 的 `resource` 比较是逐码点精确相等**：不做 Unicode 归一化、不做 URI 归一化。`https://api.example.com` 与 `https://api.example.com/` 视为**不同**。
9. **SSRF 防护的 DNS rebinding**：解析与连接必须用同一 IP，或连接后复核实际 IP。只校验域名不校验 IP 是不够的。
10. **scope 交集签发是降级不是拒绝**：应用多要权限点不应导致用户完全登不进。
11. **introspect 无效 token 返回 200 + `active:false`**，401 只留给调用方认证失败。
12. **删除 `/api/v1/introspect` 与 JS SDK 的 `introspect()`**：开发阶段不兼容旧版本，直接删，不留 deprecated 包装。
