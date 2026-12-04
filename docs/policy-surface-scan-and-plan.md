# 租户策略面扫描与补齐方案

> 日期：2026-12-03（扫描）/ 2026-12-04（Phase A+B 实施完成）
> 状态：Phase A 与 Phase B 已实施；Phase C 与后续项未排期
> 范围：`console-web` 策略页、`admin-apiserver` 租户配置、`auth-service` 运行期策略消费
> 结论：锁定机制已实现但页面未展示；另有 6 项 `AuthPolicy`、4 项 `LoginPolicy`、2 项硬编码安全参数需要补齐或改为可配置；OIDC/ABAC 与三项未实现能力按决策延后。
> 实施记录见 §10。

---

## 0. 决策速览

| 事项 | 决策 | 本轮动作 |
|---|---|---|
| 密码错误多次锁定 user | 确认现状：只覆盖账号密码登录，不扩展到 MFA/Passkey/联邦/LDAP | 记录，不改覆盖范围 |
| OIDC 客户端策略 | 后续实现 | 不排期 |
| ABAC 策略 | 后续实现 | 不排期 |
| MFA 挑战 TTL / 最大失败次数 | 改为租户可配置 | 实施 |
| 密码重置令牌 TTL | 改为租户可配置 | 实施 |
| 三项前后端未实现能力 | 只记录，不实施 | 文档记录 |
| 管理端创建/重置密码不读租户策略 | 记录，建议下一批修复 | 文档记录 |

---

## 1. 扫描范围与证据

本次扫描覆盖以下链路：

| 层 | 位置 | 关注点 |
|---|---|---|
| 策略页 | `apps/console-web/src/pages-config.tsx`、`tenant-policy.ts`、`tenant-config.ts`、`use-tenant-policy.ts` | 页面实际渲染、草稿映射、校验 |
| 租户配置 | `packages/go/domain/tenant_config.go`、`apps/admin-apiserver/internal/service/tenant_service.go` | 可配置字段、默认值、校验、版本递增 |
| 登录与锁定 | `apps/auth-service/internal/usecase/auth_usecase.go`、`internal/lockout/` | 锁定、验证码、MFA 判定 |
| MFA 挑战 | `apps/auth-service/internal/mfachallenge/`、`internal/pending/`、`internal/handler/mfacomplete.go` | TTL、失败次数、`expires_in`、`attempts_left` |
| 密码重置 | `apps/auth-service/internal/accountrecovery/` | 令牌 TTL、密码策略 |
| 应用与授权 | `migrations/*/000019_oidc_client_policy.up.sql`、`migrations/*/000008_abac_policies.up.sql`、`packages/go/domain/abac.go` | 应用级 OIDC、ABAC |
| 部署级策略 | `configs/*.env.example`、`apps/auth-service/internal/authapp/config.go`、`internal/authapp/build.go` | 限流、Cookie、CORS |

未纳入本轮实施：OIDC 客户端策略、ABAC 策略、会话/设备策略、密码历史与哈希算法切换。

---

## 2. 现状总览

### 2.1 策略页现在渲染什么

`apps/console-web/src/pages-config.tsx` 的 `PoliciesPage` 只有两个面板：

- **密码策略**：`min_length`、`max_length`、`require_upper`、`require_lower`、`require_digit`、`require_symbol`、`check_leaked`
- **登录保护**：`captcha_mode`、`require_mfa`

草稿映射在 `apps/console-web/src/tenant-policy.ts:41-73`，只投影上述字段；`login` 在 `TenantConfig` 里仍是 `Record<string, unknown>`，因此后端返回的登录策略被原样保留但从未展示。

### 2.2 后端已经支持、页面没展示的租户策略

`GET/PUT /api/v1/tenants/me/config` 返回并接受完整的 `domain.TenantConfig`（`apps/admin-apiserver/internal/handler/router.go:367-400`），因此下列字段现在就能通过 API 配置，只差 UI。

| 段 | 字段 | 默认 / 范围 | 运行期作用 |
|---|---|---|---|
| `login` | `captcha_after` | 3 / 0–20（0 关闭） | 失败 N 次后要求验证码 |
| `login` | `max_failures` | 5 / 1–50 | 失败 N 次后锁定 |
| `login` | `lock_minutes` | 15 / 1–1440 | 锁定基准时长 |
| `login` | `backoff_factor` | 2 / >0 | 再次锁定的递增倍数，上限 24h |
| `auth` | `sso_enabled` | true | 是否允许 SSO 静默认证与复用会话 |
| `auth` | `sso_session_ttl` | 43200 秒 / 300–604800 | SSO 会话时长 |
| `auth` | `allow_register` | true | 是否允许自助注册 |
| `auth` | `password_grant` | false | ROPC 开关；当前 token 端点只支持 `authorization_code`/`refresh_token`，该字段无执行路径 |
| `auth` | `features` | `{}` | 租户级功能开关，登录页读取 |
| `auth` | `custom_claims` | `{}` | 注入 access/ID token 的自定义声明 |

### 2.3 全量策略矩阵

| # | 策略 | 配置来源 | 默认 | 运行期消费 | 策略页 | 本轮 |
|---|---|---|---|---|---|---|
| 1 | 密码长度 | `TenantConfig.password` | 8/128 | auth-service 注册/找回 | 已有 | 保持 |
| 2 | 密码复杂度 | `TenantConfig.password` | 全开 | 同上 | 已有 | 保持 |
| 3 | 弱口令检查 | `TenantConfig.password.check_leaked` | true | `domain.ValidatePassword` | 已有 | 保持 |
| 4 | 登录失败锁定 | `TenantConfig.login` | 5 次 / 15 分钟 / 2 倍 | `lockout` + `AuthUsecase.Login` | **缺失** | 补 UI |
| 5 | 验证码阈值 | `TenantConfig.login.captcha_after` | 3 | `AuthUsecase.Login` | **缺失** | 补 UI |
| 6 | 验证码模式 | `TenantConfig.auth.captcha_mode` | image | 托管登录页 + captcha | 已有 | 保持 |
| 7 | 强制 MFA | `TenantConfig.auth.require_mfa` | false | `authn.Decide` | 已有 | 保持 |
| 8 | SSO 开关 | `TenantConfig.auth.sso_enabled` | true | `sessionissue` / OIDC | **缺失** | 补 UI |
| 9 | SSO 会话时长 | `TenantConfig.auth.sso_session_ttl` | 43200 秒 | `sessionissue` | **缺失** | 补 UI |
| 10 | 自助注册 | `TenantConfig.auth.allow_register` | true | 注册流程 | **缺失** | 补 UI |
| 11 | ROPC | `TenantConfig.auth.password_grant` | false | 未实现 | **缺失** | 不展示或标注未启用 |
| 12 | 功能开关 | `TenantConfig.auth.features` | `{}` | 登录页 | **缺失** | 高级区 |
| 13 | 自定义声明 | `TenantConfig.auth.custom_claims` | `{}` | token 签发 | **缺失** | 高级区 |
| 14 | MFA 挑战 TTL | 新增 `login.mfa_challenge_ttl_seconds` | 300 秒 | `mfachallenge` | **缺失** | 新增可配置 |
| 15 | MFA 最大失败次数 | 新增 `login.mfa_challenge_max_attempts` | 5 | `mfachallenge` | **缺失** | 新增可配置 |
| 16 | 重置令牌 TTL | 新增 `password.reset_token_ttl_minutes` | 15 分钟 | `accountrecovery` | **缺失** | 新增可配置 |
| 17 | 登录限流 | 环境变量 `RATE_LIMIT_LOGIN` | 10/分钟 | `ratelimit` | 无 | 部署级，不进门 |
| 18 | Token 限流 | 环境变量 `RATE_LIMIT_TOKEN` | 60/分钟 | `ratelimit` | 无 | 部署级，不进门 |
| 19 | 应用级 OIDC 策略 | `apps` 表 | 见 migration 000019 | OIDC flow | 部分 | 后续 |
| 20 | ABAC 策略 | `abac_policies` 表 | 无 | 资源鉴权 | 无 | 后续 |
| 21 | 会话/设备策略 | 文档设计 | 未实现 | 未实现 | 无 | 记录 |
| 22 | 密码历史/哈希算法 | 文档设计 | 未实现 | 未实现 | 无 | 记录 |

---

## 3. 缺口明细

### 3.1 锁定策略：已实现、未展示

- 定义：`packages/go/domain/tenant_config.go:36-41`
- 默认：`DefaultTenantConfig().Login`，`packages/go/domain/tenant_config.go:64-66`
- 执行：`apps/auth-service/internal/lockout/lockout.go`、`apps/auth-service/internal/usecase/auth_usecase.go:180-235`、`:315-334`
- 行为：
  - 失败计数 key 优先按 `userID`，解析不到用户才按 `identifier`，换手机号/邮箱/用户名不能绕过同一把锁。
  - 达到 `max_failures` 后按 `lock_minutes * backoff_factor^(n-1)` 锁定，上限 24 小时。
  - 失败达到 `captcha_after` 后先要求验证码，再校验密码。
  - 成功登录后清除计数。
- 覆盖范围：仅账号密码登录。MFA、Passkey、联邦、LDAP 登录失败不计数（`docs/design/session-issuance-design.md:139` 已记录）。
- 解锁：后端有 `POST /api/v1/users/{id}/unlock`，但用户页没有解锁按钮，也不展示锁定状态。

**决策**：保持当前覆盖范围；本轮只把已有 4 项策略接入页面，并补用户页的锁定状态/解锁入口（可选，见 §4.6）。

### 3.2 `AuthPolicy` 未展示

除已展示的 `captcha_mode`、`require_mfa` 外，`sso_enabled`、`sso_session_ttl`、`allow_register` 都有真实运行期效果，建议本轮或下一批接入：

- `sso_enabled`：`sessionissue.Admit` 与 OIDC `authorize` 会检查。
- `sso_session_ttl`：`sessionissue.Issue` 用它设置 Cookie `MaxAge`。
- `allow_register`：注册流程先检查它，关闭时不做账号存在性探测。

`password_grant` 当前没有执行路径，建议页面先不展示，或在高级区标注“预留、当前未启用”。

### 3.3 MFA 挑战：硬编码，可改为可配置

当前常量在 `apps/auth-service/internal/mfachallenge/challenge.go:30-46`：

- `ExpiresInSeconds = 300`
- `TTL = 300s`
- `RecoveryTTL = 60s`
- `MaxAttempts = 5`

`expires_in` 在 `apps/auth-service/internal/pending/pending.go:44` 直接引用常量；失败次数在 `apps/auth-service/internal/handler/mfacomplete.go:198-212` 直接引用常量。

**结论**：可以改为租户可配置。建议新增 `login.mfa_challenge_ttl_seconds` 与 `login.mfa_challenge_max_attempts`，默认值保持 300/5，避免行为变化。`RecoveryTTL` 本轮保持 60 秒不变（它是“同次事务结果恢复”窗口，不是用户可见策略）。

### 3.4 密码重置令牌：硬编码，可改为可配置

> 更正：实现位于 `apps/auth-service/internal/accountrecovery/`（原文档误写为 `passwordreset`）。

当前 `apps/auth-service/internal/accountrecovery/store.go:30`：

```go
const DefaultTTL = 15 * time.Minute
```

`Service` 在构造时固定 `ttl: DefaultTTL`（`accountrecovery/service.go:75-80`），`RequestReset` 用它写令牌和邮件文案（`:135-136`）。`RequestReset` 已经调用 `admission.Admit`（`:125`），只是把返回值丢掉了。

**结论**：可以改为租户可配置。建议新增 `password.reset_token_ttl_minutes`，默认 15，范围 5–1440。新配置只影响新签发的令牌；已签发令牌仍按原 TTL 过期。

### 3.5 OIDC 与 ABAC：后续实现

- **OIDC 客户端策略**：`apps` 表已有 `client_type`、`token_endpoint_auth_method`、`scopes`、`resource_audiences`、`post_logout_redirect_uris`（`migrations/*/000019_oidc_client_policy.up.sql`）。应用页只在创建表单暴露 `client_type`，列表和编辑未展示其余字段。
- **ABAC 策略**：后端有完整 CRUD（`/api/v1/abac-policies`，`admin-contract.generated.ts:73-77`），管理台没有页面或导航入口。

**决策**：后续实现，本轮不排期。

### 3.6 三项前后端未实现能力（仅记录）

1. **会话与设备策略**（`docs/ARCHITECTURE.md:495-510`）
   - 设计字段：`max_sessions`、`session_policy`（`multi` / `latest_only` / `one_per_device`）、`idle_timeout`、`absolute_timeout`、`remember_me`。
   - 现状：`domain.LoginPolicy` 没有这些字段；`sso_sessions` 没有 `device_id` / `fingerprint_hash` / `last_active_at`；`sso.Store` 没有并发会话上限或踢最旧逻辑。
   - 影响：需要 schema migration、会话存储能力、登录签发策略、用户自助设备页、管理台入口。属于独立批次。

2. **密码历史/重用与哈希算法切换**（`docs/ARCHITECTURE.md:521-525`）
   - 设计字段：禁止最近 5 次重用、`bcrypt → Argon2id` 可切换。
   - 现状：`PasswordPolicy` 没有 `history_count` / `hash_algorithm`；没有密码历史表；auth-service 与 admin 都固定 bcrypt（cost 12）。
   - 影响：需要密码历史表、改密/重置写入历史、设置时校验、登录时透明升级哈希。属于独立批次。

3. **前端旧 `Policies` 演示模型**
   - 位置：`apps/console-web/src/data.ts:125-130`、`apps/console-web/src/test-fixtures/data.ts:89`。
   - 字段：`password.reuse`、`password.blacklist`、`login.sessionPolicy`、`login.maxSessions`、`login.idleMinutes`。
   - 现状：没有接到真实 `TenantConfig`，与后端字段不一致，容易误导后续开发。
   - 建议：在实现会话/密码历史前先删除或改名为明确的 demo 类型；至少不要让它参与策略页渲染。

### 3.7 管理端密码策略不一致（记录）

`apps/admin-apiserver/internal/service/user_service.go:69-75` 固定使用 `DefaultPasswordPolicy()`；`SetPasswordPolicy`（`:80`）在生产装配中没有调用点。`Create`（`:206`）、`ChangePassword`（`:400`）、`ResetPassword`（`:421`）都使用这个默认策略。

结果：租户在策略页把密码策略调严后，注册/找回密码按新策略校验，但管理员在后台建号/重置密码仍按默认策略放行。策略页底部提示也明确写了这一点。

**决策**：本轮只记录，建议下一批修复。修复方案见 §4.5。

---

## 4. 实现方案

### 4.1 配置模型（`packages/go/domain/tenant_config.go`）

新增字段复用现有三个 JSON 列，不需要数据库 migration。

```go
type LoginPolicy struct {
	CaptchaAfter  int `json:"captcha_after"`
	MaxFailures   int `json:"max_failures"`
	LockMinutes   int `json:"lock_minutes"`
	BackoffFactor int `json:"backoff_factor"`

	// 登录期 MFA 待完成事务。0 表示使用默认值，便于旧 JSON 自动补齐。
	MFAChallengeTTLSeconds  int `json:"mfa_challenge_ttl_seconds"`  // 默认 300，范围 60–1800
	MFAChallengeMaxAttempts int `json:"mfa_challenge_max_attempts"` // 默认 5，范围 1–10
}

type PasswordPolicy struct {
	MinLength     int  `json:"min_length"`
	MaxLength     int  `json:"max_length"`
	RequireUpper  bool `json:"require_upper"`
	RequireLower  bool `json:"require_lower"`
	RequireDigit  bool `json:"require_digit"`
	RequireSymbol bool `json:"require_symbol"`
	CheckLeaked   bool `json:"check_leaked"`

	// 重置令牌有效期。0 表示使用默认值。
	ResetTokenTTLMinutes int `json:"reset_token_ttl_minutes"` // 默认 15，范围 5–1440
}
```

需要同步修改：

1. `DefaultTenantConfig()`：`MFAChallengeTTLSeconds: 300`、`MFAChallengeMaxAttempts: 5`、`ResetTokenTTLMinutes: 15`。
2. `WithDefaults()`（新增）：对三个新字段做 `<= 0` 回填默认值，保证旧租户 JSON 不需要迁移；`ParseTenantConfig()` 在末尾统一调用它。
3. `Validate()`：
   - `mfa_challenge_ttl_seconds` 60–1800
   - `mfa_challenge_max_attempts` 1–10
   - `reset_token_ttl_minutes` 5–1440
   - `backoff_factor` 1–10（原文档遗漏：前端加了校验但服务端没有，等于没有约束）
4. 更新 `packages/go/domain/tenant_config_test.go`：默认值、部分 JSON 补齐、越界拒绝。

> **写路径必须先归一化再校验**（实施时发现的缺口）：`UpdateConfig` 直接 `Validate()` 时，调用方省略字段会解出零值，严格区间把「未指定」判成「非法值」而拒绝整个请求。这个缺陷在引入新字段前就存在（省略 `auth` 时 `sso_session_ttl=0` 会被拒），只是 console 一直发送完整配置所以没暴露。`UpdateConfig` 现在先 `cfg.WithDefaults()` 再 `Validate()`，并顺带让落库 JSON 保持规范形态。

> 说明：`UpdateConfig` 通过 `uow.ChangeWhen` 比较三个 JSON 字符串，配置变化会自动递增 `policy_version`（`apps/admin-apiserver/internal/repository/gorm_tenant_repository.go:92-107`），auth-service 的准入缓存会按版本对账重载，不需要额外失效逻辑。

### 4.2 前端策略页

#### 4.2.1 类型与草稿映射

`apps/console-web/src/tenant-config.ts`：

- 新增 `TenantLoginConfig`，把 `TenantConfig.login` 从 `Record<string, unknown>` 改为具体类型。
- `TenantAuthConfig` 补 `sso_enabled`、`sso_session_ttl`、`allow_register`、`password_grant`、`features`、`custom_claims`。
- `TenantPasswordConfig` 补 `reset_token_ttl_minutes`。
- `PolicyDraft` 增加 `login` 与 `auth` 两个子草稿。

`apps/console-web/src/tenant-policy.ts`：

- `draftOf()` 投影新增字段；`withDraft()` 写回；未编辑字段仍通过 `...base` 原样保留。
- `validate()` 增加与后端一致的区间校验：
  - `captcha_after` 0–20
  - `max_failures` 1–50
  - `lock_minutes` 1–1440
  - `backoff_factor` ≥ 1 的整数
  - `mfa_challenge_ttl_seconds` 60–1800
  - `mfa_challenge_max_attempts` 1–10
  - `reset_token_ttl_minutes` 5–1440
  - `sso_session_ttl` 300–604800

#### 4.2.2 页面布局

`apps/console-web/src/pages-config.tsx`：

- **密码策略**面板追加「重置令牌有效期（分钟）」。
- **登录保护**面板拆成两组：
  - 验证码与 MFA：`captcha_mode`、`require_mfa`
  - 失败保护：`captcha_after`、`max_failures`、`lock_minutes`、`backoff_factor`
  - MFA 挑战：`mfa_challenge_ttl_seconds`、`mfa_challenge_max_attempts`
- 新增**身份与会话**面板（Phase B）：
  - `sso_enabled`
  - `sso_session_ttl`
  - `allow_register`
- 高级区（Phase C，可选折叠）：
  - `features`、`custom_claims` 用 JSON 文本编辑，保存前做 JSON 解析与基础校验。
  - `password_grant` 不展示，或标注「预留、当前未启用」。

#### 4.2.3 前端测试

- `apps/console-web/src/tenant-policy.test.ts`：新增字段的 `load → 编辑 → save` roundtrip；校验错误；未知字段保留。
- `apps/console-web/e2e/policies.spec.ts`：新增锁定字段与 MFA/重置 TTL 的填写、保存、回显。
- `apps/console-web/e2e/fixtures.ts`：补齐新字段的默认值。
- `apps/console-web/src/test-fixtures/data.ts`：与真实 `TenantConfig` 对齐。

### 4.3 MFA 挑战改为可配置

#### 4.3.1 深模块接口

在 `apps/auth-service/internal/mfachallenge/challenge.go` 增加：

```go
type Policy struct {
	TTL         time.Duration
	MaxAttempts int
}

func DefaultPolicy() Policy {
	return Policy{TTL: TTL, MaxAttempts: MaxAttempts}
}

// PolicySource 由装配层注入，模块本身不依赖 tenantadmission。
type PolicySource interface {
	ChallengePolicy(ctx context.Context, tenantID string) (Policy, error)
}

func New(cred onetime.Credential, opts ...Option) Store
func WithPolicySource(src PolicySource) Option
```

`Challenge` 载荷增加 `MaxAttempts int`（`json:"max_attempts,omitempty"`），在签发时写入，保证一次事务内策略一致；`Reissue` 优先使用载荷中的值，缺失时回退到 `PolicySource`。

`IssueTransaction` / `Reissue` 返回实际生效的 TTL 与剩余次数，避免调用方再读一次策略：

```go
type Issued struct {
	Token        string
	ExpiresIn    int // 秒
	AttemptsLeft int // 仅 Reissue 填充
}

IssueTransaction(ctx context.Context, c Challenge) (Issued, error)
Reissue(ctx context.Context, c Challenge) (Issued, error)
```

`Issue` 保留旧签名（返回 `string`），内部委托 `IssueTransaction` 并取 `.Token`，减少测试改动。

#### 4.3.2 调用方调整

- `apps/auth-service/internal/pending/pending.go:29-47`：用 `issued.Token` 与 `issued.ExpiresIn` 填充响应，删除对 `mfachallenge.ExpiresInSeconds` 的直接引用。
- `apps/auth-service/internal/handler/mfacomplete.go:196-217`：用 `Reissue` 返回的 `AttemptsLeft` 填充 `attempts_left`；达到上限时由 `Reissue` 返回 `CodeInvalidMFAChallenge`，`Retry` 原样上抛。
- `apps/auth-service/internal/handler/mfa_attempt_limit_test.go`：断言改为按默认策略计算，或注入自定义策略后断言。

#### 4.3.3 装配

`apps/auth-service/internal/authapp/build.go:81-93` 已经有 `admission` 实例，可直接构造 adapter：

```go
type admissionChallengePolicy struct {
	admission tenantadmission.TenantAdmission
}

func (a admissionChallengePolicy) ChallengePolicy(ctx context.Context, tenantID string) (mfachallenge.Policy, error) {
	adm, err := a.admission.Admit(ctx, tenantID)
	if err != nil {
		return mfachallenge.Policy{}, err // 原样 403/503，不降级为默认策略
	}
	cfg := adm.Config()
	return mfachallenge.Policy{
		TTL:         time.Duration(cfg.Login.MFAChallengeTTLSeconds) * time.Second,
		MaxAttempts: cfg.Login.MFAChallengeMaxAttempts,
	}, nil
}
```

`challengeStore := mfachallenge.NewRedisStore(rdb, mfachallenge.WithPolicySource(admissionChallengePolicy{admission}))`。

adapter 放在 `authapp` 或 `handler`，避免 `mfachallenge` import `tenantadmission`，保持模块边界。

#### 4.3.4 测试

- 自定义 TTL：签发后 `expires_in` 等于租户配置，Redis key 过期时间匹配。
- 自定义次数：`MaxAttempts=2` 时第 2 次失败即作废，`attempts_left` 正确。
- 策略读取失败：`PolicySource` 返回 503 时，签发失败且不写入挑战。
- 默认回退：旧配置缺字段时仍为 300/5。
- 契约测试：`RunChallengeContract` 覆盖默认策略与自定义策略两种工厂。

### 4.4 密码重置令牌 TTL 改为可配置

> 更正：包名为 `accountrecovery`，Store 方法是 `Issue`（不是 `Save`），构造处为 `service.go:75-80`。

`apps/auth-service/internal/accountrecovery/service.go`：

- 删除固定 `ttl` 字段与 `SetTTL`（当前无调用点），改为在 `RequestReset` 中使用已准入配置：

```go
adm, err := s.admission.Admit(ctx, tenantID)
if err != nil {
	return err // 原样 403/503
}
// ...
ttl := time.Duration(adm.Config().Password.ResetTokenTTLMinutes) * time.Minute
if ttl <= 0 {
	ttl = DefaultTTL
}
if err := s.issueAndDeliver(ctx, tenantID, user, purpose, ttl, path, "重置你的 IAM 密码", resetBody); err != nil {
	// ...
}
```

- `issueAndDeliver` 已把 `ttl` 同时用于 `store.Issue` 与 `resetBody(link, int(ttl.Minutes()))`，邮件文案自动同步。
- `DefaultTTL` 保留为兜底常量，默认配置仍为 15 分钟。

测试：

- 租户配置 30 分钟时，`store.Save` 收到 30 分钟 TTL，邮件文案为 30。
- 配置读取失败时 `RequestReset` 原样返回 403/503，不签发令牌。
- 旧配置缺字段时回退 15 分钟。

### 4.5 管理端密码策略一致性（记录，建议下一批）

目标：`Create`、`ChangePassword`、`ResetPassword` 与 auth-service 使用同一份租户 `PasswordPolicy`。

建议接口：

```go
type PasswordPolicyResolver interface {
	ResolvePasswordPolicy(ctx context.Context, tenantID string) (PasswordPolicy, error)
}
```

装配与调用：

- `apps/admin-apiserver/internal/service/user_service.go`：新增 resolver 字段与 `SetPasswordPolicyResolver`；保留 `SetPasswordPolicy` 仅供单测覆盖。
- `Create`：把 `db.ResolveTenant(ctx)` 提前到 `ValidatePassword` 之前，再用 `tenantID` 取策略。
- `ChangePassword` / `ResetPassword`：`Prepare` 已拿到 `*domain.User`，用 `u.TenantID` 取策略。
- 生产 adapter：从 `tenants.password_policy` 读取并 `domain.ParseTenantConfig`，失败返回 503（fail-closed），不静默回退默认策略。
- 测试：租户 `min_length=12` 时，管理员创建 8 位密码返回 400；配置读取失败返回 503；默认策略仅在 resolver 未注入的单测路径生效。

> 本轮只记录。若与 Phase A 一起做，建议单独提交，避免把“策略页补齐”和“管理端策略来源”混在一个变更里。

### 4.6 锁定状态与解锁入口（可选，建议与 Phase A 一起）

- 用户列表/详情增加「锁定状态」「锁定至」字段。
- 详情操作区增加「解锁」按钮，调用 `POST /api/v1/users/{id}/unlock`。
- 需要用户列表接口返回 `locked_until` 或新增查询；当前 `domain.User` 有 `LockedUntil` 字段（`packages/go/domain/entity.go:69`），但 console 的用户视图未映射。
- 审计事件：解锁操作已有后端审计，页面无需额外处理。

---

## 5. 文件级改动清单

### Phase A：锁定策略 + MFA/重置 TTL（P0）

| # | 文件 | 动作 | 说明 |
|---|---|---|---|
| 1 | `packages/go/domain/tenant_config.go` | 修改 | 新增 3 个字段、默认值、回填、校验 |
| 2 | `packages/go/domain/tenant_config_test.go` | 修改 | 默认值/回填/越界 |
| 3 | `apps/auth-service/internal/mfachallenge/challenge.go` | 修改 | `Policy`、`PolicySource`、`Issued`、策略解析 |
| 4 | `apps/auth-service/internal/mfachallenge/*_test.go` | 修改 | 自定义 TTL/次数、策略失败、契约测试 |
| 5 | `apps/auth-service/internal/pending/pending.go` | 修改 | 使用实际 `ExpiresIn` |
| 6 | `apps/auth-service/internal/handler/mfacomplete.go` | 修改 | 使用实际 `AttemptsLeft` |
| 7 | `apps/auth-service/internal/handler/mfa_attempt_limit_test.go` | 修改 | 按策略断言 |
| 8 | `apps/auth-service/internal/authapp/build.go` | 修改 | 注入 admission-backed `PolicySource` |
| 9 | `apps/auth-service/internal/accountrecovery/service.go` | 修改 | 从租户配置读重置 TTL |
| 10 | `apps/auth-service/internal/accountrecovery/service_test.go` | 修改 | TTL 配置与失败路径 |
| 11 | `apps/console-web/src/tenant-config.ts` | 修改 | 具体 `login` 类型与新增字段 |
| 12 | `apps/console-web/src/tenant-policy.ts` | 修改 | 草稿映射与校验 |
| 13 | `apps/console-web/src/use-tenant-policy.ts` | 修改 | 新增 update 动作或通用 patch |
| 14 | `apps/console-web/src/pages-config.tsx` | 修改 | 锁定字段、MFA 挑战、重置 TTL |
| 15 | `apps/console-web/src/tenant-policy.test.ts` | 修改 | roundtrip 与校验 |
| 16 | `apps/console-web/e2e/policies.spec.ts`、`fixtures.ts` | 修改 | 新字段回显与保存 |

### Phase B：AuthPolicy 基础项（P1）

| # | 文件 | 动作 | 说明 |
|---|---|---|---|
| 17 | `apps/console-web/src/tenant-config.ts` | 修改 | `sso_enabled`、`sso_session_ttl`、`allow_register` |
| 18 | `apps/console-web/src/tenant-policy.ts` | 修改 | 草稿与校验 |
| 19 | `apps/console-web/src/pages-config.tsx` | 修改 | 新增「身份与会话」面板 |
| 20 | 对应测试与 fixtures | 修改 | 覆盖关闭 SSO、TTL 越界、注册开关 |

### 后续（不排期）

| # | 范围 | 说明 |
|---|---|---|
| 21 | 管理端密码策略 resolver | §4.5，建议单独提交 |
| 22 | 用户页锁定状态/解锁 | §4.6，可与 Phase A 合并 |
| 23 | 应用级 OIDC 策略 | scopes、audiences、登出回调、token endpoint auth |
| 24 | ABAC 策略页 | CRUD 已存在，补导航与编辑页 |
| 25 | 会话/设备策略 | schema + 会话存储 + 用户自助页 |
| 26 | 密码历史/哈希算法 | 密码历史表 + Argon2id 升级路径 |
| 27 | 清理前端旧 `Policies` demo 模型 | `data.ts` / fixtures 对齐 |

---

## 6. 测试与验收

### 6.1 后端

```bash
go test ./packages/go/domain/...
go test ./apps/auth-service/internal/mfachallenge/...
go test ./apps/auth-service/internal/pending/...
go test ./apps/auth-service/internal/handler/...
go test ./apps/auth-service/internal/accountrecovery/...
go test ./apps/auth-service/internal/authapp/...
go test ./apps/admin-apiserver/internal/service/...
go test ./apps/admin-apiserver/internal/handler/...
```

### 6.2 前端

```bash
pnpm --filter @iam/console-web test
pnpm --filter @iam/console-web typecheck
pnpm --filter @iam/console-web test:e2e
```

### 6.3 验收标准

1. 策略页能读写 `captcha_after`、`max_failures`、`lock_minutes`、`backoff_factor`，保存后 auth-service 按新值锁定。
2. 策略页能读写 `mfa_challenge_ttl_seconds`、`mfa_challenge_max_attempts`，登录响应 `expires_in` 与失败响应 `attempts_left` 与配置一致。
3. 策略页能读写 `reset_token_ttl_minutes`，重置邮件文案与令牌实际 TTL 一致。
4. 策略页能读写 `sso_enabled`、`sso_session_ttl`、`allow_register`，运行期行为随之变化。
5. 旧租户 JSON 缺新字段时自动回填默认值，不产生 migration 失败。
6. 配置越界由服务端 `Validate()` 拒绝，前端即时校验只做辅助。
7. 策略保存后 `policy_version` 递增，auth-service 缓存对账后生效。
8. 未实现的 OIDC/ABAC/会话/密码历史项不出现在本轮验收范围。

---

## 7. 兼容性与风险

| 风险 | 处理 |
|---|---|
| 数据库 migration | 不需要。三个字段都写入现有 `login_policy` / `password_policy` JSON 列。 |
| 旧租户缺字段 | `ParseTenantConfig` 对 `<= 0` 回填默认值；`ToJSON` 在下次保存时补齐。 |
| 策略版本 | `UpdateConfig` 比较 JSON 字符串，变化即递增 `policy_version`，无需额外逻辑。 |
| 已签发的 MFA 挑战 | 载荷新增 `max_attempts`；旧载荷缺字段时回退当前策略。已签发令牌的 TTL 不受新配置影响。 |
| 已签发的重置令牌 | 仍按签发时 TTL 过期；新配置只影响新令牌。 |
| 策略读取失败 | `PolicySource` / `PasswordPolicyResolver` 原样返回 403/503，不静默使用默认值（fail-closed）。 |
| 前端部分保存 | `withDraft` 继续展开 `base`，未编辑的 `features` / `custom_claims` / `password_grant` 原样回传，不丢字段。 |
| 管理端密码策略 | 本轮不修；在文档和页面提示中保留“管理端仍用默认策略”的说明，下一批统一。 |
| `password_grant` | 页面不展示或明确标注“预留、当前未启用”，避免管理员误以为已生效。 |

---

## 8. 排期建议

| 优先级 | 内容 | 依赖 |
|---|---|---|
| P0 | 锁定 4 项 + MFA 挑战 TTL/次数 + 重置令牌 TTL | 无 |
| P0 | 用户页锁定状态/解锁（可选） | 用户列表返回 `locked_until` |
| P1 | `sso_enabled`、`sso_session_ttl`、`allow_register` | 无 |
| P1 | 管理端密码策略 resolver | 独立提交 |
| P2 | `features` / `custom_claims` 高级编辑 | JSON 编辑体验 |
| 后续 | 应用级 OIDC 策略、ABAC 页面 | 产品排期 |
| 后续 | 会话/设备策略、密码历史/哈希算法 | 独立设计与 migration |

---

## 9. 附录：关键代码位置

| 主题 | 位置 |
|---|---|
| 策略页 | `apps/console-web/src/pages-config.tsx:126-198` |
| 草稿映射 | `apps/console-web/src/tenant-policy.ts:41-90` |
| 租户配置模型 | `packages/go/domain/tenant_config.go:10-174` |
| 租户配置 API | `apps/admin-apiserver/internal/handler/router.go:341-400` |
| 配置版本递增 | `apps/admin-apiserver/internal/repository/gorm_tenant_repository.go:92-107` |
| 锁定执行 | `apps/auth-service/internal/lockout/lockout.go`、`internal/usecase/auth_usecase.go:180-235`、`:315-334` |
| MFA 挑战常量 | `apps/auth-service/internal/mfachallenge/challenge.go:30-46` |
| MFA 挑战响应 | `apps/auth-service/internal/pending/pending.go:29-47` |
| MFA 失败重签 | `apps/auth-service/internal/handler/mfacomplete.go:196-217` |
| 重置令牌 TTL | `apps/auth-service/internal/accountrecovery/store.go:30`、`service.go:75-145` |
| 管理端密码策略 | `apps/admin-apiserver/internal/service/user_service.go:69-80`、`:206`、`:400`、`:421` |
| 应用 OIDC 策略 | `migrations/postgres/000019_oidc_client_policy.up.sql` |
| ABAC 策略 | `migrations/postgres/000008_abac_policies.up.sql`、`packages/go/domain/abac.go` |
| 会话/设备设计 | `docs/ARCHITECTURE.md:495-510` |
| 密码历史/哈希设计 | `docs/ARCHITECTURE.md:521-525` |

---

## 10. 实施记录（2026-12-04）

Phase A 与 Phase B 已落地，按提交边界拆成四块。

### 10.1 后端

| 文件 | 改动 |
|---|---|
| `packages/go/domain/tenant_config.go` | 新增 `LoginPolicy.MFAChallengeTTLSeconds` / `MFAChallengeMaxAttempts`、`PasswordPolicy.ResetTokenTTLMinutes`；新增 `WithDefaults()`（读路径与写路径共用）；`Validate()` 补 `backoff_factor` 1–10 与三项新区间 |
| `apps/admin-apiserver/internal/service/tenant_service.go` | `UpdateConfig` 先 `WithDefaults()` 再 `Validate()`，省略字段的 PUT 不再被误判为非法 |
| `apps/auth-service/internal/mfachallenge/challenge.go` | 新增 `Policy` / `DefaultPolicy()` / `PolicySource` / `WithPolicySource` / `Issued`；`Challenge` 增加 `max_attempts` 与 `ttl_seconds` 策略快照及 `AttemptsLimit()`；`IssueTransaction`/`Reissue` 返回 `Issued` |
| `apps/auth-service/internal/pending/pending.go` | `expires_in` 取自 `Issued.ExpiresIn`，不再引用常量 |
| `apps/auth-service/internal/handler/mfacomplete.go` | `Retry` 用 `challenge.AttemptsLimit()` 预检、`Issued.AttemptsLeft` 填响应 |
| `apps/auth-service/internal/authapp/build.go` | `admissionChallengePolicy` 适配器注入 Redis store；准入失败原样上抛 |
| `apps/auth-service/internal/accountrecovery/service.go` | 删除固定 `ttl` 与 `SetTTL`；`RequestReset` 捕获 admission，TTL 来自 `ResetTokenTTLMinutes` |

设计取舍：

- **策略快照写进载荷**：一次事务内的 TTL 与失败上限在签发时固化，`Reissue` 优先读载荷，因此管理员中途改配置不会让进行中的挑战漂移；旧载荷缺字段时才回落 `PolicySource`。
- **`PolicySource` 放在装配层**：`mfachallenge` 不 import `tenantadmission`，模块边界不变；`admission` 本身是请求级 memoized，重复 `Admit` 不重复查库。
- **`ExpiresInSeconds` / `MaxAttempts` 常量保留**：语义变为 `DefaultPolicy()` 的取值，既有测试与旧装配不受影响。

### 10.2 前端

| 文件 | 改动 |
|---|---|
| `apps/console-web/src/tenant-config.ts` | `login` 从 `Record<string, unknown>` 改为具体 `TenantLoginConfig`；`TenantAuthConfig` 补 SSO/注册字段；`TenantPasswordConfig` 补 `reset_token_ttl_minutes`；新增 `AuthPolicyDraft` / `LoginPolicyDraft` |
| `apps/console-web/src/tenant-policy.ts` | `PolicyDraft` 改为 `password` / `auth` / `login` 三段；新增 `POLICY_RANGES` 与逐字段区间校验；wire 缺字段按服务端默认归一（`captcha_after` 的 0 保持为「关闭」） |
| `apps/console-web/src/use-tenant-policy.ts` | 四个 `update*` 收敛为 `updatePassword` / `updateAuth` / `updateLogin` |
| `apps/console-web/src/pages-config.tsx` | 密码面板加重置 TTL；登录保护拆为「验证码与 MFA / 失败保护 / MFA 挑战」三组；新增「身份与会话」面板 |
| `apps/console-web/src/i18n/messages.ts` | 中英各补 32 个 key（含区间错误文案） |

### 10.3 测试

- `packages/go/domain/tenant_config_test.go`：默认值、显式 0 回填、`WithDefaults` 幂等与部分写、越界与边界值。
- `apps/admin-apiserver/internal/service/tenant_service_test.go`：省略字段的 PUT 被接受且落库规范；越界仍拒绝。
- `apps/auth-service/internal/mfachallenge/policy_test.go`：自定义 TTL/次数、策略读取失败、无 source 的默认回退、载荷快照优先于变更后的 source、旧载荷回落。
- `apps/auth-service/internal/handler/mfa_challenge_policy_test.go`：登录响应 `expires_in`、续试链路 `attempts_left`、策略失败 503。
- `apps/auth-service/internal/authapp/challenge_policy_test.go`：适配器投影与错误上抛。
- `apps/auth-service/internal/accountrecovery/service_test.go`：30 分钟配置下 store 收到 30m 且邮件文案一致；缺字段回落 15m。
- `apps/console-web/src/tenant-policy.test.ts`：三段投影、未知字段保留、13 条区间用例、布尔/数字归一。
- `apps/console-web/e2e/policies.spec.ts`：失败保护、MFA 挑战 + 重置 TTL、身份与会话、两条越界拦截。

### 10.4 未做（与原计划一致）

- 管理端密码策略 resolver（§4.5）
- 用户页锁定状态/解锁（§4.6）
- `features` / `custom_claims` 高级 JSON 编辑（Phase C）
- 应用级 OIDC 策略、ABAC 页面、会话/设备策略、密码历史与哈希算法
- 前端旧 `Policies` demo 模型清理（`data.ts` / fixtures）

---

## 11. 部署与运行验证（2026-12-04，ECS 常驻测试环境）

部署目标：`iam.47.114.47.216.sslip.io` / `console.47.114.47.216.sslip.io`，租户 `t-bootstrap`，代码 `2940979`。
入口：`deploy/ecs/deploy.sh`（源码 tar-over-SSH 同步，镜像在 ECS 上构建）。

### 11.1 部署结果

- 全量构建并重启 6 个容器（proxy / pages / console / auth / admin / worker），全部 healthy；耗时约 6m42s。
- 镜像内 `pnpm --filter @iam/console-web build`（`tsc --noEmit && vite build`）**通过** —— 本机 pnpm 损坏导致的类型检查疑点就此排除。
- 迁移无新增（本次改动全部落在既有 JSON 列），幂等跳过。
- 公网 `healthz` 两个域名均 200，Discovery 200，未登录访问 `/api/v1/apps` 返回 401。

### 11.2 运行期验证

用 `t-bootstrap` 管理员登录建立会话，经 PKCE（`resource=iam-admin`）取得 Bearer token 后逐项验证：

| # | 检查 | 结果 |
|---|---|---|
| 1 | 旧租户 JSON 缺新字段时 GET 回读 | 返回 `reset_token_ttl_minutes:15`、`mfa_challenge_ttl_seconds:300`、`mfa_challenge_max_attempts:5`，证明确认了读路径回填（§4.1） |
| 2 | PUT 自定义值后回读与落库 | 响应与回读一致；DB JSON 变为规范形态并含三个新字段，`policy_version` 递增 |
| 3 | 服务端越界校验 | `mfa ttl=59`、`mfa attempts=11`、`reset ttl=4`、`backoff=99` 四项均 400，错误信息分别对应新规则 |
| 4 | 省略字段的部分 PUT | 只提交 `password.min_length` 返回 200（修复前为 400），其余字段回填 15/300/43200 |
| 5 | MFA 挑战 TTL | 配置 120 秒后登录响应 `expires_in:120`；Redis key TTL 116（签发后 4 秒读取），载荷含 `max_attempts:3, ttl_seconds:120` 快照 |
| 6 | 重置令牌 TTL | 配置 30 分钟后，`forgot-password` 生成的 Redis 令牌与 latest 索引 TTL 均为 1797 秒（≈30 分钟），邮件正文写「30 分钟」且含重置链接 |
| 7 | 锁定阈值 | 配置 `max_failures:3, lock_minutes:20, captcha_after:0` 后，第 3 次失败写入 `failures:3`，第 4 次请求返回 403 且 `locked_until` 恰为签发时刻 +20 分钟 |

验证 #5/#6/#7 均先在数据库/API 写入测试值并递增 `policy_version`，确认 auth-service 重载后生效 —— 同时验证了 §6.3 的版本对账路径。

### 11.3 环境还原

验证过程中临时修改过的状态已全部还原：三个策略 JSON 列恢复为原始内容，`users.email_verified_at` 恢复为 NULL，Redis 中的锁定 / MFA 挑战 / 重置令牌测试 key 已删除，`policy_version` 保留递增后的值（单调计数器不回退，确保各实例重载到还原后的配置）。还原后 GET 回读为原始策略，管理员登录回到原有的 `EMAIL_VERIFICATION_REQUIRED` 状态，健康检查和 Discovery 全部 200。

审计与 outbox 中由验证产生的记录保留，它们是测试环境里真实产生的事件痕迹。

### 11.4 已知边界

部分 PUT 中 `captcha_after` 省略会解出 0，而 0 的语义是「关闭验证码」。这是该字段用非指针 `int` 表达的固有歧义；console 始终提交完整配置，不受影响。若后续要支持真正的部分更新，需要把该字段改成 `*int` 或引入 PATCH 语义，属于独立变更。
