# 账号恢复与邮箱验证设计

> **归档（2026-12-04）**：P0/P1/P2 均已落地；现状以 [ARCHITECTURE §15.2～15.8](../../ARCHITECTURE.md) 为准。本文只保留当时的设计依据与偏差记录。
> 日期：2026-12-03
> 范围：邮箱渠道为主；**短信不做**（但保留既有 seam，不新增短信代码）
> 前提：项目处于开发阶段，**不兼容旧数据**——不做存量回填，安全默认值直接收紧。
> 关联：[ARCHITECTURE §16.3 凭据与密码](../../ARCHITECTURE.md)、[ADR-0010 显式联邦身份绑定](../../adr/0010-explicit-federated-identity-linking.md)、[ADR-0011 事务事件](../../adr/0011-transactional-events-and-authoritative-policy.md)、[部署契约 G](../../contracts/G-DEPLOYMENT-CONTRACT.md)

---

## 1. 结论先行

当前「忘记密码」不是没用邮箱，而是**邮箱被当成一个裸字段在用**：谁能找回取决于 `users.email != ""`，至于这个邮箱是否真的是本人的、用户是不是手机号注册的、发信有没有成功，全链路都不管。与此同时 `users.email_verified_at` / `phone_verified_at` 已经由迁移 `000020` 建好、联邦绑定也会置位，却没有任何认证消费者。

因此本方案不做「新造一套邮箱验证」，而是：

1. **把「已验证联系方式」扶正为唯一的恢复凭证判据**（复用已有列，零新增表）；
2. **把找回密码 / 邮箱验证合并成一个深模块 `accountrecovery`**，接口只有 4 个方法，令牌、限流、防枚举、耗时抹平、审计、通知全在实现内；
3. **异步投递复用既有 `notify.Notifier` + `outbox.Writer` + `mq.EventNotification` + worker `Delivery`**，不新造消息队列或发送器；
4. 分 P0（安全基线）/ P1（验证与恢复模型）/ P2（模板、品牌、租户域名）落地。

**不做**：短信验证码（`sms.Sender` / `AliyunSender` / `notify.Delivery` 的 sms 分支 / worker 装配已经具备，账号恢复侧不接即可）、Passkey/MFA 恢复（已有独立链路）、自助开通租户（ARCHITECTURE §16.9 远期）。

**不兼容旧数据带来的简化**（用户 2026-12-03 确认）：不做存量回填迁移，`email_verified_at IS NULL` 就是未验证；`RequireVerifiedEmail` 直接按安全基线默认 `true`，不为存量租户 JSON 缺字段保留 `*bool` 三态处理。

---

## 2. 现状盘点（带坐标）

| 事实 | 坐标 |
|---|---|
| `RequestReset` 按 `@` / 纯数字 / 其它解析 identifier，`user.Email == ""` 即静默跳过 | `apps/auth-service/internal/passwordreset/service.go:90-93, 172-186` |
| 令牌 32 字节随机、SHA-256 摘要入 Redis、原子 `Take` 单次消费 | `passwordreset/service.go:95-101`、`passwordreset/store.go` |
| `DefaultTTL = 15 * time.Minute` | `passwordreset/store.go:15` |
| 重置成功 `revoke-before-write`（先撤销全部会话再改密码） | `passwordreset/service.go:156-169` |
| 发信失败被吞、无审计、无成功通知邮件、正文硬编码中文 HTML | `passwordreset/service.go:104-115` |
| `/api/v1/auth/forgot-password` **未挂限流**（`register`/`reset` 都挂了） | `handler/router.go` 路由表 |
| `DefaultPolicies` 无 recovery scope | `internal/ratelimit/limiter.go:22-28` |
| `PAGES_BASE_URL` 漏配时静默兜底 `http://localhost:5173` | `passwordreset/service.go:57-59` |
| `SMTP_HOST` 为空静默降级 `NoopMailer` | `authapp/build.go:136-150` |
| `SMTP_*` 未出现在 `configs/*.env.example` | `configs/private.env.example`、`saas.env.example` |
| `users.email_verified_at` / `phone_verified_at` 已存在，仅联邦绑定写入 | `domain/entity.go:63-65`、`migrations/*/000020_*`、`platform/federation/binding.go:390-398` |
| 短信链路已完整：`sms.Sender` / `AliyunSender` / `notify.Delivery` sms 分支 / worker 装配 | `platform/sms/`、`notify/delivery.go`、`apps/worker/cmd/worker/main.go:59-75` |
| 异步通知链路已完整：`Notifier.Send` → `mq.EventNotification` → worker `sendNotification` → `Delivery` + F2 收据 | `notify/notifier.go:44-66`、`worker/internal/consumer/dispatcher.go:73-82, 259-276` |
| `Auditor` 已用 `outbox.NewWriter(store)` 装配 | `authapp/build.go:135` |
| `AuthPolicy` 有 `AllowRegister` / `RequireMFA` / `CaptchaMode`；公开 config 端点只暴露这四项 + features | `domain/tenant_config.go:8-20`、`handler/public_router.go:122-129` |
| ARCHITECTURE §16.3 **已要求**：注册/改绑/找回密码统一提示、**发送动作异步化以抹平耗时差异**、这些时机触发验证码 | `docs/ARCHITECTURE.md:536-539` |

### 本次盘点发现的 3 处既存不一致（顺手修，不单独立项）

1. **TTL 与文案不符**：代码 15 分钟，i18n `forgot.sentDesc` / `reset` 文案写「30 分钟后失效」（`apps/pages-web/src/i18n/messages.ts:60, 190`）。统一以服务端为准，文案改为从公开 config 读 `recovery_ttl_minutes`，避免再次漂移。
2. **注册验证码注释与实现不符**：`usecase/auth_usecase.go:383` 注释写「验证码由 Handler 层先校验」，但 `handler/router.go:249-270` 没有校验；`pages-web/Register.tsx:76` 的注释是对的。按「不做旧兼容」原则删除误导性注释，不在本方案里补注册验证码（登录风控已有，注册限流已有）。
3. **`notify.Notification.Template` 被 `Delivery.Send` 当作邮件 Subject**（`notify/delivery.go:38-45`），语义是模板名却承载标题。P0 沿用现状（生产方写入可读标题），P2 再加 `Subject` 字段并让 `Delivery` 优先取它。

---

## 3. 用户交互设计

### 3.1 页面清单

沿用 `pages-web` 现有 `PageKey` 联合类型与 `.iam-card` 体系。**新增页面必须复用 `BrandingView` / `LoginFormView` 外壳与既有 light/dark token，不新增第二套预览 DOM、不在 `:root` 写 CSS 变量**（见既有品牌渲染约定）。

| 页面 | 路径 | 变化 |
|---|---|---|
| 注册 | `/register` | 完成态从「账号已创建，现在可以登录」改为「验证邮件已发送」 |
| **邮箱验证（新增）** | `/verify-email?tenant_id=…&token=…` | 自动消费 token，三态：成功 / 链接失效 / 已验证过 |
| 登录 | `/login` | 租户开启 `require_verified_email` 时被 challenge 拦到 `/verify-email` |
| 忘记密码 | `/forgot-password` | 表单不变；统一文案改为不承诺「邮件一定到」 |
| 重置密码 | `/reset-password` | 表单不变；成功态补「确认邮件已发送」 |
| 管理台·策略页 | console | 「登录保护」面板加 `require_verified_email` 开关 |
| 管理台·用户详情 | console | 显示邮箱验证状态 + 重发验证邮件（P2） |

### 3.2 主流程（正常路径）

```
注册 → 填手机号/邮箱/密码
     → 后端创建用户（status=active, email_verified_at=NULL）+ 立即发验证邮件
     → 完成页：「验证邮件已发送至 <掩码邮箱>」+「重新发送」+「去登录」
     → 用户点邮件链接 → /verify-email?token=…
     → 页面自动提交 → 成功卡片「邮箱已验证」→ 去登录
```

**掩码规则**：`a***@example.com`（本地部分保留首字符），在模块内渲染，前端不拿到完整地址。

### 3.3 登录被拦路径（`require_verified_email=true`）

```
密码校验通过 → decide 发现 EmailVerifiedAt == nil
     → 返回 EMAIL_VERIFICATION_REQUIRED challenge（短时签名 token，不签发 session）
     → SDK challenge-normalizer → auth-transaction 存 challenge → navigate("verify-email")
     → 验证页展示「请先验证邮箱」+「重新发送验证邮件」（带 challenge token）
     → 用户去邮箱完成验证 → 回登录页重新登录
```

这是**复用 MFA 已有的 challenge 机制**，不是新造状态机类型；代价是 `AuthEffects.navigate` 的联合类型要从 `"mfa" | "login"` 扩到含 `"verify-email"`，以及 `challenge-normalizer` / `auth-transaction` 各加一个 case。这是 P1 里最大的前端改动。

> **取舍**：默认 `require_verified_email = true`（开发阶段不兼容旧数据，直接收紧安全基线），租户可显式关闭。开关语义为「未验证邮箱不得登录且不得自助找回」，而不是「禁止使用系统」。联邦用户由 IdP 的 `VerifiedEmail` 声明写入 `email_verified_at`，不受影响。

### 3.4 忘记密码路径

```
输入 identifier（邮箱 / 手机号 / 用户名）
  → 统一返回「如果账号存在且已绑定已验证邮箱，重置链接已发送」（HTTP 200，任何分支同文案、同耗时）
  → 有已验证邮箱：发重置链接邮件（15 分钟）
     无已验证邮箱但输入本身是邮箱：往该地址发「该账号未绑定已验证邮箱，请联系管理员」提示邮件
     解析不到收件地址：不投递，仍走完整骨架 + 耗时兜底
  → 用户点链接 → /reset-password?tenant_id=…&token=…
  → 提交新密码 → 撤销全部会话 → 改密 → 发「密码已变更」通知邮件 → 成功页
```

**防枚举不变量**（必须写进测试）：HTTP 响应体、状态码、耗时三条都不能区分账号是否存在/是否有渠道。往「请求者自己输入的地址」发提示邮件不构成枚举他人账号，因为收件人就是输入值本身。

### 3.5 UI 文案与视觉

遵循 Apple 风格约定：浅灰画布 `#f5f5f7` + 白卡片、发丝分隔线、12px 圆角、克制留白，主操作蓝 `#0071e3` 只用于按钮，选中态中性灰 `#e8e8ed`。暗色复用 `#0e0e10 / #1c1c1e / #f5f5f7 / #0a84ff`。新增 i18n 键（中英各一份）：

```
verify.title / verify.subtitle / verify.sentTitle / verify.sentDesc
verify.successTitle / verify.successDesc / verify.invalidTitle / verify.invalidDesc
verify.resend / verify.resending / verify.resendDone / verify.backToLogin
register.verifySentTitle / register.verifySentDesc
forgot.sentDesc（改为动态 TTL）
reset.doneDesc（补确认邮件说明）
```

---

## 4. API 设计

所有端点带租户上下文（`httpsurface.TenantHeader`）、挂限流中间件。响应统一走 `response.OK/Fail` 与现有错误码体系。

| 方法 | 路径 | 请求 | 响应 | 限流 scope |
|---|---|---|---|---|
| POST | `/api/v1/auth/register`（改） | `{phone?, email?, password, display_name?}` | `201 {user_id}` + 触发验证邮件 | `register` |
| POST | `/api/v1/auth/forgot-password`（改） | `{identifier}` | `200 {message}` 恒定 | `recovery_request`（新增） |
| POST | `/api/v1/auth/reset-password`（改） | `{token, password}` | `200 {message}` | `reset` |
| POST | `/api/v1/auth/email-verification`（新） | `{token}` | `200 {message}`；无效/过期/重放 → `400 VALIDATION` | `email_verify`（新增） |
| POST | `/api/v1/auth/email-verification/resend`（新） | `{identifier}` 或 `{challenge_token}` | `200 {message}` 恒定 | `recovery_request` |
| GET | `/api/v1/public/tenants/{tenant}/config`（改） | — | `auth` 增加 `require_verified_email`、`recovery_ttl_minutes` | — |
| PUT | `/api/v1/tenants/me/policies`（改） | `TenantConfig` 全量 | 不变 | — |
| POST | `/api/v1/users/{id}/email-verification/resend`（P2） | — | `202` | console 权限 |

**错误码**：新增 `EMAIL_VERIFICATION_REQUIRED`（登录 challenge，与 `NEEDS_MFA` 同级）；其余复用 `VALIDATION` / `TOO_MANY_REQUESTS` / `STATE_UNAVAILABLE`。租户准入（`tenantadmission.Admit`）的 400/403/503 **必须原样上抛**，不得被统一响应吞掉——这是既有 fail-closed 不变量。

**验证码**：ARCHITECTURE §16.3 要求找回密码时机触发验证码。当前 `forgot-password` 与 `register` 都没校验。本方案 P0 用**三级限流**替代（见 §5.4），P2 再按 `cfg.Auth.CaptchaMode` 接入既有 `captcha.Store`（避免在防枚举流程里引入可区分的失败分支）。此偏差需在评审时确认。

---

## 5. 后端设计（deep module）

### 5.1 模块定位与 seam

按 `codebase-design` 的术语：一个 **Module**（`accountrecovery`）、一个小 **Interface**、一个深 **Implementation**；handler / SDK / 页面 / worker 都是 **Adapter**。调用方与测试跨同一接口，领域规则不散到调用方。

**直接删除旧包 `passwordreset`，不留 alias / deprecated 包装层**（遵循「开发阶段不做旧兼容」约定）。受影响文件一次性改：`authapp/build.go`、`handler/router.go`、`passwordreset/*_test.go` 迁入新包。

```
handler.Router (薄 adapter: DecodeJSON → 调 Service → response.OK/Fail)
        │
        ▼
accountrecovery.Service  ← 唯一深实现，持有全部领域规则
   ├── UserReader / UserWriter      (DB seam)
   ├── TokenStore                  (purpose 分区 + 单次消费 + 撤销旧令牌)
   ├── Throttle                    (三级限流，fail-closed)
   ├── Publisher                   (outbox.Writer → mq.EventNotification)
   ├── Auditor                     (notify.Auditor → audit 主题)
   ├── Renderer                    (正文/主题渲染，P2 接 i18n + 品牌)
   └── LinkBase                    (重置/验证链接域名，P2 接租户品牌)
```

### 5.2 Interface

```go
package accountrecovery

type Purpose string

const (
    PurposePasswordReset Purpose = "password_reset"
    PurposeEmailVerify   Purpose = "email_verify"   // TTL 24h
)

type RecoveryRequest struct {
    TenantID   string
    Identifier string
    IP         string
    UserAgent  string
}

type Service interface {
    // 统一响应、统一耗时；账号不存在/无渠道/发信失败都不向上暴露账号存在性。
    RequestRecovery(ctx context.Context, req RecoveryRequest) error
    ResendVerification(ctx context.Context, req RecoveryRequest) error
    // 消费 purpose 对应的令牌；重置令牌额外改密并撤销会话（revoke-before-write 不变）。
    Verify(ctx context.Context, p Purpose, token, newPassword string) (Outcome, error)
}

type Outcome struct {
    UserID      string
    Purpose     Purpose
    AlreadyUsed bool // 幂等：已验证过的邮箱返回成功态而非报错
}
```

> 说明：`RequestReset` / `Reset` 合并进 `Verify(purpose, …)`，因为两者的令牌生命周期是同一套规则，只是 `purpose=password_reset` 多一段改密副作用。调用方零分支。

### 5.3 Implementation 关键规则

**恢复资格判据（唯一真相源）**

```go
func recoverableChannel(u *domain.User) (channel, address string, ok bool) {
    if u == nil || !u.CanAuthenticate() { return "", "", false }
    if u.Email != "" && u.EmailVerifiedAt != nil {
        return "email", u.Email, true
    }
    return "", "", false
}
```

- 手机号注册且没绑已验证邮箱的用户 → 无自助恢复渠道，按 §3.4 处理。
- **改邮箱必须清空 `EmailVerifiedAt` 并重新发验证邮件**；否则改绑一个不受控邮箱即可接管找回链路。这条规则放在 `UserWriter` 的 adapter 里，由模块在 `UpdateEmail` 时强制，不靠调用方自觉。
- 联邦用户的验证状态由 IdP 的 `VerifiedEmail` 声明写入（`federation/binding.go`），本地流程不覆盖、不回填覆盖。
- `CanAuthenticate` 与租户准入 `Admit` 的既有顺序不变：准入前置、原样上抛。

**令牌 Store（扩展 `passwordreset.Store`，purpose 分区）**

```go
type TokenStore interface {
    Issue(ctx context.Context, tenantID string, p Purpose, tokenHash, userID string, ttl time.Duration) error
    Take(ctx context.Context, tenantID string, p Purpose, tokenHash string) (string, error)
}
```

- Redis key：`iam:account-recovery:<purpose>:<tenant>:<hash>`；TTL：reset 15min / verify 24h。
- `Issue` 同时维护 `iam:account-recovery:latest:<purpose>:<tenant>:<userID>` → 最新 hash，并删除上一个 hash key：**同一 purpose 同一账号只保留最新一枚令牌**，避免多封邮件互相混淆，也缩小攻击面。用单段 Lua 保证 SET+DEL 原子；极端并发下旧令牌最多在极小窗口有效，可接受。
- `Take` 仍基于 `onetime.Credential`，四态映射（NotFound → `ErrInvalidToken`，Conflict/Unavailable → 503）不变。
- 明文令牌只出现在邮件链接里；审计与日志只记 hash。

**防枚举 + 耗时抹平（ARCHITECTURE §16.3 的落地）**

所有分支走同一骨架：`Admit → resolveUser → 生成令牌 → Store.Issue →（有渠道才）Publish → Auditor.Record`。账号不存在时用合成 userID 也执行一次 `Issue`（短 TTL 的 decoy 记录，不发布），使 DB/Redis 路径一致；模块内统一 `minResponse = 150ms` 兜底抹平 `Publish` 差异：

```go
func (s *service) uniform(ctx context.Context, fn func() error) error {
    start := time.Now()
    err := fn()
    if d := s.minResponse - time.Since(start); d > 0 {
        select { case <-time.After(d): case <-ctx.Done(): }
    }
    return err
}
```

`Admit` 的错误是唯一例外（它描述租户而非账号，必须原样上抛）。

**异步投递（复用既有链路，零新组件）**

```go
note := notify.Notification{
    ID:       newID("ntf"),          // 稳定 ID，重试复用（ADR-0011）
    TenantID: tenantID,
    Channel:  "email",               // 短信不做；Channel 字段即留好的 seam
    To:       address,
    Template: subject,               // 现状：Delivery 把它当 Subject，见 §2 不一致 3
    Data:     map[string]string{"body": renderedHTML, "template": string(purpose)},
}
err := s.publisher.Publish(ctx, "notification", envelope) // outbox.Writer
```

`authapp.Build` 里把 `notify.NewNotifier(nil, outbox.NewWriter(store))` 注入模块（只走 queue，不走 `sendDirect`）。worker 侧 `dispatcher.sendNotification` 已接 `notify.Delivery` + F2 收据，**无需改动**。

- 发信失败：**不影响 `RequestRecovery` 的成功响应**（令牌仍有效，页面可重试），但要 `Auditor.Record(outcome=failure)` + `slog.Warn` 可告警；outbox 由 relay 重试。
- 改密成功后的「密码已变更」通知同理异步发布；发布失败不回滚已完成的密码修改（revoke-before-write 已保证 fail-closed）。

**审计事件**

用 `notify.Auditor`（`Action` 字段）：`account.recovery_requested` / `account.recovery_no_channel` / `account.verification_sent` / `account.email_verified` / `account.password_reset`。`ActorID = userID`，`Details` 只放 `purpose / channel / outcome / reason / duration_ms`，**禁止写入 token、邮箱明文、密码**。事件 ID 由模块生成并在重试时复用。

**限流（三级，fail-closed）**

```go
type Scope string
const (
    ByIP          Scope = "recovery_ip"          // 5 / 15min
    ByIdentifier  Scope = "recovery_identifier"  // 3 / 15min
    ByTenant      Scope = "recovery_tenant"      // 60 / 15min，防单租户打爆 SMTP 配额
)
```

- `ByIP` 由 `ratelimit.Middleware("recovery_ip")` 在路由上挡（补上 `forgot-password` 缺失的中间件）；`ByIdentifier` / `ByTenant` 在模块内调 `Limiter.Allow`，因为 handler 不该知道 identifier 归一化规则。
- `identifier` 归一化（trim + 小写 + 去空格）在模块内，避免大小写变形绕过。
- Redis 故障一律 `STATE_UNAVAILABLE` 拒绝，保持限流器既有 fail-closed。
- **注意**：`Middleware` 用 `c.ClientIP()`，依赖网关正确设置可信代理；部署文档需明确 `X-Forwarded-For` 信任链，否则 IP 级限流可被伪造绕过。`ByIdentifier` 是更可靠的一道。

---

## 6. 数据模型与迁移

**不新增表、不新增列**——`users.email_verified_at` / `phone_verified_at` 已由 `000020` 在 PG/MySQL 双方言建立。

### 无新增迁移

开发阶段不兼容旧数据：不做存量回填。`email_verified_at IS NULL` 的用户就是未验证状态，需要走验证流程；不新增 `000025`，`migrate/declaration.go` 计数不变。

### 租户策略字段

`domain.AuthPolicy` 增加：

```go
RequireVerifiedEmail bool `json:"require_verified_email"`
```

- `DefaultTenantConfig()` 设 `true`（安全基线，不兼容旧数据）。租户 JSON 里显式写 `false` 可关闭，wire 缺字段时保持默认 `true`。
- `ParseTenantConfig` 从默认值对象开始 `json.Unmarshal`，缺省即为 `true`；无需 `*bool` 三态。
- `TenantConfig.Validate()` 增加与其它布尔策略一致的归一（非布尔按默认处理由 wire 边界负责）。
- `public_router.go` 的 `auth` 段增加 `require_verified_email`、`recovery_ttl_minutes`（后者由 `DefaultTTL.Minutes()` 推导，避免文案再漂移）。
- 平台租户（`Kind == TenantPlatform`）沿用 `Config()` 里的强制覆盖规则，保持 `RequireVerifiedEmail = true`。

---

## 7. 配置与部署

| 变量 | 处理 |
|---|---|
| `SMTP_HOST/PORT/USER/PASSWORD/FROM/TLS` | 补进 `configs/private.env.example` 与 `saas.env.example`（当前完全缺失） |
| `MAIL_REQUIRED`（新增，默认 `false`） | 为 `true` 且 `SMTP_HOST == ""` 时**启动期返回错误**，不再静默 `NoopMailer`。Helm values 的 prod profile 设 `true` |
| `PAGES_BASE_URL` | **删除 `http://localhost:5173` 静默兜底**；为空且 `MAIL_REQUIRED=true` 时启动失败。仅开发环境允许空 |
| `SMTP_FROM_NAME` | 当前硬编码 `"IAM"`（`authapp/config.go:136`），P2 改为 `SMTP_FROM_NAME` 环境变量 |

- 新增 env 必须登记 `packages/go/platform/deploycontract/contract.go`（`Targets: HelmConfigMap / EnvPrivate / EnvSaaS / ECSRuntime`），并同步 `deploy/helm/iam/values.yaml`、`templates/configmap.yaml`、`templates/secret.yaml`、`scripts/` 的 env 渲染。
- **注意**：`deploycontract` 目前已有 3 个生成漂移用例失败（`TestArtifactKeySetParity` 等），动契约前先修复或确认基线，否则会混淆新旧失败。
- 链接域名规则与 `console-web/src/login-page-url.ts` 的既有约定对齐：**强制带 `tenant_id`、拒绝 `*.example.*` 占位值、不带 `api_base`/`issuer`**。P2 若要支持租户品牌域名，应把这段规则下沉为共享契约，而不是再造第二套 URL 拼装。

---

## 8. 前端与管理台改造

### 8.1 SDK（`packages/sdk-react` / `packages/sdk-js`）

```ts
// ports.ts — AuthOperations 增加两个方法、AuthEffects.navigate 扩展
sendEmailVerification(token: string): Promise<void>;
resendEmailVerification(input: { identifier?: string; challengeToken?: string }): Promise<void>;
navigate(screen: "mfa" | "login" | "verify-email"): void;
```

- `auth-transaction.ts` 增加 `verifyEmail` / `resendVerification` 两个 intent 与对应 `SuccessScreen`；`challenge-normalizer.ts` 增加 `EMAIL_VERIFICATION_REQUIRED` → 存 challenge + `navigate("verify-email")`（与 MFA 同一套处理）。
- `sdk-operations.ts` / `sdk-js/src/index.ts` 增加对应 API 调用。深模块原则：状态机只认 intent，wire 细节留在 adapter。
- `memory-operations.ts`（测试 adapter）同步扩接口。

### 8.2 pages-web

- `types.ts` 的 `PageKey` 增加 `"verify-email"`；`App.tsx` 增加路由分支；`e2e/fixtures.ts` 的共享 `PAGES` 常量加入该路径（branding / theme-i18n / responsive 三套 spec 会自动覆盖）。
- 新增 `pages/VerifyEmail.tsx`：复用 `.iam-card`，从 URL 读 `token` 自动提交，三态渲染，不新增主题变量、不写 `:root`。
- `Register.tsx` 完成态改为验证邮件已发送；`ForgotPassword.tsx` 统一文案；`ResetPassword.tsx` 成功态补通知说明。
- `i18n/messages.ts` 中英各加 §3.5 的键，删除硬编码「30 分钟」。

### 8.3 console-web

- `tenant-policy.ts` 深模块：`PolicyDraft` 扩 `requireVerifiedEmail`，`draftOf` / `withDraft` 加 wire 映射与布尔归一（非布尔一律 false），`CAPTCHA_MODE_OPTIONS` 同款由模块提供选项；`use-tenant-policy.ts` 只加薄适配。
- 策略页「登录保护」面板加开关（与 `require_mfa` 并列）。
- `tenant-config.ts` 的 `TenantConfig["auth"]` 类型补字段；`admin-contract.generated.ts` 由契约生成器重跑（`make gen-contract`）。

---

## 9. 测试计划

**Go 单测（模块内，调用方与测试跨同一 Service 接口）**
- 防枚举：存在 / 不存在 / 停用 / 无已验证邮箱 的**响应体、状态码、耗时**一致；`Admit` 错误原样上抛不被吞。
- 令牌：purpose 隔离（verify token 不能改密）、单次消费、过期、同账号旧令牌失效、并发 `Issue` 只留最新。
- 限流三级各自触发 429；Redis 故障 fail-closed。
- 发信失败：不影响 `RequestRecovery` / 改密成功；审计记录 `outcome=failure`。
- 改邮箱清空 `EmailVerifiedAt` 并触发新验证邮件。
- 审计 `Details` 不含 token / 邮箱明文（用序列化断言，防未来回归）。
- 租户准入 fail-closed（沿用 `recovery_mfa_test.go` 的既有测试模式）。

**集成 / 契约**
- `deploycontract` parity 与生成漂移用例（既有 3 个失败需先确认基线）。
- worker 侧 `EventNotification` → `Delivery` → 收据的既有链路回归（不改代码，验证新 payload 兼容）。

**前端**
- `sdk-react` 状态机新 intent / challenge 分支单测；`tenant-policy` 布尔归一单测。
- e2e：注册 → 验证邮件 → 验证 → 登录；登录被拦 → 补验证；忘记密码 → 链接 → 重置 → 通知邮件；无已验证邮箱路径；限流 429；`PAGES` 常量让品牌/主题/响应式三套 spec 覆盖新页。
- **坑**：console/pages 的 e2e 跑 `vite preview` 用 `dist`，源码改动后必须先 `npm run build`，否则测旧产物。

---

## 10. 分阶段落地与验收

| 阶段 | 内容 | 可验证出口 |
|---|---|---|
| **P0 安全基线** | 补 `forgot-password` 限流 + 三级 Throttle；耗时抹平；审计 5 类事件；改密成功通知邮件；`MAIL_REQUIRED` / `PAGES_BASE_URL` 启动期校验；env 示例补齐；TTL 文案修正；删除误导注释 | 无限邮件轰炸、无静默失败、生产漏配 SMTP 直接启动失败；不改数据模型、不动前端状态机 |
| **P1 验证与恢复模型** | 包重命名 `passwordreset` → `accountrecovery`；purpose 分区 Store + 旧令牌撤销；注册发验证邮件；`/verify-email` 页面与两个新端点；`RequireVerifiedEmail` 策略（默认 true）+ 登录 challenge；改邮箱清空验证态；管理台开关 | 手机号注册用户不再「永远找不回」；邮箱未验证不能接管找回；租户可显式关闭 |
| **P2 体验与多租户** | 邮件模板注册（`mail.RegisterTemplate`）+ i18n + 品牌色；`Notification.Subject` 字段；租户品牌域名链接（与 `login-page-url.ts` 对齐）；管理台重发验证邮件 / 验证状态展示；按 `CaptchaMode` 接入找回验证码 | 每租户可配发件人/域名/模板；无代码硬编码中文 |
| **不做** | 短信通道接入（seam 已具备，保持 `Channel="email"` 即可）；自助开通租户 | — |

---

## 11. 风险与待评审决策

1. **登录 challenge 的前端改动量**：扩 `AuthEffects.navigate` 联合类型会触碰 `sdk-react` 的核心状态机与 4+ 测试文件；若想缩小 P1，可先只做「注册后验证 + 找回资格」，把登录拦截延到 P1.5。
2. **`X-Forwarded-For` 信任链**：IP 级限流依赖网关配置，需在部署文档明确，否则该层可被绕过。
3. **`notify.Delivery` 的 Subject 语义**：P0 让 `Template` 承载可读标题是权宜之计；P2 必须加 `Subject` 字段并同步 worker/F2 收据测试。
4. **邮件可达性**：无 SPF/DKIM/DMARC、无退信处理、无发送配额监控时，验证邮件进垃圾箱会让「未验证邮箱不能登录」变成可用性事故。建议 P1 上线时同时提供管理员手动标记已验证的兜底端点（P2 已列，必要时提前）。
5. **联邦 / SCIM 导入用户**：`EmailVerifiedAt` 由 IdP 声明或导入系统决定；本地流程不得覆盖，但管理员手动标记需要权限点与审计。
6. **ARCHITECTURE §16.3 的验证码要求**：本方案 P0/P1 用限流替代、2026-12-04 的 P2 批次 3 已补找回验证码（见 [ARCHITECTURE §15.5](../../ARCHITECTURE.md)），阶段性偏差关闭。

---

## 12. 实现记录与偏差（2026-12-03）

> 本节保留当时的实现偏差；2026-12-04 的管理员兜底、SSO recovery 接线与验证邮件有效期修正见 [ARCHITECTURE.md](../../ARCHITECTURE.md) §15.1。

已落地 P0 + P1，验证：Go 全模块 build/test ✅；前端 typecheck ✅；单测 ui 6 / sdk-js 28 / sdk-react 47 / pages 13 / console 83 ✅；build ✅；pages e2e 90/90 ✅；console e2e 23/23 ✅。

相对本设计的实现偏差：

1. **登录拦截用专用错误码，不走 `pending.Begin` 的 MFA challenge**。`AuthUsecase.Login` 在密码正确后按 `RequireVerifiedEmail` 设置 `LoginResult.NeedsEmailVerification`（认证未完成标志），handler 短路凭据交付并返回 `EMAIL_VERIFICATION_REQUIRED`（401，details 带 identifier）；SDK 状态机在 catch 里识别该码并 `navigate("verify-email")`。理由：邮箱验证不需要 `mfachallenge.Store` 的受限事务，复用它会把验证塞进 MFA 状态机。代价：OIDC 登录入口（`oidc_handler.go` 的 `passwordLogin`）未注入 recovery，因此只在 `/api/v1/auth/login` 主入口拦截；联邦用户由 IdP 声明验证，不受影响。
2. **发信走 `outbox.Writer` 直接发布 `mq.EventNotification`，未构造 `notify.Notifier`**。`Delivery` 的 channel/body fallback 由 worker 侧持有；本实现在恢复模块内调用 `mail.Renderer` 渲染正文并填 `Notification.Data["body"]`，主题放新增的 `Notification.Subject`，`Template` 只保留模板标识语义，语义一致，少一层 adapter。
3. **耗时抹平在 Service 内的 `uniform()`（默认 150ms）**，账号不存在时也走完 `Admit → resolve → Issue(decoy) → Record` 骨架；decoy 令牌带短 TTL 存 Redis，不发布通知。
4. **未做**：管理员手动标记已验证 / 重发验证邮件的端点（P2）、邮件模板注册与 i18n/品牌化（P2）、租户品牌域名链接（P2）、找回验证码（P2）、短信（范围外）。
5. **顺带修复**：`auth-and-load.spec.ts` 用一次性 `allTextContents()` 读异步集合导致偶发失败，改为可重试的 `toContainText` 断言。
6. **存储**：`accountrecovery.Store` 的 latest 追踪复用 `onetime.Credential.Delete`，同一 Purpose + 用户只保留最新令牌；`email_verified_at` 列沿用 `000020`，无新增迁移。
