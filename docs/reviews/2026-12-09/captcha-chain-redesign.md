# 验证码链路重构设计：图像 = 常驻门槛，行为 = 风险挑战

> 日期：2026-12-09
> 范围：验证码配置语义、签发/校验链路、风险评估模块、前端与管理台适配
> 非目标：外部风控厂商接入（留 adapter）、设备指纹采集、ML 风险模型、验证码难度开放
> 关联：[ARCHITECTURE §16.5](../../ARCHITECTURE.md)、[验证码行为类型设计（已归档）](../../archive/design/captcha-behavior-types-design.md)、[C2 认证契约](../../contracts/C2-AUTH-CONTRACT.md)

---

## 0. 已确认决策

1. **高风险入口（找回密码 / 注册 / 重发验证 / 改绑）的验证码不可关闭**：两种都关闭时兜底图像验证码（fail-closed）。
2. **`login.captcha_after` 更名为 `login.behavior_captcha_after`**：语义收窄为「行为验证码的风险触发阈值」。
3. **本轮同时落地 P2 风险信号**（新 IP / 新设备 / IP 维度失败速率 / 撞库特征），纯规则，不上 ML。

---

## 1. 结论先行

- 验证码拆成**两条独立配置轴**：`captcha_image_enabled`（常驻门槛，开 = 每次登录都要）与 `captcha_behavior_enabled`（风险挑战，按需）。删除互斥的 `captcha_mode`。
- **是否需要挑战、需要哪种，只由服务端决定**。前端不再预判：静态部分（图像是否常驻）走公开配置首屏渲染；动态部分（风险挑战）由登录响应 `CAPTCHA_REQUIRED` 驱动。
- 新增两个错误码区分「还没给答案」（`CAPTCHA_REQUIRED`）与「答案不对」（`CAPTCHA_INVALID`）。
- 挑战记录在服务端**固化 kind**，`Check` 按记录分派校验器，请求体永不指定类型 → 保持「禁止跨类型降级」不变量，同时让两种验证码可以共存。
- 新增 `loginrisk` 深模块（`Assess(Signal) → Verdict`）与 `loginfacts` 存储（最近成功登录事实），把「风险触发」从「只看失败次数」升级为规则集。
- **单次登录请求最多一个挑战**：风险命中时行为挑战**升级取代**图像挑战（方案 A，见 §4.3），避免双挑战叠加带来的重复输入与状态复杂度。

---

## 2. 现状盘点（带坐标）

| 事实 | 坐标 |
|---|---|
| `captcha_mode` 互斥字段 + 行为/难度/TTL | `packages/go/domain/tenant_config.go:19-25` |
| `captcha_after`（0–20，默认 3，0 关闭） | `packages/go/domain/tenant_config.go:152,212,293-294,357-358` |
| 枚举与区间校验 | `packages/go/domain/tenant_config.go:401-415` |
| admin 全量策略 wire 契约（含漂移测试） | `apps/admin-apiserver/internal/configwire/tenant_config.go:20-25,50` |
| 租户策略存三列 JSON(B) | `migrations/postgres/000001_init.up.sql:11-13`、`migrations/mysql/000001_init.up.sql:11-13` |
| `Gate.Issue/Check` 只从 `adm.Config()` 读 mode/behavior | `apps/auth-service/internal/captcha/gate.go:64-150` |
| 挑战/答案结构 | `apps/auth-service/internal/captcha/challenge.go:41-71` |
| 存储抽象（`Save/Verify/VerifyWithValue`） | `apps/auth-service/internal/captcha/captcha.go:19-95` |
| 四种 issuer（image/click/slide/rotate） | `captcha/{image_generator,behavior_generator,slide_generator,rotate_generator}.go` |
| 签发/校验端点（`?mode=` 客户端传参） | `apps/auth-service/internal/handler/captcha_router.go:63-128` |
| 登录请求体透传 `captcha_*` | `apps/auth-service/internal/handler/loginflow.go:74-87,102-110` |
| 登录判定顺序（准入→锁定→验证码→密码） | `apps/auth-service/internal/usecase/auth_usecase.go:155-249` |
| 找回密码**每次**校验验证码 | `apps/auth-service/internal/accountrecovery/service.go:163-215` |
| 公开配置投影（含 `captcha_after`） | `apps/auth-service/internal/handler/public_router.go:122-144` |
| 失败计数/锁定（唯一现有「风险」数据） | `apps/auth-service/internal/lockout/lockout.go` |
| 固定窗口限流（仅 `Allow`，无只读计数） | `apps/auth-service/internal/ratelimit/limiter.go:23-33,67-116` |
| 会话记录 IP/UA（仅审计，不参与判断） | `apps/auth-service/internal/sso/session.go:103-119,145-146,267` |
| SDK 类型与 wire | `packages/sdk-js/src/types.ts:7-62`、`client.ts:95-166` |
| SDK 错误分类与安全文案 | `packages/sdk-js/src/error-code.ts:140-203` |
| 状态机与失败投影 | `packages/sdk-react/src/{ports.ts:11-35, auth-transaction.ts:308-325, auth-failure.ts}` |
| 登录/找回页验证码编排 | `apps/pages-web/src/pages/{Login,ForgotPassword}.tsx`、`components/{Captcha,CaptchaModal,SlideCaptcha,RotateCaptcha}.tsx` |
| 管理台验证码配置组 | `apps/console-web/src/{tenant-config.ts, tenant-policy.ts, pages/policies-page.tsx:74-134, i18n/messages.ts}` |

---

## 3. 缺陷清单

| # | 缺陷 | 后果 |
|---|---|---|
| D1 | **sdk-react `captchaOf` 丢弃 `points`**（`sdk-operations.ts:9-19` 只映射 id/mode/text/x/y/angle） | 点选验证码的多目标答案在 login / ssoLogin 链路被丢掉；服务端 `verifyClick` 见 `Points` 为空且 `X/Y==0` 直接判失败 → **点选验证码在登录链路上必然无法通过**。`forgotPassword` 走原样透传（`sdk-operations.ts:44-49`），不受影响 |
| D2 | 前端按 `captcha_mode` 每次弹窗，后端按 `captcha_after` 才校验 | 用户每次被要求验证，后端前几次不认；语义不一致 |
| D3 | `captcha_after=0` 时前端仍弹窗 | 纯摩擦，且给用户「已验证」的错觉 |
| D4 | `captcha_mode` 同时承担「用哪种」和「何时用」 | 两种验证码无法共存 |
| D5 | 「需要验证码」与「验证码答错」都是 `VALIDATION_ERROR` | 前端无法区分「该弹窗」与「该换一张」，只能预判 |
| D6 | 公开配置暴露 `login.captcha_after`，前端未使用 | 未认证端点暴露风控阈值；前端仍需猜测 |
| D7 | `GET /api/v1/captcha?mode=` 由客户端指定类型 | 后端虽不采纳，但接口在误导调用方 |
| D8 | 挑战记录不存 kind，`Check` 靠当前配置反推 | 两种验证码共存后无法区分；配置在 TTL 内变更会导致校验错位 |
| D9 | 找回密码（每次要求）与登录（按阈值）共用同一组字段 | 语义在配置层无法表达，只能在代码里隐含 |
| D10 | 无风险评估能力；限流器只有自增 `Allow`，无只读计数 | 「风险触发」实际只等于失败次数 |

---

## 4. 目标语义

### 4.1 两条独立轴

| 轴 | 开关 | 作用 | 触发 |
|---|---|---|---|
| 图像验证码 | `auth.captcha_image_enabled` | 常驻门槛 | 开启即每次登录都要 |
| 行为验证码 | `auth.captcha_behavior_enabled` | 风险挑战 | 命中风险规则时 |

两者可同时开启、同时关闭。行为验证码的**类型**（click/slide/rotate）、图像的**难度**、共用的**有效期**沿用现有字段。

### 4.2 入口矩阵

| 入口 | 基线要求 | 风险升级 | 可否完全关闭 |
|---|---|---|---|
| `POST /auth/login` | 图像（若开启） | 行为（若开启且命中风险） | 可以（两者都关 = 登录无人机校验） |
| `POST /auth/sso/login` | 同 login | 同 login | 同 login |
| `POST /auth/forgot-password` | 始终一个挑战 | — | **不可**（兜底图像） |
| `POST /auth/register` | 始终一个挑战 | — | **不可**（兜底图像） |
| `POST /auth/email-verification/resend` | 始终一个挑战 | — | **不可**（兜底图像） |
| 改绑手机/邮箱（后续入口） | 始终一个挑战 | — | **不可**（兜底图像） |
| `GET/POST /captcha`、`/captcha/verify` | 签发/校验服务 | — | — |

> 高风险入口的种类优先级：`behavior_enabled → behavior`，否则 `image`；两者都关闭时**强制 image**（fail-closed）。
> 注册与重发验证当前**没有**人机校验（`handler/router.go:126-135`），本期一并补齐。

### 4.3 单请求单挑战（方案 A）

| 方案 | 说明 | 取舍 |
|---|---|---|
| **A（采用）** | 一次登录请求最多一个挑战；风险命中时行为挑战**升级取代**图像挑战 | 语义「每次登录都要过一道人机校验，风险高时过更强的那道」；wire 与状态机最简 |
| B | 双挑战叠加 + captcha session 分步满足 | UX 最好（不必重复输入），但需引入挑战会话状态与绑定，复杂度显著上升 |
| C | 双挑战同时提交，部分满足需重做 | 已消费挑战导致用户重输图像，UX 差，不采用 |

**A 的语义边界（必须写进文案与测试）**：图像开启时「每次登录都要验证」成立——只是风险命中时验证的是行为验证码。管理台文案需明确「命中风险时改用行为验证码」。

### 4.4 决策优先级与不变量

1. 租户准入失败 → 403/503，不签发、不校验、不降级。
2. 账号已锁定 → `ACCOUNT_LOCKED`，先于任何验证码判定。
3. 验证码要求在**密码校验之前**判定并返回，不泄露凭据正确性。
4. 预凭据阶段的风险信号**不得依赖账号是否存在**；依赖账号历史的信号（新 IP/新设备）只能在密码校验通过后用于 step-up。
5. 挑战 kind 只来自服务端记录；请求体不参与类型决策。
6. 答案不下发、一次性消费（失败答案也消费）、TTL 服务端再 clamp 到 60–600。
7. 风险模块辅助信号不可用时**跳过该信号**，不得默认放行、也不得因此拒绝登录；核心失败计数仍来自 lockout（读取失败即 503）。

---

## 5. 配置契约

### 5.1 domain

```go
// AuthPolicy
CaptchaImageEnabled    bool   `json:"captcha_image_enabled"`    // 常驻门槛：开 = 每次登录都要
CaptchaBehaviorEnabled bool   `json:"captcha_behavior_enabled"` // 风险挑战：命中风险规则时追加
CaptchaBehaviorType    string `json:"captcha_behavior_type"`    // click / slide / rotate
CaptchaImageDifficulty string `json:"captcha_image_difficulty"` // low / medium / high
CaptchaTTLSeconds      int    `json:"captcha_ttl_seconds"`      // 60–600，默认 300
// 删除 CaptchaMode

// LoginPolicy
BehaviorCaptchaAfter int `json:"behavior_captcha_after"` // 行为验证码风险阈值，0–20，默认 3，0 = 关闭失败次数规则
// 删除 CaptchaAfter
```

- `DefaultTenantConfig`：`image_enabled=false`、`behavior_enabled=true`、`behavior_type=click`、`difficulty=low`、`ttl=300`、`behavior_captcha_after=3`。
  > 默认关闭图像（避免对所有租户默认增加摩擦），默认开启行为（保持现有「失败 3 次后要验证码」的行为基线）。
- `WithDefaults`：字符串枚举空值回填默认；`CaptchaTTLSeconds <= 0` 回填 300；**布尔字段不做回填**（零值 false 是有意义的「关闭」，与 `captcha_after=0` 同理），必填性由 admin wire 保证。
- `Validate`：`behavior_type ∈ {click,slide,rotate}`、`difficulty ∈ {low,medium,high}`、`ttl ∈ [60,600]`、`behavior_captcha_after ∈ [0,20]`。
- 行为类型/难度在对应开关关闭时**仍然校验**（避免存量脏值），但不生效。

### 5.2 admin wire（`configwire`）

```
auth.captcha_image_enabled      Required  boolean   // 新增
auth.captcha_behavior_enabled   Required  boolean   // 新增
auth.captcha_mode                            // 删除
auth.captcha_behavior_type      可选 text
auth.captcha_image_difficulty   可选 text
auth.captcha_ttl_seconds        可选 integer
login.behavior_captcha_after    Required  integer  // 改名
```

同步更新 `contract_test.go` 的字段覆盖清单与 `tenant_config_wire_test.go`。

### 5.3 公开配置（`public_router.go`）

```jsonc
"auth": {
  "captcha_image_enabled": false   // 新增：首屏是否内联渲染图像验证码
  // 删除 captcha_mode
},
"login": {
  // 删除 captcha_after：风控阈值不暴露给未认证端点，前端也不需要
}
```

> 公开配置只提供**首屏优化**；权威判定永远来自服务端响应。前端收到 `CAPTCHA_REQUIRED` 时必须按 `kinds` 纠正渲染。

### 5.4 数据迁移

租户策略存 `tenants.auth_policy` / `login_policy`（PG `JSONB`、MySQL `JSON`）。新增迁移 `0000NN_captcha_axes.up.sql`：

```sql
-- PostgreSQL
UPDATE tenants
SET auth_policy = (auth_policy - 'captcha_mode')
  || jsonb_build_object(
       'captcha_image_enabled',    COALESCE(auth_policy->>'captcha_mode', 'image') = 'image',
       'captcha_behavior_enabled', COALESCE(auth_policy->>'captcha_mode', 'image') = 'behavior'),
    login_policy = (login_policy - 'captcha_after')
  || jsonb_build_object(
       'behavior_captcha_after', COALESCE((login_policy->>'captcha_after')::int, 3)),
    policy_version = policy_version + 1;
```

MySQL 用 `JSON_REMOVE` + `JSON_SET` 写等价语句。**必须递增 `policy_version`**，让 auth-service 的准入缓存失效/对账（与品牌发布不同：这里改的是授权相关策略）。

映射规则：`captcha_mode=image → image=true, behavior=false`；`=behavior → image=false, behavior=true`。存量租户行为与迁移前一致。

---

## 6. HTTP 契约

### 6.1 新增错误码

| code | HTTP | 语义 | details |
|---|---|---|---|
| `CAPTCHA_REQUIRED` | 401 | 本次尝试需要人机校验，但请求未携带（或未满足）答案 | `{"kinds":["behavior"]}` |
| `CAPTCHA_INVALID` | 400 | 答案错误 / 过期 / 已重放 / 类型不符 | `{"reason":"..."}` |
| `CAPTCHA_KIND_DISABLED` | 400 | 签发了租户未启用的验证码种类 | `{"kind":"behavior"}` |

- 401 的理由：与 `NEEDS_MFA` / `EMAIL_VERIFICATION_REQUIRED` 同属「认证未完成」，调用方按 code 分支，不会误判为权限不足或服务故障。
- 登记到 `packages/go/platform/response/response.go` 常量与 `errorStatus`；`packages/sdk-js/src/error-code.ts` 的 `ERROR_CLASS` 登记 `CAPTCHA_REQUIRED: "challenge"`、`CAPTCHA_INVALID: "validation"`、`CAPTCHA_KIND_DISABLED: "validation"`；`publicTextClass` 不新增类别（由前端状态机消费，不走通用失败文案）。

### 6.2 签发端点

```
GET /api/v1/captcha?kind=image|behavior
```

- `kind` 必填；服务端校验该租户是否启用该种类，未启用返回 `CAPTCHA_KIND_DISABLED`（**不再**接受 `mode`，也不再有「客户端指定类型」语义）。
- 响应 `Challenge` 的 `mode` 字段改为 `kind`（`image` / `behavior`），`behavior` 子类型字段保留。
- 保留：答案不下发、`expires_in`、限流 scope `captcha`。

### 6.3 校验端点

`POST /api/v1/captcha/verify` 保留（独立校验/调试用），请求体删 `mode`，kind 由服务端记录决定。

### 6.4 登录 / 找回请求体

```jsonc
{
  "identifier": "...", "password": "...",
  "captcha_id": "cap_x",
  "captcha_answer": "AB12",          // image
  "captcha_points": [{"x":1,"y":2}], // behavior/click
  "captcha_x": 183, "captcha_y": 47, // behavior/slide
  "captcha_angle": 217               // behavior/rotate
  // 删除 captcha_mode
}
```

单请求单挑战（§4.3），因此不需要数组；kind 由服务端记录决定，字段只是「答案的传输形态」。

### 6.5 限流与重提

- `CAPTCHA_REQUIRED` 重提会再消耗一次 `login` 限流额度（默认 10/min/IP）。一次登录最多 2 次提交（首提 + 补挑战），默认额度足够；IP 维度失败速率规则命中时由 §8 规则处理，不靠限流兜底。
- `CAPTCHA_REQUIRED` **不计入失败计数**（不推进 lockout），避免「要求验证」本身把用户推向锁定。

---

## 7. 模块设计（deep module）

### 7.1 `captcha` 包

```go
// 存储记录：签发时固化 kind，Check 不再从配置反推
type record struct {
    Kind   Kind   `json:"kind"`
    Answer string `json:"answer"`
}

type Store interface {
    Save(ctx context.Context, id string, kind Kind, answer string, ttl time.Duration) error
    // Take 原子取回并消费；不存在返回 ("", "", nil)，存储故障返回 503。
    Take(ctx context.Context, id string) (Kind, string, error)
}

// Gate 接口保持两个操作，kind 由内部策略模块给出（受信任），仍受配置约束
func (g *Gate) Issue(ctx context.Context, adm *tenantadmission.Admission, kind Kind) (*Challenge, error)
func (g *Gate) Check(ctx context.Context, adm *tenantadmission.Admission, in Input) error
```

- `Issue`：`kind` 未在配置中启用 → `CAPTCHA_KIND_DISABLED`；否则按 kind dispatch 到内部 issuer（image / click / slide / rotate）。
- `Check`：`Take` → 拿到 kind → **二次校验该 kind 当前仍启用**（配置可能在 TTL 内变更）→ 按 kind 选校验器。请求体 `Input` 不含 kind。
- 删除 `Verify`（image 专用路径）与 `VerifyWithValue`，统一走 `Take`；`onetime.Policy` 的四态映射不变（NotFound 良性、Conflict/Unavailable 503）。
- 保留 `policyFrom` 作为 TTL/难度/启用状态的唯一读取点，TTL 再 clamp 60–600。

### 7.2 `captcha.Policy`：决策唯一 owner

```go
type Entry string // EntryLogin / EntrySSOLogin / EntryPasswordReset / EntryRegister / EntryResendVerification / EntryRebind

// Required 是「这次要不要、要哪种」的唯一实现。
func Required(entry Entry, cfg domain.TenantConfig, v loginrisk.Verdict) []Kind
```

规则（顺序即优先级）：

1. `entry` 属高风险入口 → `behavior_enabled ? [behavior] : [image]`（两者都关也返回 `[image]`）。
2. `entry` 属登录类：
   - `v.Challenge && behavior_enabled` → `[behavior]`（方案 A：升级取代图像）
   - 否则 `image_enabled` → `[image]`
   - 否则 `[]`
3. 未知 entry → `[image]`（fail-closed）。

调用方（usecase / accountrecovery）只提供 `entry` 与已准入配置，不自己解释开关。

### 7.3 `loginrisk` 包（新增）

```go
type Signal struct {
    TenantID   string
    Identifier string // 已 trim；大小写归一由调用方负责
    UserID     string // 仅密码校验通过后非空
    IP         string
    UserAgent  string
    Failures   int    // lockout 权威失败计数（本次请求已读取）
}

type Verdict struct {
    Challenge bool
    Reasons   []string // 稳定规则码，用于审计与观测
}

type Assessor interface {
    Assess(ctx context.Context, s Signal) (Verdict, error)
}
```

- `Assessor` 是唯一 seam；规则集在模块内，调用方不感知规则。
- **错误语义**：只有「核心信号不可用」才返回 error；辅助信号（Redis 计数、loginfacts）读取失败时**跳过该信号**并在 `Reasons` 记 `signal_unavailable:<name>`，不返回 error。理由：核心失败计数已由 lockout 权威读取（失败即 503），辅助信号缺失不应让全站在 Redis 抖动时无法登录，也不构成「默认放行」。
- 规则见 §8。

### 7.4 `loginfacts`（新增，P2 数据源）

- Key：`iam:loginfacts:{tenant}:{user}`；Redis ZSET（score = 时间戳，member = `ip|ua_sha256`），保留最近 **5** 条，TTL **90 天**。
- 写入：登录成功时（与 `RecordLogin` 同一处，`usecase/auth_usecase.go:277-279` 附近），失败不写。
- 读取：`Assess` 时取最近若干条，判断当前 IP / UA 摘要是否出现过。
- 隐私：只存 IP 与 UA 的 SHA-256 摘要（复用 `onetime.Digest`），不存明文 UA；不建表、不进审计视图。
- 无记录（首次登录 / 全部过期）→ **不产生**新设备信号，避免对新用户首登强制挑战。

### 7.5 usecase 改造（`Login`）

```
1. 准入 adm
2. resolveUser → lockKey（userID 优先，否则 identifier）
3. lockout.Check → status；Locked → ACCOUNT_LOCKED
4. loginrisk.Assess(预凭据信号) → v1
5. captcha.Policy.Required(EntryLogin, cfg, v1) → kinds
6. kinds 非空：
   - 未携带答案 → CAPTCHA_REQUIRED{kinds}
   - Gate.Check 失败 → CAPTCHA_INVALID
7. 密码 / 账号状态校验（失败记账，错误统一）
8. 条款校验
9. 密码通过后 step-up：
   loginrisk.Assess(含 UserID 的信号) → v2
   v2.Challenge && behavior_enabled → CAPTCHA_REQUIRED{kinds:["behavior"]}
   （此时不交付任何凭据；lockout 不清零；不写 loginfacts）
10. completion.Finish / MFA 判定（保持现状）
11. lockout.Clear + loginfacts 写入
```

- step-up 位于密码通过之后、`completion.Finish` 之前：避免与 MFA 挑战、邮箱验证前置互相干扰。
- step-up 返回 `CAPTCHA_REQUIRED` 时的安全性：调用方已持有正确密码，不构成新的信息泄露；失败路径（密码错）不会返回该码。

### 7.6 handler 薄适配

- `captcha_router.go`：`generate` 读 `kind` query 并校验非空；`verify` 删 `mode` 字段。
- `loginflow.go` / `router.go`：删 `CaptchaMode` 字段；`captcha.Input` 不变。
- `accountrecovery`：`checkCaptcha` 前插入 `Policy.Required(EntryPasswordReset, ...)`，未携带答案时返回 `CAPTCHA_REQUIRED`（当前是直接校验 → 缺答案时返回 `CAPTCHA_INVALID`，前端无法区分「该弹」与「答错」）。
- 注册 / 重发验证：新增验证码要求（同一 Policy，Entry 不同）。
- 公开配置投影按 §5.3 更新。

### 7.7 装配

`authapp/build.go` 注入 `loginrisk.New(...)`（Redis 计数 + loginfacts）与 `captcha.NewGate(store)`；构造期校验必需依赖，缺失即 panic（沿用现有 fail-closed 装配风格）。

---

## 8. 风险评估设计（P2）

### 8.1 信号与规则

| 规则码 | 信号来源 | 条件（默认） | 阶段 | 账号相关 |
|---|---|---|---|---|
| `failed_attempts` | lockout `Status.Failures` | `>= login.behavior_captcha_after`（且 > 0） | 预凭据 | 否（按 userID 或 identifier 计数，两条路径一致） |
| `ip_failure_rate` | Redis 计数 `iam:risk:ipfail:{ip}`（15 min 窗口） | `>= 10` | 预凭据 | 否 |
| `identifier_spray` | Redis HyperLogLog / SET `iam:risk:ipspray:{ip}`（15 min） | 同 IP 不同 identifier 数 `>= 5` | 预凭据 | 否 |
| `new_ip_and_device` | loginfacts 最近 5 条成功登录 | 当前 IP **且** UA 摘要都未出现过 | 凭据后 | 是 |

- 命中任一规则 → `Verdict.Challenge = true`，`Reasons` 记录全部命中规则码（可解释、可观测）。
- 阈值先作为模块内常量（`ip_failure_rate=10`、`identifier_spray=5`），不开放配置——用户对这些参数无感，开放只会造成误配。`failed_attempts` 沿用已有租户配置。
- 计数写入时机：登录失败（与 `recordFailure` 同处）累加 `ipfail` 与 `ipspray`；成功登录不清零（窗口自然过期），避免攻击者用一次成功登录洗白计数。
- `new_ip_and_device` 采用**组合条件**（IP 与设备同时新），单独新 IP 不触发——移动网络 IP 漂移会导致过度挑战。首期不做 GeoIP 异地判定（需外部库，留 P3 adapter）。

### 8.2 账号存在性安全

- 预凭据规则只使用与「账号是否存在」无关的信号；`failed_attempts` 对存在与不存在的标识表现一致（lockout 已有 identifier 回退）。
- 依赖账号历史的 `new_ip_and_device` 只在密码校验通过后评估（§7.5 第 9 步），失败路径不暴露差异。
- 审计只记录规则码，不记录明文标识与 UA。

### 8.3 观测

- 登录审计 `details` 增加 `captcha: {required: [...], outcome: "required|invalid|passed", reasons: [...]}`（不含答案、不含明文标识）。
- 后续可基于 `reasons` 分布调阈值；本期不建看板。

---

## 9. 前端设计

### 9.1 sdk-js

- `types.ts`：`CaptchaMode` → `CaptchaKind = "image" | "behavior"`；`CaptchaAnswer.mode` → `kind`；`CaptchaChallenge.mode` → `kind`；`PublicTenantConfig.auth` 用 `captcha_image_enabled` 取代 `captcha_mode`，删除 `login.captcha_after`。
- `client.ts`：`getCaptcha(kind)`；`login` / `ssoLogin` / `forgotPassword` 请求体删除 `captcha_mode`。
- `error-code.ts`：登记三个新 code 的语义类别。

### 9.2 sdk-react

- `ports.ts`：`CaptchaRef` 删 `mode`（kind 由服务端记录决定）；`AuthResult` 新增 `{ status: "captcha-required"; kinds: CaptchaKind[] }`。
- `sdk-operations.ts`：**修复 D1** —— `captchaOf` 补 `points` 映射，并加单测锁定「答案字段一个都不能丢」。
- `auth-transaction.ts`：`submit` 的 catch 分支：`CAPTCHA_REQUIRED` → 读 `details.kinds` → 返回 `captcha-required`（**不写** `state.error`，不落失败文案）；`CAPTCHA_INVALID` → `failed`（走安全文案）。
- `auth-failure.ts`：`CAPTCHA_INVALID` 落意图通用文案（不暴露服务端原文）。

### 9.3 pages-web

- `Login.tsx` / `ForgotPassword.tsx`：
  - 删除「`mode === behavior` 就先弹窗」的预判逻辑。
  - 首屏：`config.auth.captcha_image_enabled` 为真 → 内联渲染图像验证码（现状组件）。
  - 提交后：`result.status === "captcha-required"` → 按 `kinds` 处理：`behavior` → 打开 `CaptchaModal`；`image` → 强制刷新/显示图像验证码并提示重输。
  - `result.status === "failed"` → 清空答案 + `refreshKey+1`（保持现状）。
  - 弹窗确认后自动重提（保持现状）。
- `Captcha.tsx`：按 `challenge.kind` 分派（image / behavior+子类型）；`CaptchaModal` 只承载 behavior。
- `ForgotPassword` / 注册 / 重发验证：统一走「服务端要求即弹」逻辑，不再各自判断。
- i18n：新增 `captcha.requiredImage` / `captcha.requiredBehavior` 等文案（不暴露实现细节）。

### 9.4 无障碍与交互

沿用现有弹窗能力（焦点陷阱、Esc 关闭、遮罩点击关闭、键盘兜底输入）。图像验证码刷新按钮保持。

---

## 10. console-web 设计

配置组拆成两块（`policies-page.tsx`）：

```
登录保护
├─ 图像验证码（每次登录）
│   [开关] 开启后每次登录都需要输入
│   难度 [低/中/高]（仅开启时显示）
├─ 行为验证码（风险触发）
│   [开关] 命中风险时追加验证
│   类型 [点选/滑动/旋转]（仅开启时显示）
│   触发阈值 [3] 次失败后（0 关闭失败次数规则）
│   提示：命中风险时改用行为验证码
└─ 有效期 [300] 秒（两种共用）
```

- `tenant-config.ts` / `tenant-policy.ts`：字段增删、默认值、枚举白名单、TTL 区间校验、wire round-trip；`captcha_after` → `behavior_captcha_after`。
- 文案口径（遵循既有约定）：说清作用对象与范围，不出现「策略版本 / outbox / 写入后端 / 内部端点」等实现术语；不支持的能力直接写「不支持」+ 用户能理解的原因。
- 高风险入口不可关闭这一事实需要在页面上可见（例如一句说明「找回密码、注册等入口始终需要人机验证」），避免管理员误以为关掉两个开关就完全没有验证码。

---

## 11. 安全不变量（写进测试）

| # | 不变量 |
|---|---|
| INV-1 | `Issue` / `Check` 的 kind 与启用状态只来自服务端记录与已准入配置；请求体/查询参数不参与类型决策 |
| INV-2 | 禁止跨类型降级：图像答案不能通过行为挑战，反之亦然 |
| INV-3 | 挑战一次性消费，失败答案同样消费；重放必失败 |
| INV-4 | 答案不下发（slide 目标 X、rotate 目标角度、click 目标点只在服务端） |
| INV-5 | TTL 服务端 clamp 到 60–600，配置异常回落 `DefaultTTL` |
| INV-6 | 准入失败 → 403/503，不签发、不校验、不降级 |
| INV-7 | 验证码要求在密码校验之前判定；`CAPTCHA_REQUIRED` 对存在与不存在的标识表现一致 |
| INV-8 | 依赖账号历史的风险信号只在密码通过后使用；密码错误路径不返回 `CAPTCHA_REQUIRED` |
| INV-9 | 存储/风险核心信号故障 → 503；辅助信号故障 → 跳过该信号且不默认放行 |
| INV-10 | `CAPTCHA_REQUIRED` 不推进失败计数、不解锁、不写 loginfacts |
| INV-11 | 高风险入口在两种验证码都关闭时仍强制图像验证码 |
| INV-12 | kind 在 TTL 内被配置关闭后，已签发的该 kind 挑战校验必须失败 |

---

## 12. 测试计划

### Go

- `packages/go/domain/tenant_config_test.go`：新字段默认值、布尔不回填、枚举/区间校验、旧字段消失。
- `apps/admin-apiserver/internal/configwire/contract_test.go` + `tenant_config_wire_test.go`：必填集合与漂移覆盖。
- `apps/auth-service/internal/captcha/`：
  - kind 固化与分派；未启用 kind 签发拒绝；INV-2 / INV-3 / INV-4 / INV-5 / INV-12；
  - `Policy.Required` 的入口矩阵全表（含高风险入口兜底）。
- `apps/auth-service/internal/loginrisk/`（新）：每条规则的正反例、辅助信号不可用时跳过、核心信号错误上抛、`Reasons` 稳定性。
- `apps/auth-service/internal/usecase/auth_usecase_test.go`：判定顺序（锁定 > 验证码 > 密码）、`CAPTCHA_REQUIRED` 不计失败、step-up 位置、密码错误路径不返回 `CAPTCHA_REQUIRED`。
- `apps/auth-service/internal/handler/`：`CAPTCHA_REQUIRED` / `CAPTCHA_INVALID` 的 code 与 HTTP 映射；找回密码缺答案时返回 `CAPTCHA_REQUIRED`（而非 `CAPTCHA_INVALID`）；公开配置投影。
- 回归：`sso_captcha_regression_test.go`（阈值死锁）、`dual_mode_test.go`、`gate_test.go`、`captcha_mode_authority_test.go`（按新语义改写）。

### SDK

- `packages/sdk-js/src/captcha-wire.test.ts`：`getCaptcha(kind)`、请求体无 `captcha_mode`、错误码分类。
- `packages/sdk-react/src/sdk-operations.test.ts`：**points 不丢**（D1 回归）、`captcha-required` 结果投影。
- `packages/sdk-react/src/auth-transaction.test.ts`：`CAPTCHA_REQUIRED` 不落 `state.error`。

### pages-web

- 图像常驻：首屏内联渲染 + 提交携带答案。
- 行为按需：首屏不弹；服务端返回 `CAPTCHA_REQUIRED` 才弹；确认后自动重提。
- 图像被要求但未渲染（配置变更）→ 收到 `CAPTCHA_REQUIRED{kinds:["image"]}` 时补渲染。
- 两种都关闭 → 登录无验证码。
- 失败后换一张；关闭弹窗后再次提交可重弹（保持现状）。

### console-web

- 两组开关与条件字段、保存回显、wire round-trip、TTL/阈值区间、e2e 文案。

---

## 13. 落地顺序

> 后端必须先落，否则 console 保存的新字段会被 `encoding/json` 丢弃（与归档设计一致）。

1. **PR1 · 契约与迁移**：domain 字段 + 默认/校验；configwire 契约 + 漂移测试；公开配置投影；DB 迁移（含 `policy_version` 递增）。
2. **PR2 · captcha 模块**：kind 固化、`Store.Take`、`Gate.Issue(kind)`、`Policy.Required`、三个新错误码；四种 issuer 不动。
3. **PR3 · loginrisk + loginfacts**：规则集、Redis 计数、step-up 接入 usecase；找回/注册/重发入口接入 Policy。
4. **PR4 · SDK**：sdk-js 类型与 wire、sdk-react 状态机与 `points` 修复。
5. **PR5 · pages-web**：响应驱动编排、弹窗与内联分工、i18n、e2e。
6. **PR6 · console-web**：两组配置、文案、单测与 e2e。

PR1–PR3 合并后后端链路自洽（此时前端仍是旧逻辑，但会因 `CAPTCHA_REQUIRED` 收到 `failed` 通用文案——**因此 PR4/PR5 需紧随其后，避免中间态用户体验劣化**；如需分批发布，先在服务端保留一版兼容开关）。

---

## 14. 兼容与迁移风险

| 风险 | 缓解 |
|---|---|
| 存量租户配置含 `captcha_mode` | 迁移脚本按 §5.4 映射；`WithDefaults` 不再读取旧字段，迁移必须先于代码上线 |
| 迁移未跑而代码已上线 | 读路径对缺字段的容忍：`captcha_image_enabled` 缺省 false、`behavior_enabled` 缺省 true（与默认一致），但**必须**有告警/测试覆盖；上线顺序写入发布清单 |
| 前端旧版本遇新错误码 | 旧前端把 `CAPTCHA_REQUIRED` 当通用失败 → 用户看到「登录失败」。要求前后端同批发布，或先发前端兼容（识别新 code 并按旧行为弹窗） |
| 行为验证码接管图像（方案 A）造成理解偏差 | 管理台文案与登录页提示明确说明；测试锁定 |
| 新 IP + 新设备规则过度挑战 | 组合条件 + 无历史不触发 + `reasons` 观测；阈值先常量，调参后再考虑开放 |
| 限流额度被重提消耗 | 单请求单挑战（§4.3）把重提次数压到最多 2 次；必要时为 `captcha` scope 单独放宽 |

---

## 15. 开放问题

1. 注册 / 重发验证当前无人机校验，本期补齐后是否需要与「条款同意」「邮箱验证」的前端流程一起调整？（建议：仅在提交前要求验证码，不改其余流程）
2. `new_ip_and_device` 是否需要租户级开关？（建议首期不做，命中只增加一次行为挑战；观测后再定）
3. 是否需要在管理台展示「最近登录设备/IP」列表（loginfacts 已有数据）？建议远期，不在本期。
