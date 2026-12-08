# 验证码行为类型与参数设计（click / slide / rotate）

> **归档（2026-12-08）**：已按本文落地（click / slide / rotate、图片难度、统一有效期）；现状以代码为准。本文只保留当时的设计依据与验收清单。
> 日期：2026-12-08
> 范围：租户可配「验证码模式 + 行为类型 + 图形难度 + 有效期」；行为验证码支持点选 / 滑动拼图 / 旋转三种
> 非目标：不改公开 config 契约、不做行为验证码难度、不做多点有序点选、不引入外部图片/字体资源
> 关联：[ARCHITECTURE](../../ARCHITECTURE.md)、[归档设计稿索引](README.md)

---

## 1. 结论先行

1. `captcha_mode` 保持 `image | behavior` 不变；在 `behavior` 下新增子类型 `captcha_behavior_type: click | slide | rotate`。
2. 图形验证码新增 `captcha_image_difficulty: low | medium | high`，映射到「字符数 + 噪点 + 干扰线」；**不**开放字符数原始字段。
3. 两种模式共用一个 `captcha_ttl_seconds`（60–600，默认 300）。
4. **行为验证码不开放难度**：其底层可调项主要是容差，用户无感，属于模块内部实现参数。
5. `captcha.Gate` 的接口保持两个方法不变（`Issue` / `Check`），新参数从已准入的 `adm.Config()` 读取；行为类型是内部 dispatch 的 seam，不是调用方参数。
6. 挑战/答案契约扩展：
   - `Challenge` 增加 `behavior`、`width`、`height`、`tile_y`；
   - `Answer` 增加 `angle`（rotate 用）；slide 复用 `x`/`y`。
7. 行为类型与验证码模式都只从权威配置读取，请求体里的类型不参与决策，禁止跨类型降级。

---

## 2. 现状盘点（带坐标）

| 事实 | 坐标 |
|---|---|
| 模式枚举只有 `image` / `behavior` | `packages/go/domain/tenant_config.go:19, 359-361` |
| 图片验证码固定 120×40、4 字符、无噪点、无干扰线 | `apps/auth-service/internal/captcha/image_generator.go:24-32` |
| 行为验证码只有 click，builder 固定 `RangeLen{1,2}` | `apps/auth-service/internal/captcha/behavior_generator.go:37-50` |
| click 校验只取第一个目标点，容差固定 15px | `apps/auth-service/internal/captcha/behavior_generator.go:145-158` |
| 挑战有效期固定 `DefaultTTL = 5m` | `apps/auth-service/internal/captcha/captcha.go:16` |
| `Gate` 在构造期把两个 issuer 固定下来 | `apps/auth-service/internal/captcha/gate.go:31-40` |
| 答案结构只有 `Text / X / Y` | `apps/auth-service/internal/captcha/challenge.go:37-41` |
| 挑战结构只有 `Data / Image / Thumb / Prompt` | `apps/auth-service/internal/captcha/challenge.go:24-32` |
| 登录请求体透传 `captcha_x / captcha_y` | `apps/auth-service/internal/handler/loginflow.go:56-67`、`handler/router.go:314-321` |
| 校验入口透传 `x / y` | `apps/auth-service/internal/handler/captcha_router.go:100-119` |
| 领域输入 `LoginInput` 只有 `CaptchaX / CaptchaY` | `apps/auth-service/internal/usecase/auth_usecase.go:127-137` |
| SDK wire 只映射 `captcha_answer / captcha_x / captcha_y` | `packages/sdk-js/src/client.ts:131-192` |
| 前端答案只有 `text / x / y` | `packages/pages-web/src/components/Captcha.tsx:6-12` |
| go-captcha v2.0.5 已含 `click` / `slide` / `rotate` | `apps/auth-service/go.mod:22`、模块目录 |

---

## 3. 参数与语义

### 3.1 新增配置字段

| wire 字段 | 位置 | 类型 | 默认 | 取值/范围 | 说明 |
|---|---|---|---|---|---|
| `captcha_mode` | `auth` | string | `image` | `image` / `behavior` | 已有，不变 |
| `captcha_behavior_type` | `auth` | string | `click` | `click` / `slide` / `rotate` | 仅 `captcha_mode=behavior` 时生效 |
| `captcha_image_difficulty` | `auth` | string | `low` | `low` / `medium` / `high` | 仅 `captcha_mode=image` 时生效 |
| `captcha_ttl_seconds` | `auth` | int | `300` | `60–600` | 两种模式共用 |

### 3.2 图形难度映射（模块内部）

| 难度 | 字符数 | 噪点 | 干扰线 |
|---|---|---|---|
| `low` | 4 | 0 | 0 |
| `medium` | 5 | 2 | 0 |
| `high` | 6 | 4 | 1 |

> 映射只存在于 `captcha` 包内，domain 只校验枚举。用户看到的是「低/中/高」，看不到 `noiseCount` / `showLine`。

### 3.3 行为类型语义

| 类型 | 挑战下发 | 用户提交 | 服务端校验 |
|---|---|---|---|
| `click` | `image` | `x, y` | 目标点容差校验（现有） |
| `slide` | `image` + `thumb` + `tile_y` | `x, y`（`y` 为固定拼图行） | `slide.Validate(userX, userY, block.X, block.Y, padding)` |
| `rotate` | `image` + `thumb` | `angle` | `rotate.Validate(userAngle, block.Angle, padding)` |

约定：
- 角度为**顺时针 0–359 度**，前端提交「用户旋转了多少度」；服务端存的是目标角度 `dAngle`，校验 `userAngle + dAngle ≈ 360`。
- slide 的 `x` 是拼图块最终左边缘在图片坐标系中的位置；`y` 固定为 `tile_y`。
- click 仍只校验第一个目标点（本期不做多点）。

---

## 4. Wire 契约

### 4.1 配置 JSON

```json
{
  "auth": {
    "captcha_mode": "behavior",
    "captcha_behavior_type": "slide",
    "captcha_image_difficulty": "low",
    "captcha_ttl_seconds": 300
  }
}
```

### 4.2 挑战响应

`GET /api/v1/captcha`

```jsonc
// image
{
  "id": "cap_xxx",
  "mode": "image",
  "data": "data:image/png;base64,...",
  "expires_in": 300
}

// behavior / click
{
  "id": "cap_xxx",
  "mode": "behavior",
  "behavior": "click",
  "image": "data:image/jpeg;base64,...",
  "thumb": "data:image/png;base64,...",
  "width": 300,
  "height": 160,
  "prompt": "请点击图片中的目标",
  "expires_in": 300
}

// behavior / slide
{
  "id": "cap_xxx",
  "mode": "behavior",
  "behavior": "slide",
  "image": "data:image/jpeg;base64,...",
  "thumb": "data:image/png;base64,...",
  "tile_y": 47,
  "width": 300,
  "height": 160,
  "prompt": "拖动滑块完成拼图",
  "expires_in": 300
}

// behavior / rotate
{
  "id": "cap_xxx",
  "mode": "behavior",
  "behavior": "rotate",
  "image": "data:image/png;base64,...",
  "thumb": "data:image/png;base64,...",
  "width": 220,
  "height": 220,
  "prompt": "旋转图片至正确方向",
  "expires_in": 300
}
```

### 4.3 答案提交

| 端点 | 字段 |
|---|---|
| `POST /api/v1/captcha/verify` | `{ id, mode?, text?, x?, y?, angle? }` |
| `POST /api/v1/auth/login` / `sso/login` | `captcha_id`、`captcha_mode?`、`captcha_answer?`、`captcha_x?`、`captcha_y?`、`captcha_angle?` |
| `POST /api/v1/auth/forgot-password` | 同上 |

```jsonc
// slide
{ "id": "cap_xxx", "mode": "behavior", "x": 183, "y": 47 }

// rotate
{ "id": "cap_xxx", "mode": "behavior", "angle": 217 }
```

---

## 5. 模块设计（codebase-design）

### 5.1 接口不扩张

```go
// 保持不变
func (g *Gate) Issue(ctx context.Context, adm *tenantadmission.Admission) (*Challenge, error)
func (g *Gate) Check(ctx context.Context, adm *tenantadmission.Admission, in Input) error
```

- 新参数从 `adm.Config()` 读，调用方（handler / usecase / router）零改动。
- 行为类型是 `Gate` 内部的 dispatch seam；`clickIssuer` / `slideIssuer` / `rotateIssuer` 都是未导出 adapter。
- 测试继续穿过 `Gate`，不测库内部结构。

### 5.2 内部策略

```go
// captcha 包内部，不导出
type issuePolicy struct {
    mode     Mode
    behavior BehaviorType
    ttl      time.Duration
    image    imageDifficulty
}

func policyFrom(adm *tenantadmission.Admission) issuePolicy {
    auth := adm.Config().Auth
    ttl := time.Duration(auth.CaptchaTTLSeconds) * time.Second
    if ttl < 60*time.Second || ttl > 600*time.Second {
        ttl = DefaultTTL
    }
    return issuePolicy{
        mode:     ParseMode(auth.CaptchaMode),
        behavior: ParseBehaviorType(auth.CaptchaBehaviorType),
        ttl:      ttl,
        image:    imageDifficultyFor(auth.CaptchaImageDifficulty),
    }
}
```

### 5.3 生成器构造方式

`NewGate(store)` 签名不变。Gate 持有共享的生成资源（背景图、图形、字体），每次 `Issue` 按 `issuePolicy` 构造 driver/builder：

```go
func (g *Gate) Issue(ctx, adm) (*Challenge, error) {
    p := policyFrom(adm)
    switch p.mode {
    case ModeImage:
        return g.image.issue(ctx, p)
    }
    switch p.behavior {
    case BehaviorSlide:
        return g.slide.issue(ctx, p)
    case BehaviorRotate:
        return g.rotate.issue(ctx, p)
    default:
        return g.click.issue(ctx, p)
    }
}
```

`Check` 同样先读 `policyFrom(adm)`，再按权威类型解码已存答案：

```go
func (g *Gate) Check(ctx, adm, in) error {
    p := policyFrom(adm)
    if p.mode == ModeImage {
        ok, err := g.store.Verify(ctx, in.ID, in.Text)
        // ...
    }
    raw, err := g.store.VerifyWithValue(ctx, in.ID)
    // ...
    switch p.behavior {
    case BehaviorSlide:  return verifySlide(raw, in)
    case BehaviorRotate: return verifyRotate(raw, in)
    default:             return verifyClick(raw, in)
    }
}
```

### 5.4 难度映射

```go
type imageDifficulty struct{ length, noise, line int }

func imageDifficultyFor(v string) imageDifficulty {
    switch v {
    case "high":   return imageDifficulty{6, 4, 1}
    case "medium": return imageDifficulty{5, 2, 0}
    default:       return imageDifficulty{4, 0, 0}
    }
}
```

### 5.5 存储答案格式

| 类型 | 存入 Store 的字符串 |
|---|---|
| image | 明文答案（现有） |
| click | `{"points":[{"x":..,"y":..,"w":..,"h":..}]}`（现有） |
| slide | `{"x":..,"y":..,"width":..,"height":..}` |
| rotate | `{"angle":..}` |

---

## 6. 后端实现

### 6.1 domain

文件：`packages/go/domain/tenant_config.go`

在 `AuthPolicy` 增加：

```go
CaptchaBehaviorType    string `json:"captcha_behavior_type"`
CaptchaImageDifficulty string `json:"captcha_image_difficulty"`
CaptchaTTLSeconds      int    `json:"captcha_ttl_seconds"`
```

- `DefaultTenantConfig`：`click` / `low` / `300`。
- `WithDefaults`：空字符串回填默认；`CaptchaTTLSeconds <= 0` 回填 300。
- `Validate`：
  - `captcha_behavior_type` ∈ `{click, slide, rotate}`；
  - `captcha_image_difficulty` ∈ `{low, medium, high}`；
  - `captcha_ttl_seconds` ∈ `[60, 600]`。

> 注意：`WithDefaults` 必须在 `Validate` 之前执行（现有 `ParseTenantConfig` 已保证）。

### 6.2 captcha 包

| 文件 | 改动 |
|---|---|
| `challenge.go` | 新增 `BehaviorType` 常量与 `ParseBehaviorType`；`Challenge` 增加 `Behavior`、`Width`、`Height`、`TileY`；`Input` 增加 `Angle` |
| `gate.go` | 引入 `policyFrom`；`Issue`/`Check` 按模式与行为类型 dispatch；`authoritativeMode` 扩展为读整份策略 |
| `image_generator.go` | `issue` 接收 `issuePolicy`；用 `imageDifficulty` 构造 driver；TTL 用 `p.ttl` |
| `behavior_generator.go` | 拆成 `clickIssuer`（现有逻辑）；资源生成保留；`issue` 接收 `issuePolicy` |
| `slide_generator.go`（新） | `slideIssuer`；生成背景 + `slide.GraphImage`；答案存 `{x,y,width,height}` |
| `rotate_generator.go`（新） | `rotateIssuer`；生成有方向感的背景；答案存 `{angle}` |
| `verify.go`（新，或放各 generator） | `verifyClick` / `verifySlide` / `verifyRotate` |

#### slide 生成器要点

```go
builder := slide.NewBuilder()
builder.SetResources(
    slide.WithBackgrounds([]image.Image{generatedSlideBackground()}),
    slide.WithGraphImages([]*slide.GraphImage{generatedSlideGraph()}),
)
data, err := builder.Make().Generate()
block := data.GetData()
master, _ := data.GetMasterImage().ToBase64Data()
tile, _ := data.GetTileImage().ToBase64Data()
// 存 {x:block.X, y:block.Y, width:block.Width, height:block.Height}
```

- `slide.GraphImage` 需要 `OverlayImage / ShadowImage / MaskImage` 三张图。为保持「不打包外部资源」，用代码画一个圆角方块：
  - overlay：彩色、带 alpha 的图形；
  - shadow：黑色半透明、略偏移；
  - mask：白色图形 + 透明背景（alpha 掩码）。
- `slide` basic 模式会自动固定水平拖动（dead zone left、关闭垂直随机）。
- 建议画布 `300×160`，与 click 保持一致，减少登录页布局变化。

#### rotate 生成器要点

```go
builder := rotate.NewBuilder(rotate.WithImageSquareSize(220))
builder.SetResources(rotate.WithImages([]image.Image{generatedRotateBackground()}))
data, err := builder.Make().Generate()
block := data.GetData()
master, _ := data.GetMasterImage().ToBase64Data()
thumb, _ := data.GetThumbImage().ToBase64Data()
// 存 {angle: block.Angle}
```

- `generatedRotateBackground()` 必须**有明确方向**（箭头 / 钟面 / 不对称图案），纯渐变不可用。
- 画布 `220×220`（库默认），前端按 `width/height` 渲染。

#### 校验

```go
func verifySlide(raw string, in Input) (bool, error) {
    var a slideAnswer
    if err := json.Unmarshal([]byte(raw), &a); err != nil { return false, err }
    return slide.Validate(in.X, in.Y, a.X, a.Y, slidePadding), nil
}

func verifyRotate(raw string, in Input) (bool, error) {
    var a rotateAnswer
    if err := json.Unmarshal([]byte(raw), &a); err != nil { return false, err }
    return rotate.Validate(in.Angle, a.Angle, rotatePadding), nil
}
```

- `slidePadding` 建议 10–15px；`rotatePadding` 建议 8–12 度。先作为模块内常量，不开放配置。

### 6.3 handler / usecase

| 文件 | 改动 |
|---|---|
| `handler/captcha_router.go` | verify 请求体加 `Angle int \`json:"angle,omitempty"\``；传给 `captcha.Input` |
| `handler/loginflow.go` | `passwordLoginInput` 加 `CaptchaAngle int \`json:"captcha_angle,omitempty"\``；传给 `usecase.LoginInput` |
| `handler/router.go` | forgotPassword 请求体加 `CaptchaAngle`；传给 `captcha.Input` |
| `usecase/auth_usecase.go` | `LoginInput` 加 `CaptchaAngle`；`captcha.Input` 透传 |

> `accountrecovery.ResetRequest.Captcha` 是 `captcha.Input`，扩展 `Input` 后自动获得 `Angle`，无需改签名。

### 6.4 公开配置

`handler/public_router.go` 的 `auth` 投影**本期不改**。行为类型由挑战携带，客户端不需要提前知道。

---

## 7. 前端实现

### 7.1 SDK

| 文件 | 改动 |
|---|---|
| `packages/sdk-js/src/types.ts` | 新增 `CaptchaBehaviorType`；`CaptchaAnswer` 加 `angle?`；`CaptchaChallenge` 加 `behavior?`、`width?`、`height?`、`tile_y?` |
| `packages/sdk-js/src/client.ts` | `login` / `ssoLogin` / `forgotPassword` 的 body 加 `captcha_angle: input.captcha?.angle` |
| `packages/sdk-js/src/index.ts` | 导出新类型 |
| `packages/sdk-react/src/ports.ts` | `CaptchaRef` 加 `angle?: number` |
| `packages/sdk-react/src/sdk-operations.ts` | `captchaOf` 加 `...(captcha.angle === undefined ? {} : { angle: captcha.angle })` |

### 7.2 pages-web

文件：`apps/pages-web/src/components/Captcha.tsx`

- `CaptchaAnswer` 加 `angle?: number`。
- 渲染分支从 `mode` 扩展为 `challenge.mode` + `challenge.behavior`：
  - `mode === "image"`：现有字符图片。
  - `mode === "behavior"`：
    - `behavior === "click"`（缺省也按 click）：现有逻辑；
    - `behavior === "slide"`：新增 `SlideCaptcha`；
    - `behavior === "rotate"`：新增 `RotateCaptcha`。
- 坐标映射不再用固定 `300×160`，改用 `challenge.width/height`。
- 键盘兜底：
  - click：现有 x/y 输入；
  - slide：x 数字输入（y 固定为 `tile_y`）；
  - rotate：角度数字输入。

建议新增两个文件，保持 `Captcha.tsx` 可读：

- `apps/pages-web/src/components/SlideCaptcha.tsx`
- `apps/pages-web/src/components/RotateCaptcha.tsx`

#### SlideCaptcha

```tsx
// 主图作为背景；thumb 绝对定位在 (x, tile_y)
// pointerdown / pointermove / pointerup 拖动；clamp 到 [0, width - tileW]
// 提交 { id, mode: "behavior", x: Math.round(x), y: challenge.tile_y }
```

#### RotateCaptcha

```tsx
// 主图 + thumb 叠加；thumb 用 CSS transform: rotate(angle deg)
// 先做 range slider（0–360），后续再升级拖拽转盘
// 提交 { id, mode: "behavior", angle }
```

#### i18n

`apps/pages-web/src/i18n/messages.ts` 新增（中英各一份）：

```
captcha.slidePrompt / captcha.rotatePrompt
captcha.slideHint / captcha.rotateHint
captcha.angleLabel
```

---

## 8. console-web 实现

### 8.1 视图模型

`apps/console-web/src/tenant-config.ts`：

```ts
export type CaptchaBehaviorType = "click" | "slide" | "rotate";
export type CaptchaImageDifficulty = "low" | "medium" | "high";

export interface TenantAuthConfig {
  captcha_mode: CaptchaMode;
  captcha_behavior_type?: CaptchaBehaviorType;
  captcha_image_difficulty?: CaptchaImageDifficulty;
  captcha_ttl_seconds?: number;
  // ...
}

export interface AuthPolicyDraft {
  captchaMode: CaptchaMode;
  captchaBehaviorType: CaptchaBehaviorType;
  captchaImageDifficulty: CaptchaImageDifficulty;
  captchaTtlSeconds: number;
  // ...
}
```

### 8.2 模块映射

`apps/console-web/src/tenant-policy.ts`：

- 新增选项数组：

```ts
export const CAPTCHA_BEHAVIOR_OPTIONS = [
  { value: "click",  labelKey: "policies.captchaBehaviorClick" },
  { value: "slide",  labelKey: "policies.captchaBehaviorSlide" },
  { value: "rotate", labelKey: "policies.captchaBehaviorRotate" },
] as const;

export const CAPTCHA_DIFFICULTY_OPTIONS = [
  { value: "low",    labelKey: "policies.captchaDifficultyLow" },
  { value: "medium", labelKey: "policies.captchaDifficultyMedium" },
  { value: "high",   labelKey: "policies.captchaDifficultyHigh" },
] as const;
```

- `DEFAULTS` 增加 `captchaBehaviorType: "click"`、`captchaImageDifficulty: "low"`、`captchaTtlSeconds: 300`。
- `POLICY_RANGES` 增加 `captchaTtlSeconds: [60, 600]`。
- `draftOf`：未知枚举归一为默认，TTL 用 `intOr`。
- `withDraft`：写回三个新字段。
- `validate`：枚举白名单 + TTL 区间。

### 8.3 页面

`apps/console-web/src/pages/policies-page.tsx`：

把现有「验证码与 MFA」组拆成「验证码」和「MFA」两组：

```
登录保护
├─ 验证码
│   验证码模式      [字符图片 / 点选行为]
│   触发阈值        [3] 次失败后要求
│   有效期          [300] 秒
│   ┌ 字符图片（仅 image）────────────┐
│   │ 难度        [低 / 中 / 高]      │
│   └─────────────────────────────────┘
│   ┌ 点选行为（仅 behavior）─────────┐
│   │ 行为类型    [点选 / 滑动 / 旋转] │
│   └─────────────────────────────────┘
└─ MFA
    [ ] 强制 MFA   [ ] 要求邮箱已验证
    允许因子  [x] TOTP  [x] WebAuthn
```

交互约定：

- 条件渲染：`captchaMode === "image"` 只显示难度；`behavior` 只显示行为类型。
- 切换模式不清空另一组值（draft 始终保留，随 wire 回传）。
- 每个字段带一句 hint，说明「下次签发挑战时生效」。
- 沿用 `form-grid` / `policy-group` / `label + span + input|select`。

### 8.4 i18n

`apps/console-web/src/i18n/messages.ts` 新增（中英各一份）：

```
policies.captchaBehaviorType
policies.captchaBehaviorClick / Slide / Rotate
policies.captchaImageDifficulty
policies.captchaDifficultyLow / Medium / High
policies.captchaTtl / policies.captchaTtlHint
policies.error.captchaBehaviorUnsupported
policies.error.captchaDifficultyUnsupported
policies.error.captchaTtlRange
```

同时把 `policies.loginProtectionHint` 更新为描述新参数。

---

## 9. 校验、默认值与兼容

| 字段 | 默认 | 校验 | 兼容策略 |
|---|---|---|---|
| `captcha_behavior_type` | `click` | 枚举 | 旧租户缺字段 → click，行为与现状一致 |
| `captcha_image_difficulty` | `low` | 枚举 | 旧租户缺字段 → low（4 字符、无噪点） |
| `captcha_ttl_seconds` | `300` | 60–600 | 旧租户缺字段 → 300 |

- 旧客户端收到无 `behavior` 的挑战 → 按 `click` 渲染。
- 旧答案无 `angle` → rotate 校验失败（预期）。
- 公开 config 不变，`captcha_mode` 语义不变。

---

## 10. 安全不变量（必须写进测试）

1. **权威类型**：`Issue` 与 `Check` 都只从 `adm.Config()` 读取 mode 与 behavior type；请求体/挑战里的类型不参与决策。
2. **禁止降级**：租户配 slide/rotate 时，提交 click 的 `x/y` 或 image 的 `text` 必须失败。
3. **一次性消费**：沿用 `onetime` 的 `Take`，失败答案也消费挑战。
4. **答案不下发**：slide 的目标 `X`、rotate 的目标 `Angle` 只存服务端，不出现在挑战里。
5. **TTL 有界**：服务端再次 clamp 到 60–600 秒，配置异常回落到 `DefaultTTL`。
6. **fail-closed**：准入失败返回 503，不签发、不降级。
7. **角度约定**：顺时针 0–359；用单元测试锁定方向与归一化。

---

## 11. 测试计划

### Go

- `packages/go/domain/tenant_config_test.go`
  - 新字段默认值、`WithDefaults` 回填、非法枚举/越界拒绝。
- `apps/auth-service/internal/captcha/behavior_types_test.go`（新）
  - 三种类型签发的 `Challenge.Behavior` 与图片字段正确。
  - 跨类型降级全部失败。
  - slide 正确坐标通过、错误坐标失败。
  - rotate 正确角度通过、错误角度失败。
  - TTL 来自租户配置，`ExpiresIn` 一致。
- 既有测试保持绿：`dual_mode_test.go`、`gate_test.go`、`captcha_mode_authority_test.go`。

### SDK

- `packages/sdk-js/src/captcha-wire.test.ts`：login / ssoLogin / forgotPassword 的 `captcha_angle` 映射一致。
- `packages/sdk-js/src/sso-login.test.ts`：rotate 答案透传。
- `packages/sdk-react/src/sdk-operations.test.ts`：`CaptchaRef.angle` 映射。

### console-web

- `tenant-policy.test.ts`：新字段 round-trip、未知枚举归一、TTL 越界拒绝。
- `e2e/policies.spec.ts`：模式切换的条件显示、保存回显。
- `e2e/i18n.spec.ts`：新增下拉选项文案。

### pages-web

- `e2e/flows.spec.ts`：slide / rotate 的 mock 挑战与提交。
- `e2e/fixtures.ts`：mock `getCaptcha` 支持三种 behavior。

---

## 12. 落地顺序

> 后端必须先落，否则 console 保存的新字段会被 `encoding/json` 丢弃。

1. **PR1 · 后端**
   - domain 字段 + 默认值 + 校验；
   - captcha 包：`policyFrom`、dispatch、三种 generator、per-type verify、TTL/难度；
   - handler/usecase 的 `captcha_angle` 透传；
   - Go 单元测试。
2. **PR2 · SDK + pages-web**
   - sdk-js / sdk-react 类型与 wire；
   - `Captcha.tsx` 分派 + `SlideCaptcha` / `RotateCaptcha`；
   - pages-web i18n + e2e。
3. **PR3 · console-web**
   - `tenant-config.ts` / `tenant-policy.ts`；
   - `policies-page.tsx` 分组与条件渲染；
   - i18n + 单元测试 + e2e。

---

## 13. 风险与开放问题

| 风险 | 说明 | 缓解 |
|---|---|---|
| slide 图形资源 | `GraphImage` 需要 overlay/shadow/mask 三张图 | 代码生成圆角方块；先做一版目测验收 |
| rotate 背景方向 | 纯渐变无法判断「转正」 | 生成有明确方向的图案（箭头/钟面） |
| 坐标映射 | CSS 像素与图片坐标不一致 | 挑战下发 `width/height`，前端按比例换算 |
| 角度方向 | 前后端方向/归一化不一致 | 单元测试用 `block.Angle` 反推正确 `userAngle` |
| `Captcha.tsx` 膨胀 | 三种渲染器塞一个文件 | 拆 `SlideCaptcha` / `RotateCaptcha` 子组件 |
| e2e mock 漂移 | 三端 mock 各自维护挑战形状 | 统一在 fixture 里按 `behavior` 生成 |

开放问题（实现时可再定，不影响方案）：

1. slide 画布用 `300×160`（与 click 一致）还是库默认 `300×220`？建议 `300×160`。
2. rotate 用 `220×220` 还是缩到 `180×180`？建议先 `220×220`。
3. rotate 交互先滑块还是直接拖拽转盘？建议先滑块。
4. slide/rotate 的容差常量是否需要在后续开放？本期不开放。

---

## 14. 验收清单

- [ ] `captcha_mode=image` 时，低/中/高产生不同字符数/噪点。
- [ ] `captcha_mode=behavior` 时，click / slide / rotate 都能签发并被前端正确渲染。
- [ ] slide 拖动到正确位置通过，错误位置失败。
- [ ] rotate 转到正确角度通过，错误角度失败。
- [ ] 租户配 slide 时提交 click 答案失败；配 rotate 时提交 x/y 失败。
- [ ] `captcha_ttl_seconds` 改变后 `expires_in` 与存储 TTL 一致。
- [ ] console 切换模式时只显示对应参数，保存后回显正确。
- [ ] 旧租户（缺新字段）行为与现状一致（click、4 字符、300 秒）。
- [ ] 公开 config 与 `captcha_mode` 语义未变。
