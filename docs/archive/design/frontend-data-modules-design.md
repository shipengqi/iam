> ## 归档（已落地设计稿，勿照此实现）
>
> 归档日期：2026-12-03 · 原位置：`docs/design/frontend-data-modules-design.md`
>
> 前端数据模块 C4/C5/C6 的设计稿（sdk-react 状态机、console 写事务、租户查询）。目标模块均已落地，设计稿中的行号/符号可能已漂移。
>
> 当前形态以代码为准；架构现状见 `docs/ARCHITECTURE.md`。

---

# 前端与租户查询深模块设计：C4 / C5 / C6

> 架构评审 round2 · 候选4（React auth transaction）+ 候选5（Admin write transaction）+ 候选6（Tenant-scoped query）的具体 interface、文件清单、任务分解与删除测试
> 作者：架构师（Gao） · 语言：简体中文 · 状态：设计稿，待工程师实现
> 适用仓库：`D:/Code/projects/iam`（Go 多模块 `go.work` + pnpm workspace）
>
> **本轮用户约束（最高优先级）**：iam 处于开发阶段，**不做旧代码兼容**。可直接删除旧接口、deprecated 包装层与旧签名兼容，测试随接口一起改，以 deep module 为唯一真相源。前两批已落地的 C1 `tenantadmission`、C2 `onetime`、C3 `credentialrevocation`（HEAD `bd6776f`）的 **fail-closed 核心不变量不可破坏**；本轮对 C1 只做「句柄获取方式」的等价迁移，不改 `Service.Admit` 的地域判定、version 对账、TTL 与 503 语义。

---

## 0. 事实基线（逐文件核对，不凭空假设）

| 材料 | 核对到的事实 |
|---|---|
| `codebase-design/SKILL.md` + `DEEPENING.md` | deep module = 小 interface + 大行为；interface 含不变量/顺序/错误模式；**一个 adapter 是假 seam，两个才是真 seam**；删除测试验证 seam；replace-don't-layer；内部 seam 不暴露到外部 interface |
| 评审 HTML C4（197–244 行） | 六页各自复制 busy/error/授权跳转；`sdk-react/src/index.ts` 只有 1 个常量；needs_mfa 接入会产生第七份；`ARCHITECTURE.md:305` 定稿 `IamProvider`/`useAuth` |
| 评审 HTML C5（246–294 行） | `mutate` 丢弃 live 返回值、local 不计 attempt、`IAMError.code` 降为字符串、`createScimToken` 明文被吞而 UI 提示「请立即保存」；失效只在 live 分支 |
| 评审 HTML C6（296–340 行） | `Raw` 是无契约逃生口，JOIN 场景重新手写 `tenant_id`，`HANDOFF.md:292` 有真实故障记录；文档称「租户级查询全部经 Scoped」与 8 处生产 Raw 并存 |
| 评审「已评估暂不列入」（345–352 行） | 主题/品牌三份实现；`sdk-react` 空壳归入候选 4 一并处理；本轮不动 MQ 字段、SnapshotFreshness、密码策略三份模型 |
| `packages/sdk-react/src/index.ts` | 全文 2 行：`// React 绑定（模块 9 实现）…` + `export const SDK_REACT_PACKAGE = "@iam/sdk-react" as const;` |
| 六个页面 `apps/pages-web/src/pages/*.tsx` | Login：sso 分支 + `authorizeURL()` + `window.location.assign`；Forgot：`setSent`；Reset：`password !== confirm` 前置校验 + `setDone`；Mfa：`verifyMfa` + `authorizeURL`；Register：`setDone`；Passkey：login/register/remove **三个动作各写一遍** busy/error；六处均为 `useState(busy)` + `useState(error)` + `try/catch/finally` |
| `packages/sdk-js/src/index.ts:206-225` | `authorizeURL()` 生成 PKCE verifier/state 存入 `sessionStorage`，返回授权 URL——跳转时机是不变量 |
| `packages/sdk-js/src/envelope.ts` | `IAMError{message, code}`；`requestEnvelope` 解包 `{success,data,error}`，`204` → `undefined`；c6 已共享该 module |
| `docs/ARCHITECTURE.md:305` | `@iam/sdk-react` 定稿能力：`<IamProvider>`、`useAuth()`、路由守卫 |
| `docs/HANDOFF.md:142` | 已接入 step-up MFA；登录时强制 MFA 挑战态（`needs_mfa` + pending challenge）仍需接入 `AuthUsecase.Login`、`ssoLogin` 与前端跳转 |
| `apps/console-web/src/store.tsx` | `mutate(label, live, local)`（148–162）：live 成功丢弃返回值 + `attempt++`，local 分支不计 attempt；catch 只留 `errorMessage()` 字符串；31 个 action（接口 34–64 行，实现 191–383 行），逐行核对有 **10 个传 live、21 个传 null**；`addScimToken`（310–315）live 返回 `{token?:string}` 被吞 |
| `apps/console-web/src/api.ts:240-245` | `createScimToken(name): Promise<{ token?: string }>` |
| `apps/console-web/src/pages-access.tsx:287-297` | Modal 提示「明文 Token 只在创建时返回一次，请立即保存到同步系统」——**无处展示明文** |
| `docs/ARCHITECTURE.md:467` | 错误码规范：人可读 + 机器码 |
| `docs/HANDOFF.md:364-366` | console-web 双模式；本地缺口必须明示；Envelope `{success,data,error}` + Bearer，与 SDK 共用 |
| `packages/go/platform/db/store.go:28-49,64-68` | `Scoped` 注入 `tenant_id = ?` + `Session(&gorm.Session{})` 句柄隔离；`ResolveTenant` 守卫；`Raw` 公开且注释「业务代码禁止直接调用，代码审查需重点检查」 |
| 全仓 `grep '\.Raw('` | **7 个生产文件、8 处调用**：`public_router.go:67`、`gorm_state_reader.go:29`、`tenantadmission/gorm_source.go:33` 与 `:56`、`scim_token_repository.go:39`、`scim_repository.go:163`、`gorm_user_repository.go:83`、`gorm_tenant_repository.go:24`。其余为 `*_test.go` 中的 `store.Raw(ctx)`（播种）与 `gdb.Raw("SELECT …")`（GORM 自身 raw SQL，**不是** `db.Store.Raw`，本轮不动） |
| `gorm_user_repository.go:76-91` / `scim_repository.go:156-168` | 两处 `ResolveTenant + Raw + 手写表限定 tenant_id`（`users.tenant_id` / `scim_groups.tenant_id`）+ JOIN，正是歧义复发点 |
| `docs/HANDOFF.md:292` / `ARCHITECTURE.md:614` | 真实故障：`ListByOrg` JOIN 后 `tenant_id` 歧义（当时靠显式限定修复）；`RolesForUser` 句柄污染（靠重新取句柄修复） |
| `docs/HANDOFF.md:62` | 「租户级查询全部经 `db.Store.Scoped` 注入 `tenant_id`，租户版本查询走 `WithSystemCall`」——与 8 处 Raw 并存 |
| `usecase/gorm_config_reader.go` | C1 后已改为薄封装委托 `tenantadmission.Service`，**本文件不含 Raw**；评审提到的 `:61-62` 行号已过期，以实际 grep 为准 |
| 工具链 | Node `v22.22.2` 原生 TS 类型剥离可用（`node --test src/x.test.ts` 实测通过）；工作区**没有** vitest/jest 依赖；前端 `tsconfig.base.json` strict + `noUnusedLocals` + `noUnusedParameters`，`jsx: react-jsx`，`paths` 别名只在 `tsc` 生效 |

**长期约定（不可违背）**：
1. C1 是读侧准入 gate，产出 `*Admission`；本轮不得让它重新出现降级分支。
2. C2/C3 的四态语义与 revoke-before-write 顺序不变。
3. Envelope 的机器码是 `{success,data,error.code}` 中的 `error.code`；两端共用 `requestEnvelope`。
4. 不引入新框架/依赖：前端仍 React 19 + Vite + TS，单测用 Node 22 内置 `node --test`；Go 仍标准 `testing` + 现有 GORM。

---

# Part A · 系统设计

## 1. C4 · React auth transaction module

### 1.1 实现思路（Design Twice）

#### 第一次设计（最自然）—— 被否

做一个通用 hook：

```ts
// 否决草案
function useSubmit<T>(fn: () => Promise<T>, opts?: { onSuccess?: (v: T) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run() { setBusy(true); try { const v = await fn(); opts?.onSuccess?.(v); } catch (e) { setError(...) } finally { setBusy(false) } }
  return { run, busy, error };
}
```

**否决理由（deep module 词汇）**：
- **shallow wrapper**：interface 几乎等于「包一层 try/finally」，调用方仍持有「sso vs login 分支」「成功后 `authorizeURL()` + `location.assign`」「needs_mfa 识别」「错误文案兜底」全部知识。
- 六页要写 6（接入 needs_mfa 后 7）份 `onSuccess`，PKCE 跳转时机散落——评审明确点名的不变量没有 locality。
- 删除测试会证明：删掉 hook，复杂度原封不动回到 7 个页面。

#### 第二次设计（深化后的最终方案）

**核心洞察**：页面根本不该知道「提交事务」的存在。页面只声明两件事——**领域意图**（哪个认证操作 + 输入字段）与**结果去向**（成功去授权页 / 去成功态屏 / 刷新凭据列表）。busy、错误码、前置校验、成功分支、PKCE 授权跳转、needs_mfa 挑战与续做，全部收进一个框架无关的状态机 `AuthTransaction`，`IamProvider/useAuth` 只是它的 React 绑定。

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| interface | `useSubmit(fn, opts)`，页面持有 5 类知识 | `submit(intent)` 一个方法 + `state` 只读快照 |
| PKCE 跳转 | 散在 3 个页面（Login/Mfa/Passkey） | module 一处，Destination 声明 |
| needs_mfa | 第七份复制 | module 内部 `Challenge` 状态 + 自动导航 |
| 前置校验 | Reset 页面自己写 | module 统一 `validateIntent` |
| 测试 | 浏览器手点 | `node --test` 跑纯状态机 + 内存 adapter |
| seam | 无（hook 即实现） | 外部 1 个 `submit`；内部 `AuthOperations` + `AuthEffects` 两个 port，各 2 个 adapter |

**为什么是 deep module**：调用方付出「1 个 intent 联合类型 + 读 `state`」的学习成本，换回 7 类行为；一处修复覆盖六页；错误码、忙碌语义、跳转时机只有一处真相源。

### 1.2 模块边界与包位置

**位置**：`packages/sdk-react/src/`（ARCHITECTURE §305 已定稿此包承载 `IamProvider`/`useAuth`，且六页所属 `pages-web` 已依赖 `@iam/sdk-js`，把绑定层补进 `sdk-react` 不新增依赖）。

**依赖方向**：`auth-transaction.ts`（纯 TS，**零运行时 import**）← `react.tsx`（React 绑定）← `pages-web` 六页。`sdk-operations.ts` 是唯一 import `@iam/sdk-js` 运行时的文件（作为生产 adapter）。核心零依赖保证 `node --test` 能直接跑。

### 1.3 接口签名（TypeScript）

```ts
// packages/sdk-react/src/auth-transaction.ts —— 纯 TS，无 React、无 DOM、无 @iam/sdk-js 运行时依赖

/** 领域意图：页面唯一需要构造的输入。sso 由页面按 config.auth.sso_enabled 声明。 */
export type AuthIntent =
  | { kind: "login"; identifier: string; password: string; captcha?: CaptchaRef; sso: boolean }
  | { kind: "forgotPassword"; identifier: string; captcha?: CaptchaRef }
  | { kind: "resetPassword"; token: string; password: string; confirm: string }
  | { kind: "register"; phone?: string; email?: string; displayName?: string; password: string; captcha?: CaptchaRef }
  | { kind: "mfa"; code: string; recovery: boolean }
  | { kind: "passkeyLogin"; identifier: string }
  | { kind: "passkeyRegister" }
  | { kind: "passkeyRemove"; credentialID: string };

export interface CaptchaRef { id: string; mode: "image" | "behavior"; text?: string; x?: number; y?: number }

/** 结果去向：module 在成功后执行，页面不再自己跳转/刷新。 */
export type Destination =
  | { type: "authorize" }                       // 授权跳转：authorizeURL() + assign
  | { type: "screen"; screen: "sent" | "done" } // 成功态屏
  | { type: "refresh-credentials" };            // 重新拉凭据列表

/** needs_mfa 挑战态：pending challenge 由 module 持有，页面不接触。 */
export interface MfaChallenge {
  token: string;
  expiresAt?: number;
  /** 挑战来自哪个操作；verify 成功后按原路径继续授权 */
  origin: "login" | "ssoLogin";
}

export interface AuthFailure { code: string; message: string }

export type AuthResult =
  | { status: "success"; destination: Destination }
  | { status: "mfa-required"; challenge: MfaChallenge }
  | { status: "failed"; error: AuthFailure };

export interface AuthState {
  busy: boolean;
  error: AuthFailure | null;
  challenge: MfaChallenge | null;
  credentials: WebAuthnCredentialView[];
}

export interface WebAuthnCredentialView { credential_id: string; sign_count: number; transports?: string[] }

/** 内部 port：领域操作。生产 adapter = SdkAuthOperations；测试 adapter = MemoryAuthOperations。 */
export interface AuthOperations {
  login(i: { identifier: string; password: string; captcha?: CaptchaRef }): Promise<ChallengeOrVoid>;
  ssoLogin(i: { identifier: string; password: string }): Promise<ChallengeOrVoid>;
  forgotPassword(identifier: string): Promise<void>;
  resetPassword(token: string, password: string): Promise<void>;
  register(i: { phone?: string; email?: string; displayName?: string; password: string }): Promise<void>;
  verifyMfa(code: string, challengeToken?: string): Promise<void>;
  authorizeURL(): Promise<string>;
  webAuthnLoginBegin(identifier: string): Promise<{ session_id: string; options: Record<string, unknown> }>;
  webAuthnLoginFinish(sessionID: string, credential: unknown): Promise<void>;
  webAuthnRegisterBegin(): Promise<{ session_id: string; options: Record<string, unknown> }>;
  webAuthnRegisterFinish(sessionID: string, credential: unknown): Promise<void>;
  webAuthnCredentials(): Promise<{ credentials: WebAuthnCredentialView[] }>;
  webAuthnDeleteCredential(id: string): Promise<void>;
  passkey(options: Record<string, unknown>): Promise<Record<string, unknown>>; // createPasskey/getPasskey 由 adapter 择一
}

/** ChallengeOrVoid 把「尚未定稿的 needs_mfa 线协议」归一化，状态机不依赖它。 */
export type ChallengeOrVoid = void | { needsMfa: { token: string; expiresAt?: number } };

/** 内部 port：副作用。生产 adapter = BrowserAuthEffects；测试 adapter = MemoryAuthEffects。 */
export interface AuthEffects {
  assign(url: string): void;                    // window.location.assign
  navigate(screen: "mfa" | "login"): void;      // needs_mfa 挑战跳转
  t(key: string, fallback?: string): string;    // i18n
}

/** 唯一外部 seam。 */
export interface AuthTransaction {
  submit(intent: AuthIntent): Promise<AuthResult>;
  readonly state: AuthState;
  refreshCredentials(): Promise<void>;
  reset(): void;
}

export function createAuthTransaction(ops: AuthOperations, effects: AuthEffects): AuthTransaction;
```

**`submit` 行为契约（不变量，测试守护）**：

```text
submit(intent):
  state.busy = true; state.error = null
  try:
    v = validate(intent)              # 前置校验在 module 内
    if v.failed: return fail(v.code, effects.t(v.key))
    switch intent.kind:
      login / ssoLogin:
        r = await ops.login|ssoLogin(...)
        if r?.needsMfa:
          state.challenge = { token, origin }
          effects.navigate("mfa")
          return { status:"mfa-required", challenge }
        return await authorize()       # authorizeURL + assign → {status:"success", destination:{type:"authorize"}}
      mfa:
        await ops.verifyMfa(code, state.challenge?.token)  # 页面不读 challenge
        state.challenge = null
        return await authorize()
      forgotPassword: await ops.forgotPassword(...); return screen("sent")
      resetPassword:  await ops.resetPassword(...);  return screen("done")
      register:       await ops.register(...);       return screen("done")
      passkeyLogin:   begin → passkey → finish → authorize()
      passkeyRegister:begin → passkey → finish → refreshCredentials → {type:"refresh-credentials"}
      passkeyRemove:  delete → refreshCredentials → {type:"refresh-credentials"}
  catch e:
    return fail(codeOf(e), messageOf(e, intent))
  finally:
    state.busy = false
```

`validate` 覆盖：reset 的 `token` 非空与 `password === confirm`（原 Reset 页前置校验）、mfa `code` 非空、login `identifier/password` 非空、passkeyLogin `identifier` 非空。页面的 `disabled` 只是 UX 提示，module 用同样的规则兜底。

`codeOf(e)`：优先 `e.code`（IAMError 机器码），否则 `"AUTH_FAILED"`；`messageOf` 优先 i18n 兜底键 `auth.<kind>.failed`。

### 1.4 两个真实 adapter（证明 seam 不是假的）

```ts
// 生产：packages/sdk-react/src/sdk-operations.ts —— 唯一 import @iam/sdk-js 运行时的文件
export function createSdkOperations(client: IAMClient | (() => IAMClient)): AuthOperations;
// login/ssoLogin 的两态归一化：
//   若 resolve 出 { needs_mfa } 或 reject 出 IAMError{code:"NEEDS_MFA", details:{challenge_token}}
//   → 统一 return { needsMfa: { token, expiresAt } }；其余错误原样 throw。
// authorizeURL 直接委托 client.authorizeURL()（PKCE 存 sessionStorage 的语义不变）。
// passkey 按调用点分别注入 createPasskey / getPasskey。

// 生产：packages/sdk-react/src/browser-effects.ts
export function createBrowserEffects(navigate: (s: "mfa"|"login") => void, t): AuthEffects;
// assign = (url) => window.location.assign(url)

// 测试：packages/sdk-react/src/memory-operations.ts
export function createMemoryOperations(script?: Partial<Record<keyof AuthOperations, unknown>>): AuthOperations & {
  calls: string[]; setNext(kind: string, result: unknown): void;
};

// 测试：packages/sdk-react/src/memory-effects.ts
export function createMemoryEffects(): AuthEffects & { assigns: string[]; navigations: string[] };
```

**Seam 数量声明**：外部 seam = `AuthTransaction.submit`，被 6 个页面 adapter + 测试驱动跨越；内部 port `AuthOperations` 有 2 个 adapter（Sdk / Memory），`AuthEffects` 有 2 个 adapter（Browser / Memory）。满足「两个 adapter 才是真 seam」。

### 1.5 React 绑定与六页薄化

```tsx
// packages/sdk-react/src/react.tsx（ARCHITECTURE §305 定稿的 API）
export function IamProvider(props: {
  client: IAMClient;
  navigate: (screen: "mfa" | "login") => void;
  t: (key: string, fallback?: string) => string;
  children: React.ReactNode;
}): JSX.Element;

export function useAuth(): AuthTransaction; // 暴露 submit / state / refreshCredentials / reset
```

页面改造（全部只保留「领域输入 + 结果去向声明 + 渲染」，不再有 `busy`/`error` 的 `useState` 与 `try/catch`）：

| 页面 | 原样 | 改造后 |
|---|---|---|
| `Login.tsx` | `if sso … else …` + `assign(authorizeURL())` | `submit({kind:"login", identifier, password, captcha, sso: !!config?.auth.sso_enabled})` |
| `ForgotPassword.tsx` | `setSent(true)` | `submit({kind:"forgotPassword", identifier, captcha})`；`if (state.lastDestination?.screen === "sent")` 渲染成功屏（由 `useAuth` 派生的只读视图状态） |
| `ResetPassword.tsx` | 页面内 `password !== confirm` + `setDone` | `submit({kind:"resetPassword", token, password, confirm})`；校验与成功态都由 module 决定 |
| `Mfa.tsx` | `verifyMfa` + `assign` | `submit({kind:"mfa", code, recovery})`；不读 challenge |
| `Register.tsx` | `setDone(true)` | `submit({kind:"register", ...})` |
| `Passkey.tsx` | 3 处 `try/catch` + `setCredentials` | `submit({kind:"passkeyLogin"/"passkeyRegister"/"passkeyRemove", ...})`；`credentials` 从 `state.credentials` 渲染 |

> 成功态屏：给 `AuthState` 增加只读 `screen: "sent" | "done" | null`（由 `submit` 的 `Destination.screen` 写入），页面据此渲染，不引入第七个本地 state。`reset()` 在离开页面时清屏。

### 1.6 删除测试（C4）

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 删除 `submit` 内的 needs_mfa 分支（改为直接 authorize） | `TestLoginNeedsMfaDoesNotRedirect` + `TestMfaResumesWithChallengeToken` | 挑战态由 module 持有，不会复制进页面 |
| 删除 `authorize()`（不再 `assign(authorizeURL())`） | `TestLoginRedirectsOnce` + `TestPasskeyLoginRedirectsOnce` | PKCE 跳转时机集中在一处 |
| 删除 `validate` 的 confirm 校验 | `TestResetMismatchBlockedBeforeIO` | 前置校验在 module 内，且校验失败时 `ops.resetPassword` 调用数为 0 |
| 把 `finally busy=false` 去掉 | `TestBusyClearedOnError` | busy 语义一处 |
| 把 IAMError.code 吞掉改泛化文案 | `TestErrorCodePreserved` | 机器码保留 |
| 删除 `MemoryAuthOperations` / `MemoryAuthEffects` | 全部状态机测试无法构造依赖 | 内部 seam 有 2 个真实 adapter |
| 删除 `SdkAuthOperations` | `pages-web` 装配编译失败 | 生产 adapter 真实存在 |
| 把某页改回本地 `useState(busy)` + `try/catch` | 源码级测试 `TestPagesDoNotOwnSubmitStateMachines`（解析六页 AST，断言无 `authorizeURL`/`useState("busy")`/`catch` 提交体）失败 | 六页确实退成薄 adapter |

---

## 2. C5 · Admin write transaction module

### 2.1 实现思路（Design Twice）

#### 第一次设计（最自然）—— 被否

把 `mutate` 泛型化：`mutate<T>(label, live, local): Promise<T | undefined>`，并给 `Notice` 加 `code` 字段。

**否决理由**：
- 仍是 **shallow wrapper**：31 个 action 仍各自传 `connected ? () => api.x() : null`、各自决定成功语义、各自决定是否消费返回 token；dual-mode 契约散在 31 处。
- `createScimToken` 仍需特判去读返回值并弹窗——成为第二套真相源。
- 删除测试：删掉泛型 mutate，31 个 action 的分支/通知/失效逻辑立刻重现。

#### 第二次设计（深化后的最终方案）

**核心洞察**：action 只应声明**领域意图**（意图码 + 人可读名 + live 原语 + 本地视图 patch + 失效策略 + 可选的单次凭据提取器）；module  owns 模式仲裁（live / local-gap / demo）、失效、通知、返回值与机器码。调用方拿到统一的 `WriteResult<T>`，可以消费服务端返回值和机器码；一次性明文由 module 提取并交给 reveal adapter，页面不再「提示保存却无处保存」。

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| interface | 泛型 `mutate`，31 处传双模式 | `execute(spec)` 一个 seam；spec 是领域意图 |
| 模式知识 | 散在 31 个 action | module 内 `modeSource` 一处 |
| 返回值 | 丢弃，需要时再特判 | `WriteResult.value` 统一保留 |
| 机器码 | 降为字符串 | `WriteResult.code` + `Notice.code` |
| 单次凭据 | 吞掉 | `onCredential` 提取 + `effects.revealCredential` |
| 失效 | 只在 live 分支隐式发生 | spec 声明 `refresh:"server"\|"none"`，module 统一执行 |
| 测试 | mock 全局 fetch | 注入 modeSource/effects/scripted live，无网络 |

### 2.2 接口签名（TypeScript）

```ts
// apps/console-web/src/write-transaction.ts —— 纯 TS，零运行时依赖（IAMError 只做结构化读取）

export type NoticeTone = "info" | "success" | "error";
export interface Notice { text: string; tone: NoticeTone; code: string }

export interface OneTimeCredential {
  label: string;      // "SCIM Token"
  value: string;      // 明文，只出现一次
  hint: string;       // "仅创建时返回一次，请立即复制"
}

/** action 唯一需要构造的东西：领域意图。 */
export interface WriteSpec<T> {
  intent: string;                        // 机器码前缀，如 "SCIM_TOKEN_CREATE"
  label: string;                         // 人可读，如 "创建 Token"
  live: (() => Promise<T>) | null;       // null = 后端缺口（HANDOFF §364-366）
  applyLocal: () => T;                   // 本地视图变更，返回本地结果
  onCredential?: (value: T) => OneTimeCredential | null;
  refresh: "server" | "none";            // 成功后的失效策略（声明式，默认 "server"）
}

export type WriteMode = "live" | "local-gap" | "demo";

export type WriteResult<T> =
  | { ok: true; mode: WriteMode; code: string; message: string; value: T; credential: OneTimeCredential | null }
  | { ok: false; mode: WriteMode; code: string; message: string; value: null; credential: null };

/** 内部 port：模式来源。生产 adapter = ConsoleModeSource；测试 adapter = MemoryModeSource。 */
export interface WriteModeSource { connected(): boolean }

/** 内部 port：副作用。生产 adapter = ConsoleEffects；测试 adapter = MemoryEffects。 */
export interface WriteEffects {
  notify(n: Notice): void;
  invalidate(): void;                 // attempt++ → 服务端重载
  revealCredential(c: OneTimeCredential): void; // 打开一次性明文 Modal
}

/** 唯一外部 seam。 */
export interface AdminWriteModule {
  execute<T>(spec: WriteSpec<T>): Promise<WriteResult<T>>;
}

export function createAdminWriteModule(
  mode: WriteModeSource, effects: WriteEffects
): AdminWriteModule;
```

**`execute` 行为契约**：

```text
execute(spec):
  mode = mode.connected() ? (spec.live ? "live" : "local-gap") : "demo"
  try:
    switch mode:
      live:
        value = await spec.live()              # 返回值保留
        if spec.refresh === "server": effects.invalidate()
        cred = spec.onCredential?.(value) ?? null
        effects.notify({ text:`${label}成功`, tone:"success", code:`${intent}.OK` })
        if cred: effects.revealCredential(cred)
        return ok(live, value, cred, `${intent}.OK`)
      local-gap:
        value = spec.applyLocal()              # 本地视图更新，不触发服务端重载（避免覆盖本地态）
        effects.notify({ text:`${label}：后端尚未提供该接口，已更新本地视图`, tone:"info", code:`${intent}.LOCAL_GAP` })
        return ok(local-gap, value, null, `${intent}.LOCAL_GAP`)
      demo:
        value = spec.applyLocal()
        effects.notify({ text:`${label}成功`, tone:"success", code:`${intent}.DEMO_OK` })
        return ok(demo, value, null, `${intent}.DEMO_OK`)
  catch e:
    code = e.code || `${intent}.FAILED`       # IAMError.code 原样保留
    msg  = e.message || "操作失败，请重试"
    effects.notify({ text:`${label}失败：${msg}`, tone:"error", code })
    return { ok:false, mode, code, message:msg, value:null, credential:null }
```

关键点：
- **不再有「第二套成功语义」**：三种模式统一返回 `WriteResult`，只是 `mode` 与 `code` 不同；调用方可按需消费。
- **失效是声明不是分支**：`refresh` 由 spec 明确声明，module 执行；纯 UI 动作（`exportAudit`）声明 `"none"`。
- **本地缺口明示保留**：`local-gap` 文案逐字沿用 HANDOFF §364-366，且带机器码 `*.LOCAL_GAP`。
- **一次性凭据**：`createScimToken` 的 spec 配 `onCredential: r => r.token ? {label:"SCIM Token", value:r.token, hint:"仅创建时返回一次，请立即复制"} : null`；module 调 `effects.revealCredential` 弹 Modal，`pages-access.tsx` 的提示才真正有落点。demo/gap 分支**不**生成伪明文（本地仍显示 `prefix` 占位，但不弹 Modal）。

### 2.3 31 个 action 的改造策略（分类，不逐条列）

| 类别 | 数量 | 代表 action | spec 形态 |
|---|---|---|---|
| A · 有 live 端点 + 本地视图 | 10 | `addOrg/removeOrg/addUser/toggleUserStatus/removeUser/assignUserOrgs/saveProvider/removeProvider/addScimToken/removeScimToken` | `live:() => api.x()`；`applyLocal` 保留原 setData；`refresh:"server"` |
| A′ · SCIM 特例 | 1（含在 A） | `addScimToken` | A 形态 + `onCredential` 提取明文 |
| B · 后端缺口（21 个传 null） | 21 | `resetPassword/forceLogout/addRole/saveRolePermissions/addRoleBinding/removeRoleBinding/setRoleDataScope/addPermission/removePermission/addProvider/testProvider/addWebhook/toggleWebhook/removeWebhook/addApp/toggleApp/removeApp/updateBranding/publishBranding/savePolicies/exportAudit` | `live:null`；`applyLocal` 保留原 setData；`refresh:"none"`；`testProvider` 仍可保留自定义 info 文案（通过 spec 的可选 `gapMessage`，默认用统一文案） |
| C · 非写操作 | — | `connect/disconnect/retry/notify/dismissNotice/toggleTheme/setPage/setScope/loading/error` | **不进** module，保持原样（它们是状态/UI 操作，不是写事务） |

> 注：评审写「30 个 action」「19 个绕过」，逐行核对 `store.tsx` 接口为 31 个写 action、其中 21 个传 `null`。本设计按实际代码分类；数量差异不影响结构。

实现落点：新增 `apps/console-web/src/write-actions.ts`，导出 `createAdminActions(deps: { write, data, setData, api }): AdminWriteActions`；`store.tsx` 的 `useMemo` 只负责构造 module/effects 并调用该工厂。`store.tsx` 从 ~390 行降到约 120 行装配代码。

### 2.4 两个真实 adapter

```ts
// 生产：apps/console-web/src/console-effects.ts
export function createConsoleEffects(setAttempt, setNotice, setCredential): WriteEffects;
export const consoleMode: WriteModeSource = { connected: () => isConnected() };

// 测试：apps/console-web/src/memory-effects.ts
export function createMemoryEffects(initialConnected: boolean): WriteEffects & {
  notices: Notice[]; invalidations: number; revealed: OneTimeCredential[];
  setConnected(v: boolean): void;
};
```

**Seam 数量声明**：外部 seam = `AdminWriteModule.execute`，被 31 个 action + 测试跨越；内部 `WriteModeSource` 与 `WriteEffects` 各有 2 个 adapter。满足真 seam。

### 2.5 删除测试（C5）

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 删除 live 返回值传递（退回 `await live()` 丢弃） | `TestLiveResultPreserved` | 返回值不再被吞 |
| 删除机器码映射（统一 `"FAILED"`） | `TestIAMErrorCodePreserved` + `TestNoticeCarriesCode` | 机器码贯通 Envelope → Notice |
| 删除 `onCredential` / `revealCredential` | `TestScimTokenRevealedOnce` | 一次性明文不再丢失 |
| 把 `local-gap` 文案改成「成功」 | `TestLocalGapDisclosed` | HANDOFF §364-366 缺口明示语义保留 |
| 删除 `refresh` 声明，改回硬编码 `invalidate()` | `TestPureUIActionDoesNotInvalidate`（exportAudit）+ `TestLiveInvalidatesOnce` | 失效由 spec 声明、module 执行 |
| 删除 `MemoryEffects` / `MemoryModeSource` | 全部注入测试无法构造 | 内部 seam 有 2 个真实 adapter |
| 把某 action 改回直接 `mutate(...)` 旧写法 | 源码级测试 `TestActionsOnlyDeclareSpecs`（AST 断言无 `connected ?` 内联分支、无 `setData` 直接出现在 module 外）失败 | action 只声明领域意图 |

---

## 3. C6 · Tenant-scoped query module

### 3.1 实现思路（Design Twice）

#### 第一次设计（最自然）—— 被否

新增 `Store.ScopedTable(ctx, table)`，保留 `Raw` 但把注释写得更严厉。

**否决理由**：
- `Raw` 仍在公开 interface 上，「禁止调用」依旧只是注释，不是 struct 的一部分——评审原话。
- 调用方仍要 `ResolveTenant + Raw + 手写 Where("users.tenant_id = ?")`，JOIN 歧义可以在任何新仓储再次复发（HANDOFF §292 就是实证）。
- 删除测试无法通过：删掉注释不改变任何行为。

#### 第二次设计（深化后的最终方案）

**核心洞察**：调用方不该拿到 `*gorm.DB` 裸句柄，也不该知道「租户条件怎么拼」。它只声明**查询意图**（单表 / 哪张表限定 / 系统豁免原因），module 负责注入 `tenant_id` 条件（含表限定）、句柄隔离、`WithSystemCall` 豁免收口。`Raw` 降级为 `Store` 的私有实现细节（删除导出方法）。

| 维度 | 第一次（否决） | 第二次（采用） |
|---|---|---|
| 公开接口 | `Scoped` + `ScopedTable` + `Raw` | 唯一 `Query(ctx, spec)`；`Raw`/`Scoped` 删除 |
| 租户 WHERE | 调用方手写 | module 注入，spec 构造子唯一入口 |
| JOIN 歧义 | 靠人记得限定 | `TenantOf(ctx,"users")` 从结构上生成 `users.tenant_id = ?` |
| 系统豁免 | 裸 `Raw(WithSystemCall)` | `System(reason)` 必须给原因，仍走同一 seam |
| 测试 | 靠集成测试碰运气 | dry-run SQL 断言 + 源码级「无 Raw」守卫 |

### 3.2 接口签名（Go）

```go
// packages/go/platform/db/query.go
package db

import (
    "context"
    "errors"
    "regexp"

    "gorm.io/gorm"
)

// QuerySpec 是唯一查询意图。字段私有，只能由构造子产生——防止手写 tenant_id 污染。
type QuerySpec struct {
    tenantID string // 空表示系统调用（无租户条件）
    table    string // 空 = "tenant_id"；非空 = "<table>.tenant_id"
    reason   string // 系统豁免原因，必须非空
    system   bool
}

var (
    ErrTenantContextMissing = errors.New("db: tenant context missing")
    ErrEmptySystemReason    = errors.New("db: system query requires reason")
    ErrInvalidTable         = errors.New("db: invalid table qualifier")
)

var tableNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Tenant 单表租户查询：ResolveTenant 失败即 fail-closed。
func Tenant(ctx context.Context) (QuerySpec, error)

// TenantOf JOIN 显式表限定：生成 "<table>.tenant_id = ?"，table 必须是合法标识符。
func TenantOf(ctx context.Context, table string) (QuerySpec, error)

// System 平台级豁免（tenants 表等）：reason 必填，供审计与测试断言。
func System(reason string) (QuerySpec, error)

// QueryPort 是唯一外部 seam。两个 adapter：*db.Store（生产）+ RecordingQuery（测试）。
type QueryPort interface {
    Query(ctx context.Context, spec QuerySpec) (*gorm.DB, error)
}

// Store.Query 注入条件并返回 clone=2 的隔离句柄；Raw / Scoped 从导出接口删除。
func (s *Store) Query(ctx context.Context, spec QuerySpec) (*gorm.DB, error)

func (s *Store) Transaction(ctx context.Context, fn func(tx *gorm.DB) error) error // 内部改用 Query
var _ QueryPort = (*Store)(nil)
```

**`Query` 行为契约**：

```text
Query(ctx, spec):
  if spec.system:
      if spec.reason == "": return ErrEmptySystemReason
      tx = s.db.WithContext(domain.WithSystemCall(ctx))   // 豁免收口在这里，调用方不再写 WithSystemCall
  else:
      if spec.tenantID == "": return ErrTenantContextMissing
      col = "tenant_id"
      if spec.table != "":
          if !tableNameRE.MatchString(spec.table): return ErrInvalidTable
          col = spec.table + ".tenant_id"
      tx = s.db.WithContext(ctx).Where(col+" = ?", spec.tenantID)
  return tx.Session(&gorm.Session{}), nil
```

### 3.3 8 处生产 Raw 调用点逐一改造

| # | 文件:行 | 原写法 | 改后 | 备注 |
|---|---|---|---|---|
| 1 | `admin-apiserver/internal/repository/gorm_user_repository.go:76-91` | `ResolveTenant + Raw + Where("users.tenant_id = ?")` + JOIN | `s, err := r.store.Query(ctx, db.TenantOf(ctx, "users"))`；删手写 WHERE，保留 JOIN 与 `org_id` 条件 | **HANDOFF §292 真实歧义点**，表限定由 module 生成 |
| 2 | `admin-apiserver/internal/repository/scim_repository.go:156-168` | `ResolveTenant + Raw + Where("scim_groups.tenant_id = ?")` + JOIN | `Query(ctx, db.TenantOf(ctx, "scim_groups"))`；删手写租户条件，保留 `m.tenant_id = scim_groups.tenant_id` | 同上 |
| 3 | `admin-apiserver/internal/repository/scim_token_repository.go:36-44` | `Raw(ctx).Where("token_hash = ? …")` | `Query(ctx, db.System("scim-token-auth"))` + 保留 hash 条件 | token→租户尚未解析，属系统豁免 |
| 4 | `admin-apiserver/internal/repository/gorm_tenant_repository.go:22-25` | `Raw(domain.WithSystemCall(ctx))` | `Query(ctx, db.System("tenant-management"))` | 平台级租户 CRUD |
| 5 | `auth-service/internal/grpcserver/gorm_state_reader.go:25-40` | `Raw(domain.WithSystemCall(ctx))` 查 `policy_version` | `Query(ctx, db.System("policy-version"))` | 对应 HANDOFF §62「版本查询走 WithSystemCall」 |
| 6 | `auth-service/internal/tenantadmission/gorm_source.go:33` | `Raw(WithSystemCall)` Load | `Query(ctx, db.System("tenant-admission-load"))` | **C1 核心不动**：只换句柄获取方式，地域判定/TTL/503 全在 `Service` |
| 7 | `auth-service/internal/tenantadmission/gorm_source.go:56` | `Raw(WithSystemCall)` LoadVersion | `Query(ctx, db.System("tenant-admission-version"))` | 同上 |
| 8 | `auth-service/internal/handler/public_router.go:67` | `Raw(WithSystemCall)` + 手写 `tenant_id = ?` | `Query(ctx, db.TenantOf(ctx, "tenant_brandings"))`（路径参数 tenant 显式注入 ctx） | 公共只读端点也纳入 seam，消除手写条件 |

**其余调用方**：所有 `store.Scoped(ctx)` 的业务仓储（约 30 处）保持行为不变，但把私有 `scoped()` helper 改成 `return r.store.Query(ctx, db.Tenant(ctx))`；`db.Store.Scoped` 与 `db.Store.Raw` 两个导出方法**删除**。测试文件中的 `store.Raw(ctx)` 播种改为 `Query(ctx, db.System("test-seed"))`；`gdb.Raw("SELECT …")` 是 GORM 自身方法，保持不动。

### 3.4 防手写 WHERE 污染与系统豁免收口

- **spec 字段私有**：唯一构造入口是 `Tenant / TenantOf / System`，调用方无法构造「空 tenantID + 非空 table」的畸形 spec。
- **表限定校验**：`tableNameRE` 拒绝 `users; DROP` 等注入，`TenantOf` 返回 `ErrInvalidTable`。
- **条件在 module 注入**：`Query` 把 `tenant_id = ?` 放在 WHERE 链首，返回 `Session(&gorm.Session{})`（clone=2），后续链式 `Where` 不会累积污染（沿用 C1 已验证的隔离语义，见 `store_test.go:86-116`）。
- **豁免收口**：只有 `System(reason)` 能产生无租户条件句柄，reason 为空直接 `ErrEmptySystemReason`；`WithSystemCall` 由 `Query` 内部施加，调用方不再持有这个知识。
- **源码级守卫**：`TestNoRawEscapeHatch` 遍历 `apps/**/*.go`（排除 `_test.go`）与 `packages/go/platform/db/*.go`，断言无 `.Raw(` 调用且 `reflect.TypeOf(&db.Store{}).MethodByName("Raw")` 不存在。

### 3.5 两个真实 adapter

```go
// 生产 adapter：*db.Store（真实 GORM）
// 测试 adapter 1：dry-run Store（复用 store_test.go 现有 fakeDialector），断言生成的 SQL 含正确限定
// 测试 adapter 2：RecordingQuery（记录 spec，返回 dry-run 句柄），用于仓储层断言"走了哪条 seam"
type RecordingQuery struct {
    Specs []QuerySpec
    delegate QueryPort
}
func (r *RecordingQuery) Query(ctx context.Context, spec QuerySpec) (*gorm.DB, error)
var _ QueryPort = (*RecordingQuery)(nil)
```

**Seam 数量声明**：外部 seam = `QueryPort.Query`，被 8 处原 Raw 调用 + 约 30 处原 Scoped 调用跨越；adapter 为 `*db.Store`（生产）与 `RecordingQuery` + dry-run Store（测试）。满足真 seam。

### 3.6 删除测试（C6）

| 删除操作 | 失败的测试 | 证明 |
|---|---|---|
| 重新导出 `Store.Raw` 或任一生产文件出现 `.Raw(` | `TestNoRawEscapeHatch` | 逃生口确实被封闭 |
| 删除 `TenantOf` 的表限定（退回裸 `tenant_id`） | `TestTenantOfQualifiesTable`（dry-run SQL 断言含 `users.tenant_id = ?`）+ `TestListByOrgJoinNoAmbiguity`（复现 HANDOFF §292） | JOIN 歧义由 module 结构性消除 |
| 删除 `tableNameRE` 校验 | `TestTenantOfRejectsInjection` | 限定表不可注入 |
| 删除 `System` 的 reason 必填 | `TestSystemRequiresReason` | 系统豁免收口且可审计 |
| 删除 `Tenant` 的 `ErrTenantContextMissing` | `TestTenantFailClosed` | 无租户上下文 fail-closed |
| 删除 `Session(&gorm.Session{})` | `TestQueryHandleNoBleed`（复用 `store_test.go:86-116`） | 句柄隔离不变量保留 |
| 用 `tenantB` 上下文查询 `tenantA` 数据 | `TestCrossTenantIsolation`（`TEST_PG_DSN` 存在时跑真库，否则 dry-run spec 断言） | 跨租户隔离经 seam 可测 |
| 回退 `gorm_source.go` 到 `Raw` | `TestNoRawEscapeHatch` + C1 的 `service_test.go` fail-closed 用例仍全绿 | C1 核心未被重开，且迁移等价 |

---

## 4. 类图（Mermaid）

```mermaid
classDiagram
    %% ===== C4 React auth transaction =====
    class AuthIntent {
        <<union>>
        kind login|forgot|reset|register|mfa|passkey
    }
    class AuthResult {
        <<union>>
        status success|mfa-required|failed
    }
    class MfaChallenge {
        +token string
        +expiresAt number
        +origin string
    }
    class AuthTransaction {
        <<interface>>
        +submit(intent) Promise~AuthResult~
        +state AuthState
        +refreshCredentials() Promise
        +reset()
    }
    class AuthMachine {
        -ops AuthOperations
        -effects AuthEffects
        -state AuthState
        +createAuthTransaction(ops, effects) AuthTransaction
        -validate(intent) Validation
        -authorize() Promise~AuthResult~
        -codeOf(e) string
    }
    class AuthOperations {
        <<interface>>
        +login(i) ChallengeOrVoid
        +ssoLogin(i) ChallengeOrVoid
        +verifyMfa(code, token) Promise
        +authorizeURL() Promise~string~
        +webAuthn*() Promise
    }
    class AuthEffects {
        <<interface>>
        +assign(url)
        +navigate(screen)
        +t(key, fallback) string
    }
    class SdkAuthOperations
    class MemoryAuthOperations
    class BrowserAuthEffects
    class MemoryAuthEffects
    class IamProvider {
        +client IAMClient
        +navigate fn
        +t fn
    }
    class Pages {
        Login
        ForgotPassword
        ResetPassword
        Mfa
        Register
        Passkey
    }

    AuthTransaction <|.. AuthMachine
    AuthResult --> MfaChallenge : mfa-required
    AuthMachine --> AuthOperations : internal seam
    AuthMachine --> AuthEffects : internal seam
    AuthOperations <|.. SdkAuthOperations
    AuthOperations <|.. MemoryAuthOperations
    AuthEffects <|.. BrowserAuthEffects
    AuthEffects <|.. MemoryAuthEffects
    IamProvider --> AuthMachine : creates
    Pages --> AuthTransaction : crosses external seam

    %% ===== C5 Admin write transaction =====
    class WriteSpec {
        +intent string
        +label string
        +live fn
        +applyLocal fn
        +onCredential fn
        +refresh string
    }
    class WriteResult {
        <<union>>
        ok bool
        mode string
        code string
        value T
        credential OneTimeCredential
    }
    class OneTimeCredential {
        +label string
        +value string
        +hint string
    }
    class AdminWriteModule {
        <<interface>>
        +execute(spec) Promise~WriteResult~
    }
    class WriteModule {
        -mode WriteModeSource
        -effects WriteEffects
        +createAdminWriteModule(mode, effects) AdminWriteModule
    }
    class WriteModeSource {
        <<interface>>
        +connected() bool
    }
    class WriteEffects {
        <<interface>>
        +notify(n Notice)
        +invalidate()
        +revealCredential(c)
    }
    class ConsoleEffects
    class MemoryEffects
    class AdminActions {
        31 actions
    }
    class Store {
        store.tsx
    }

    AdminWriteModule <|.. WriteModule
    WriteResult --> OneTimeCredential
    WriteModule --> WriteModeSource : internal seam
    WriteModule --> WriteEffects : internal seam
    WriteModeSource <|.. ConsoleEffects
    WriteEffects <|.. ConsoleEffects
    WriteEffects <|.. MemoryEffects
    AdminActions --> AdminWriteModule : crosses external seam
    AdminActions --> WriteSpec : declares
    Store --> WriteModule : wires effects

    %% ===== C6 Tenant-scoped query =====
    class QuerySpec {
        -tenantID string
        -table string
        -reason string
        -system bool
        +Tenant(ctx) QuerySpec
        +TenantOf(ctx, table) QuerySpec
        +System(reason) QuerySpec
    }
    class QueryPort {
        <<interface>>
        +Query(ctx, spec) gormDB
    }
    class StoreGorm {
        +Query(ctx, spec) gormDB
        +Transaction(ctx, fn) error
        -raw(ctx) gormDB
    }
    class RecordingQuery {
        +Specs QuerySpec[]
        +Query(ctx, spec) gormDB
    }
    class Repositories {
        GormUserRepository
        GormSCIMGroupRepository
        SCIMTokenRepository
        GormTenantRepository
        GormStateReader
        GormTenantSource
        PublicRouter
    }

    QueryPort <|.. StoreGorm
    QueryPort <|.. RecordingQuery
    Repositories --> QueryPort : crosses external seam
    Repositories --> QuerySpec : declares intent
```

## 5. 程序调用时序图（Mermaid）

```mermaid
sequenceDiagram
    autonumber
    participant P as 页面(薄adapter)
    participant M as AuthMachine/WriteModule
    participant O as AuthOperations/live原语
    participant E as AuthEffects/WriteEffects
    participant Q as db.Store.Query
    participant DB as GORM

    Note over P,DB: C4 场景1：登录 + needs_mfa 挑战
    P->>M: submit({kind:"login", sso:true, ...})
    M->>M: validate → busy=true, error=null
    M->>O: ssoLogin(identifier,password)
    O-->>M: {needsMfa:{token:challenge_1}}
    M->>M: state.challenge={token,origin:"ssoLogin"}
    M->>E: navigate("mfa")
    M-->>P: {status:"mfa-required", challenge}
    P->>M: submit({kind:"mfa", code, recovery})
    M->>O: verifyMfa(code, state.challenge.token)
    O-->>M: ok
    M->>M: state.challenge=null
    M->>O: authorizeURL()
    O-->>M: url(PKCE verifier 已入 sessionStorage)
    M->>E: assign(url)
    M-->>P: {status:"success", destination:{type:"authorize"}}

    Note over P,DB: C4 场景2：前置校验失败，零 IO
    P->>M: submit({kind:"resetPassword", password!==confirm})
    M->>M: validate → mismatch
    M-->>P: {status:"failed", error:{code:"VALIDATION_MISMATCH"}}
    Note right of O: ops.resetPassword 调用数 = 0

    Note over P,DB: C5 场景1：live 成功 + 一次性凭据
    P->>M: execute({intent:"SCIM_TOKEN_CREATE", live, onCredential})
    M->>M: mode = connected && live ? "live"
    M->>O: live()
    O-->>M: {token:"scim_plain_xxx"}
    M->>E: invalidate() → attempt++ → 服务端重载
    M->>E: notify({tone:"success", code:"SCIM_TOKEN_CREATE.OK"})
    M->>E: revealCredential({value:"scim_plain_xxx"})
    M-->>P: {ok:true, mode:"live", value, credential}

    Note over P,DB: C5 场景2：后端缺口明示
    P->>M: execute({intent:"ROLE_CREATE", live:null, ...})
    M->>M: mode = "local-gap"
    M->>M: applyLocal() 更新本地视图
    M->>E: notify({tone:"info", code:"ROLE_CREATE.LOCAL_GAP", text:"后端尚未提供该接口…"})
    M-->>P: {ok:true, mode:"local-gap", code:"ROLE_CREATE.LOCAL_GAP"}

    Note over P,DB: C6 场景：JOIN 租户限定（替代 HANDOFF §292 故障写法）
    P->>Q: Query(ctx, TenantOf(ctx,"users"))
    Q->>Q: ResolveTenant → tenantID; col="users.tenant_id"
    Q->>DB: Where("users.tenant_id = ?", tenantID).Session(clone=2)
    DB-->>P: 隔离句柄 → JOIN user_orgs 无歧义
```

---

# Part B · 任务分解

## 6. 依赖包（沿用现有，无新增框架）

```
前端（pnpm workspace）：
- react@^19.0.0 / react-dom@^19.0.0    : 现有，IamProvider 绑定
- @iam/sdk-js (workspace:*)            : IAMClient / IAMError / requestEnvelope / createPasskey / getPasskey
- typescript@^7.0.0 / vite@^7.0.0      : 现有，tsc --noEmit + 构建
- node:test + node:assert/strict        : Node 22 内置，无需新依赖；包脚本 "test": "node --test src/*.test.ts"
   注意：核心模块禁止运行时 import @iam/sdk-js（仅 import type），否则 node --test 解析 paths 别名会失败；
        使用 const 对象/字符串联合替代 enum（Node 类型剥离不支持 enum 运行时）。

Go：
- gorm.io/gorm                          : 现有，Query 注入条件与 Session 隔离
- packages/go/domain                   : WithSystemCall / TenantIDFromContext
- packages/go/platform/db              : QuerySpec / QueryPort / Store
- 标准 testing                         : dry-run fakeDialector + RecordingQuery + 源码级 AST 守卫
```

## 7. 文件清单（相对路径 · 新增/修改/删除）

### C4 · React auth transaction

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 1 | `packages/sdk-react/src/auth-transaction.ts` | 新增 | 意图/结果/Challenge/状态机 `createAuthTransaction` |
| 2 | `packages/sdk-react/src/ports.ts` | 新增 | `AuthOperations`/`AuthEffects` port 与共享类型 |
| 3 | `packages/sdk-react/src/sdk-operations.ts` | 新增 | 生产 adapter，needs_mfa 两态归一化 |
| 4 | `packages/sdk-react/src/browser-effects.ts` | 新增 | 生产 adapter：`assign`/`navigate`/`t` |
| 5 | `packages/sdk-react/src/memory-operations.ts` | 新增 | 测试 adapter，可编程 script |
| 6 | `packages/sdk-react/src/memory-effects.ts` | 新增 | 测试 adapter，spy assigns/navigations |
| 7 | `packages/sdk-react/src/react.tsx` | 新增 | `IamProvider` + `useAuth`（ARCHITECTURE §305 定稿 API） |
| 8 | `packages/sdk-react/src/auth-transaction.test.ts` | 新增 | 状态机契约 + 删除测试（node --test） |
| 9 | `packages/sdk-react/src/index.ts` | 修改 | 从常量壳改为导出 provider/hook/core 类型 |
| 10 | `packages/sdk-react/package.json` | 修改 | 加 `test` 脚本（node --test） |
| 11 | `apps/pages-web/src/pages/Login.tsx` | 修改 | 薄 adapter |
| 12 | `apps/pages-web/src/pages/ForgotPassword.tsx` | 修改 | 薄 adapter + 成功屏 |
| 13 | `apps/pages-web/src/pages/ResetPassword.tsx` | 修改 | 校验上移，薄 adapter |
| 14 | `apps/pages-web/src/pages/Mfa.tsx` | 修改 | 薄 adapter，支持挑战续做 |
| 15 | `apps/pages-web/src/pages/Register.tsx` | 修改 | 薄 adapter |
| 16 | `apps/pages-web/src/pages/Passkey.tsx` | 修改 | 3 个动作统一 submit |
| 17 | `apps/pages-web/src/pages/__tests__/pages.thin.test.ts` | 新增 | 源码级「页面不含提交状态机」守卫 |
| 18 | `docs/ARCHITECTURE.md` | 修改 | §11 标注 sdk-react 已落地；needs_mfa 前端已接入 |
| 19 | `docs/HANDOFF.md` | 修改 | §3.5 删除「前端跳转待接入」 |

### C5 · Admin write transaction

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 20 | `apps/console-web/src/write-transaction.ts` | 新增 | `WriteSpec`/`WriteResult`/`createAdminWriteModule` |
| 21 | `apps/console-web/src/write-ports.ts` | 新增 | `WriteModeSource`/`WriteEffects`/`Notice`/`OneTimeCredential` |
| 22 | `apps/console-web/src/console-effects.ts` | 新增 | 生产 adapter（绑定 setNotice/setAttempt/setCredential + isConnected） |
| 23 | `apps/console-web/src/memory-effects.ts` | 新增 | 测试 adapter（notices/invalidations/revealed） |
| 24 | `apps/console-web/src/write-transaction.test.ts` | 新增 | 注入式事务测试 + 删除测试 |
| 25 | `apps/console-web/src/write-actions.ts` | 新增 | 31 个 action 的 spec 工厂（分类声明） |
| 26 | `apps/console-web/src/store.tsx` | 修改 | 删除 `mutate`，改为装配 module + 调用工厂 |
| 27 | `apps/console-web/src/components.tsx` | 修改 | 新增 `OneTimeCredentialModal`（明文 + 复制 + 关闭即清） |
| 28 | `apps/console-web/src/pages-access.tsx` | 修改 | 明文提示与 Modal 联动；不再空口提示保存 |
| 29 | `apps/console-web/src/api.ts` | 修改 | `createScimToken` 返回类型收紧为 `{ token: string }` |
| 30 | `apps/console-web/package.json` | 修改 | 加 `test` 脚本 |
| 31 | `docs/ARCHITECTURE.md` | 修改 | §16.11 明确「人可读 + 机器码」在写事务中落地 |
| 32 | `docs/HANDOFF.md` | 修改 | §4.19 更新写事务与本地缺口语义 |

### C6 · Tenant-scoped query

| # | 路径 | 动作 | 说明 |
|---|---|---|---|
| 33 | `packages/go/platform/db/query.go` | 新增 | `QuerySpec`/构造子/`QueryPort`/`Store.Query` |
| 34 | `packages/go/platform/db/query_test.go` | 新增 | 契约测试 + `TestNoRawEscapeHatch` + 跨租户隔离 |
| 35 | `packages/go/platform/db/store.go` | 修改 | **删除导出 `Raw` 与 `Scoped`**；`Transaction` 改用 `Query` |
| 36 | `packages/go/platform/db/store_test.go` | 修改 | `Scoped` 用例迁移到 `Query`；保留句柄隔离断言 |
| 37 | `apps/admin-apiserver/internal/repository/gorm_user_repository.go` | 修改 | `ListByOrg` → `TenantOf("users")`（歧义点） |
| 38 | `apps/admin-apiserver/internal/repository/scim_repository.go` | 修改 | `ListGroupsForMember` → `TenantOf("scim_groups")` |
| 39 | `apps/admin-apiserver/internal/repository/scim_token_repository.go` | 修改 | `GetByHash` → `System("scim-token-auth")` |
| 40 | `apps/admin-apiserver/internal/repository/gorm_tenant_repository.go` | 修改 | `raw()` → `System("tenant-management")` |
| 41 | `apps/auth-service/internal/grpcserver/gorm_state_reader.go` | 修改 | `PolicyVersion` → `System("policy-version")` |
| 42 | `apps/auth-service/internal/tenantadmission/gorm_source.go` | 修改 | 两处 Raw → `System(...)`；**C1 核心不动** |
| 43 | `apps/auth-service/internal/handler/public_router.go` | 修改 | branding → `TenantOf("tenant_brandings")` |
| 44 | 其余 `scoped()` helper（6 个仓储文件） | 修改 | 私有 helper 委托 `Query(ctx, db.Tenant(ctx))` |
| 45 | `apps/auth-service/internal/federation/{e2e,integration,social_cn_e2e}_test.go` | 修改 | `store.Raw(ctx)` 播种 → `Query(ctx, db.System("test-seed"))` |
| 46 | `docs/HANDOFF.md` | 修改 | §2.1/§4.6/§4.13 更新：租户查询统一经 Query，移除「禁止直接调用」注释式约束 |
| 47 | `docs/ARCHITECTURE.md` | 修改 | §514/§614 补充表限定 seam 与歧义根治 |

> **不新增第三方依赖**；`go.mod` 与各前端 `package.json` 仅加测试脚本，不加包。

## 8. 任务列表（按依赖排序，5 个任务）

### T01 · 三模块基础设施（core + port + 两个 adapter + 测试骨架）
- **源文件**：#1–#8（C4 core/ports/adapters/test）、#20–#24（C5 core/ports/adapters/test）、#33–#36（C6 core/query_test/store.go）、#10、#30（package.json 测试脚本）
- **依赖**：无
- **优先级**：P0
- **验收**：
  - `pnpm --filter @iam/sdk-react test` 与 `pnpm --filter @iam/console-web test` 全绿（node --test，无浏览器）
  - `go test ./packages/go/platform/db/...` 全绿；`TestNoRawEscapeHatch`、`TestTenantOfQualifiesTable`、`TestSystemRequiresReason` 通过
  - 每个 port 都有 2 个 adapter 的编译期断言；核心文件无运行时 workspace import

### T02 · C4 六页接入 + needs_mfa + 文档
- **源文件**：#9、#11–#19
- **依赖**：T01
- **优先级**：P0
- **验收**：六页无本地 busy/error/授权跳转；needs_mfa 走 module 挑战态；`pnpm --filter @iam/pages-web typecheck && build` 通过；页面级源码守卫测试通过；`HANDOFF.md:142` 待办关闭

### T03 · C5 store 改造 + 31 action 分类接入 + SCIM 明文
- **源文件**：#25–#32
- **依赖**：T01
- **优先级**：P0
- **验收**：`store.tsx` 不再有 `mutate`；31 个 action 全部经 `execute`；`IAMError.code` 贯通 Notice；SCIM 明文只弹一次；`pnpm --filter @iam/console-web typecheck && build` 通过；`TestLocalGapDisclosed`/`TestIAMErrorCodePreserved` 通过

### T04 · C6 全仓调用点迁移 + C1 回归
- **源文件**：#37–#45
- **依赖**：T01
- **优先级**：P0
- **验收**：全仓生产 `.Raw(` grep 为 0；8 处调用点逐一改为 `Query`；`ListByOrg`/`ListGroupsForMember` 集成测试无歧义；C1 `tenantadmission/service_test.go`、region 用例全绿（fail-closed 不变量未破坏）；全 10 个 Go 模块 `go build/vet/test` 通过

### T05 · 文档与全量回归
- **源文件**：#18/#19、#31/#32、#46/#47 中的文档部分 + 本设计文档
- **依赖**：T02、T03、T04
- **优先级**：P1
- **验收**：`pnpm typecheck && pnpm build`（全 workspace）+ 全 Go 模块 build/vet/test 通过；三份删除测试清单逐条跑过；文档删除「待接入」「禁止直接调用」等过期表述

### 任务依赖图（Mermaid）

```mermaid
graph TD
    T01[T01 三模块基础设施] --> T02[T02 C4 六页 + needs_mfa]
    T01 --> T03[T03 C5 store + 31 action]
    T01 --> T04[T04 C6 调用点迁移 + C1 回归]
    T02 --> T05[T05 文档 + 全量回归]
    T03 --> T05
    T04 --> T05
```

**并行性说明**：T01 是唯一前置；T02（pages-web）、T03（console-web）、T04（Go）三者**分别落在不同包/服务，互不写同一文件，可完全并行**，仅共享 T01 产出的 core/ports。T05 收尾。避免长链。

## 9. 共享知识（给工程师的横切约定）

1. **不做兼容**：直接删除 `Store.Raw`/`Store.Scoped`、`mutate`、`useSubmit` 之类旧壳；测试随接口改；以 deep module 为唯一真相源。
2. **fail-closed 是唯一默认值**：C6 的 `Tenant`/`TenantOf` 在租户上下文缺失时返回 `ErrTenantContextMissing`；C1 的 `Admit` 地域/503 语义一行不改；C4 校验失败必须零 IO。
3. **机器码贯通**：前端错误一律保留 `IAMError.code`；`WriteResult.code` / `Notice.code` / `AuthFailure.code` 均为机器码，人可读文案单独字段；格式沿用 Envelope `error.code`。
4. **测试 replace-don't-layer**：删除旧 shallow 单测（恒 nil 桩、call-count 断言、页面手测），在 deep interface 上重写；断言可观测结果（返回码、challenge token、SQL 限定、notices）。
5. **Node 22 单测约束**：核心模块禁止运行时 `import` workspace 包（用 `import type`）；用 `const` 对象/字符串联合代替 `enum`；`node --test src/*.test.ts` 为统一脚本。
6. **Go 查询不变量**：租户条件由 `QuerySpec` 构造子 + `Store.Query` 注入；任何生产 `.Raw(` 都是回归；`System(reason)` 的 reason 必填且写入测试断言。
7. **needs_mfa 线协议未定稿**：`SdkAuthOperations` 负责把「resolve 出 needs_mfa」与「IAMError code=NEEDS_MFA」两种形态归一为 `ChallengeOrVoid`；状态机只认归一后的类型。
8. **一次性明文**：服务端只返回一次；只在 `live` 分支 reveal；demo/gap 分支不伪造明文；Modal 关闭即清空内存。

## 10. Anything UNCLEAR / 需人工确认的假设

1. **needs_mfa 后端契约（重要）**：`HANDOFF.md:142` 明确前端跳转待接入，但后端 `AuthUsecase.Login`/`ssoLogin` 的挑战态 issuance 与 `verifyMfa` 是否接受 `challenge_token` **尚未在代码中确认**。本设计假设两种常见形态并由 adapter 归一化；若后端最终选第三种，只改 `SdkAuthOperations`，状态机不动。**需评审确认后端协议**，否则 needs_mfa 端到端无法真跑通。
2. **成功态屏的状态归属**：C4 用 `AuthState.screen` 承载 `sent/done`，页面只读。若评审更希望页面自持成功态，可把 `Destination.screen` 作为 `AuthResult` 返回值交页面自行 setState——但那会把「结果去向」还回页面，削弱 depth；本设计默认 module 持有。
3. **31 vs 30 / 21 vs 19 的数量差异**：逐行核对 `store.tsx` 得 31 个写 action、21 个传 `null`；评审写 30/19。按实际代码分类，不影响结构；若评审口径不同请以代码为准。
4. **`System(reason)` 的 reason 粒度**：本设计按「调用场景」给值（`scim-token-auth`、`policy-version` 等 8 个）。若运维需要审计维度更粗/更细，改常量即可，interface 不变。
5. **`public_router.go` 的租户来源**：该端点 tenant 来自 URL 路径而非认证上下文；本设计用 `domain.WithTenant(ctx, tenantID)` 后走 `TenantOf`——即由公共端点自行声明租户。若安全评审认为公共端点不应享有租户查询语义，可改用 `System("public-branding")` + 保留手写 `tenant_id = ?`，但这会重新引入一处手写条件，需权衡。
6. **Node 版本下限**：单测依赖 Node ≥22.6 的类型剥离（当前环境 22.22.2 已验证）。若 CI 使用更低版本，需加 `--experimental-strip-types`，不引入新包。
7. **C1 迁移等价性**：`gorm_source.go` 两处从 `Raw(WithSystemCall)` 改为 `System(reason)`，行为等价（都无租户条件）。必须由 C1 原有 `service_test.go`/region 用例全绿来证明，不允许借机调整任何准入逻辑。

## 11. 交付摘要（给工程师的一句话）

> C4：把六页复制的提交事务收进 `packages/sdk-react` 的纯状态机 `AuthTransaction`，页面只 `submit(intent)` 并读 `state`，needs_mfa 挑战态与 PKCE 跳转都在 module 内，用 `node --test` + 内存 adapter 测；C5：把 `mutate` 换成 `AdminWriteModule.execute(spec)`，31 个 action 只声明领域意图，live/local-gap/demo 的模式仲裁、失效、通知、返回值与机器码全部由 module 统一返回，SCIM 明文经 `onCredential` 提取并弹窗；C6：把 `Store.Raw`/`Scoped` 删除，新增唯一 seam `Query(ctx, spec)`，`TenantOf(ctx, table)` 从结构上生成 `users.tenant_id = ?` 根治 JOIN 歧义，`System(reason)` 收口豁免，8 处 Raw 逐一迁移，C1 核心一行不动；三模块 core 先做（T01），再并行接入，最后统一回归。
