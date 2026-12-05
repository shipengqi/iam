# 第 9 轮架构深化 · 执行交接

> **归档（2026-12-05）**：13 个会话全部实施完成，10 个候选 + 11 项附带发现均已关闭并通过本地验证。现状以 [ARCHITECTURE.md](../../ARCHITECTURE.md) §15.10 与 [TODO.md](../../TODO.md) 为准；本文仅保留轮次依据与逐会话实施记录，不再作为接手清单。

> 本轮由 `improve-codebase-architecture` 于 2026-12-04 扫描产生。**全部 10 个候选 + 11 项附带发现都已承诺修复**，按本文件逐会话推进。用户已确认：一个会话实现一个条目或一组强耦合条目。

## 接手方式

1. 先看本文件的「会话总表」找到自己的编号，只读对应条目 + 「全局不变量」，**不要重扫整个仓库**。
2. 检查 `git status` 与工作区 diff。前序会话的改动可能尚未提交；保留其他工作的改动，不要覆盖。
3. 读 `GLOSSARY.md` 与相关 ADR 标题（本轮**不需要重开任何 ADR**：全部是实现没跟上已接受的规则）。
4. 按条目的「必须保持的不变量」实施。开发阶段不留兼容壳、不做旧接口兼容。
5. 跑完条目的验证命令后，在本文件对应条目下追加「实施记录」六段：对应项 / 代码缺口 / 配置与模型决策 / 修改范围 / 验证结果 / 剩余验收项。**已完成的下一次接手时跳过。**

## 全局不变量（每个会话都必须保住）

- **术语与词汇**：用 `codebase-design` 的 Module / Interface / Implementation / Seam / Adapter / Depth / Leverage / Locality，不用 component / service / API / boundary。领域名词严格用 `GLOSSARY.md`（Tenant、User Account、Authentication Context、Organization Membership、Role Assignment、Role Scope、Credential Generation、Authentication Assurance、Recovery Credential、Federated Identity Binding 等）。
- **租户准入 fail-closed 优先于可用性**：不得重新引入 `err == nil → 默认配置` 的吞错分支；DB 故障且缓存过期返回 503，不降级默认配置放行。地域判定、缓存新鲜度、失效统一由 `tenantadmission.Service` 拥有。
- **品牌草稿不可见**：公开端点只读 `tenant_brandings.config_json/version/published_at`；`draft_json/draft_version` 对 pages-web 与邮件不可见。品牌发布不改 `tenants.policy_version`。
- **托管登录页只有一份渲染实现**：`@iam/ui/branding-view` 是唯一真相源；`@iam/ui` 主入口保持纯 TS，视图走子路径导出；CSS 变量不写 `:root`，响应式必须用 `@container`。
- **翻译发生在渲染期**：不在 module 加载期调用 `t()`；语言切换后文案必须跟着变。
- **服务端是规则权威**：客户端校验只做即时反馈；`TenantConfig.Validate` / `ValidateAppPolicy` / `rbac.ValidateCondition` 保持唯一权威。
- **不新增兼容层**：直接删除旧接口、deprecated 包装与旧签名兼容。
- **验证口径**：`make test` 通过不等于外部依赖（真实 Redis / SMTP / broker / 邮件到达 / DNS / 浏览器 e2e）已验收。剩余验收项要显式写出来。

## 通用验证命令

```bash
# Go 全量 + 部署契约
make test && make check-deploy-contract && git diff --check

# 前端全量
pnpm -r typecheck && pnpm -r test

# 单包
pnpm --filter @iam/console-web test
pnpm --filter @iam/pages-web test
pnpm --filter @iam/sdk-js test
pnpm --filter @iam/sdk-react test

# Playwright（本机依赖不全时至少 --list 解析，不能把解析当执行）
pnpm --filter @iam/console-web test:e2e
pnpm --filter @iam/pages-web test:e2e
```

## 会话总表

| # | 条目 | 性质 | 依赖 | 优先级 |
|---|---|---|---|---|
| 1 | C2 托管登录链接 + 附带「加载期 `t()`」 | 安全 / 契约 | 无 | 最高 |
| 2 | C1 验证码四路径 + SDK `forgotPassword` 漏 `captcha_mode` | 安全 / 策略降级 | 无 | 最高 |
| 3 | C4 后置注入 + C6 Router 可选依赖 | 安全 / 装配完整性 | 无 | 最高 |
| 4 | C10 错误码词汇表 | Interface 形状 | 无 | 高 |
| 5 | C3 防枚举文案只覆盖 1/7 | 安全 / 信息泄漏 | #4 | 高 |
| 6 | C5 已发布品牌读取三份 | Locality | 无 | 高 |
| 7 | C7 锁定退避 Go/Lua 双实现 | Locality / 错误语义 | 无 | 高 |
| 8 | C8 四份草稿生命周期 | Locality | 无 | 中 |
| 9 | C9 角色权限非原子 + 附带 `INTENTS[].routeID` | Interface 形状 | 无 | 中 |
| 10 | 附带「策略版本列名」+「JSON 校验三套」 | 规则所有权 | 无 | 中 |
| 11 | 附带 `.iam-*` 类名 + 跨包测试读源码 | Seam 纪律 | 无 | 中 |
| 12 | 附带「可恢复资格四处」+「挑战归一化 / `recovery`」 | Locality | 无 | 中 |
| 13 | 附带「审计页合成数据」+「可删残留」 | 收尾 | 无 | 低 |

合并原则：绑定项要么共享同一批文件，要么后者依赖前者产出的 Interface。不要拆开。

---

## 会话 1 · C2 托管登录链接 + 加载期 `t()`

**对应项**：候选 2；附带发现「module 加载期调用 `t()`」。

**为什么绑在一起**：`login-page-url.ts` 同时是链接 owner 和加载期 `t()` 的发生地。C2 让 `login()` 首次真正走这个 owner，冻结在加载期的语言会直接变成用户可见的失败文案。

**文件**：
- `apps/console-web/src/oidc.ts:104-121`（`login()` 手工拼 `${config.loginBase}/login?`，含 `api_base` / `issuer`）
- `apps/console-web/src/page-links.ts:63-86`（规则 owner，与 Go 共用 `testdata/cases.json`）
- `apps/console-web/src/login-page-url.ts:23-31,104-111`（owner 门面 + 加载期 `reasons` 映射）
- `apps/console-web/src/pages/branding-page.tsx:20,55-69`（已走 owner）
- `apps/pages-web/src/App.tsx:73-98`（query 优先于 `/config.json`）
- `packages/sdk-js/src/client.ts:99-142`（identifier + password POST 到 `api_base`）

**代码缺口**：P2 批次 2 已确认「链接只带 `tenant_id` 与可选 `token`，不带 `api_base`/`issuer`」，预览按钮也照此拒绝占位域名，但真正发起登录的 `login()` 是零校验拼接；托管页又让 query 的 `api_base`/`issuer`/`client_id`/`redirect_uri` 覆盖部署配置。结果是 PKCE challenge 与租户 ID 可以被引到任意地址，凭据 POST 到 query 指定的 `api_base`，`issuer` 还被用作 authorize URL 与 ID Token 校验基准。

**必须保持的不变量**：
- 链接只带 `tenant_id` 与可选 `token`；不带 `api_base` / `issuer`；清除来源地址已有 query/hash；保留路径前缀与尾斜杠规则。
- 占位域名（`*.example.*`、`.test`、`.internal`、`.local`、私网/回环）在启动期或发信期拒绝；`localhost` / `127.0.0.1` 仅作显式本地开发覆盖。
- Go `platform/pagelinks` 与 `console-web/src/page-links.ts` 共用同一组 `testdata/cases.json`，不得拆成两套规则。
- 托管页的 `api_base` / `issuer` 只来自部署配置，query 不再提供覆盖入口。
- `t()` 只在渲染期调用；`resolveLoginPage` 的错误原因改为调用方按 code 在渲染时翻译。

**深化形状**：一个 module 拥有「托管页面链接」（路径 + 允许的 query 键 + 全部校验），预览与登录都是它的调用方。`login()` 不再自己拼 URL。

**验证**：
```bash
make check-deploy-contract
pnpm --filter @iam/console-web typecheck && pnpm --filter @iam/console-web test
pnpm --filter @iam/pages-web typecheck && pnpm --filter @iam/pages-web test
pnpm -r typecheck && pnpm -r test
```
新增/保留用例：占位域名与私网拒绝、前缀与尾斜杠、非法协议、URL 内凭据、query/hash 清理、`tenant_id` 强制、链接不带 `api_base`/`issuer`、托管页忽略 query 覆盖、语言切换后失败文案跟着变。

### 设计决议（2026-12-04 grilling 结论，Q1–Q8）

- **Q1 修复边界**：只禁 `api_base` / `issuer`；保留 OIDC 握手参数 `tenant_id`、`client_id`、`redirect_uri`、`resource`、`state`、`nonce`、`code_challenge`、`code_challenge_method`、`session_expired` 在 query 中。PKCE verifier 仍只留 console 的 sessionStorage。
- **事实纠正**：ARCHITECTURE §15.4「只注入 tenant_id 与 token」针对 `platform/pagelinks` 生成的邮件链接与 console 预览按钮，不约束 OIDC 握手跳转。真正的问题是 `pages-web/src/App.tsx:77-78` 让任意构造的 URL 用 `api_base` / `issuer` 决定凭据 POST 目标与 ID Token 校验基准。
- **Q2 seam**：扩展 `page-links.ts`，一个 module 两个操作——`resolvePageURL`（邮件/预览，只带 tenant_id + 可选 token）与 `resolveLoginRedirect`（OIDC 握手，白名单参数），共用内部 `validatePageBase`。不新建 `login-redirect.ts`。
- **Q3 失败语义**：`login()` 返回 `{ok:false, code}`，失败不跳转；调用方渲染显式错误态。不抛异常（避免 `onExpired` 的 unhandled rejection）。
- **Q4 加载期 `t()`**：删除 `login-page-url.ts` 的 `reasons` 映射，只透传 `PageLinkErrorCode`；`branding-page.tsx` 在渲染期把 code 映射到 i18n key 再调用 `t()`。
- **Q5 pages-web 收口**：彻底删除 `App.tsx` 对 `api_base` / `issuer` 的 query 读取，并修正 `runtime-config.ts` 中「URL 查询参数仍保留为单次登录的最高优先级」的注释。
- **Q6 VITE_ 兜底**：沿用 console 命名 `VITE_IAM_AUTH_BASE` / `VITE_IAM_ISSUER` / `VITE_IAM_TENANT` / `VITE_IAM_CLIENT_ID` / `VITE_IAM_REDIRECT_URI`；优先级 `/config.json` > `VITE_` > 现有默认值。
- **Q7 本地开发代理**：`apps/pages-web/vite.config.ts` 增加与 ECS nginx 同形的规则，把 `/t/[^/]+/(oauth2|api|.well-known)` 转发到 `http://localhost:8080`；本地 issuer 保持同源。
- **Q8 测试集合**：六组——白名单键、失败不跳转、预览与跳转共用校验、pages-web 忽略 query 覆盖、VITE_ 优先级、语言切换后文案变化。Go 侧共享 `testdata/cases.json` 不动。

### 实施记录（2026-12-04，会话 1 完成）

- **对应项**：候选 2 + 附带发现「加载期 `t()`」；按 Q1–Q8 决议实施。
- **代码缺口与修复**：
  - `page-links.ts` 新增私有 `assemble` 收口清 query/hash、保留路径前缀与白名单注入；对外两个操作 `resolvePageURL`（邮件/预览，只带 tenant_id + 可选 token）与 `resolveLoginRedirect`（OIDC 握手，键集合由 `LOGIN_REDIRECT_KEYS` + `OPTIONAL_LOGIN_REDIRECT_KEYS` 声明）。`api_base` / `issuer` / `code_verifier` 永远不进 URL。
  - `oidc.ts` 的 `login()` 改走 `resolveLoginRedirect`，返回 `PageLinkResult`；失败不跳转。`ConsoleSessionPort.login()` 同步该形状，`enterConsole` 用 `LoginRedirectError(code)` 把失败送进 App 的既有错误态；重试按钮在渲染期翻译 code。
  - `login-page-url.ts` 删除加载期 `reasons` 映射与 `t()` 导入，结果只带 `code`；新增纯常量 `LOGIN_PAGE_ERROR_KEYS`，`branding-page.tsx` 与 `App.tsx` 在渲染期 `t(...)`。
  - `pages-web/src/App.tsx` 删除 `api_base` / `issuer` 的 query 读取，改由 `resolvePagesOptions(params, runtime, origin)` 归并：握手参数可来自 query，认证地址只来自 `/config.json` 或 VITE_。
  - `runtime-config.ts` 修正注释，新增与 console 同名的 `VITE_IAM_*` 兜底（`loadPagesRuntimeConfig` 接受可注入 env adapter）。
  - `vite.config.ts` 增加 `/t/[^/]+/(oauth2|api|\.well-known)/` 代理，本地 issuer 保持同源。
  - `GLOSSARY.md` 新增「托管页面链接（Hosted Page Link）」术语。
- **配置/模型决策**：`api_base` / `issuer` 彻底退出 URL 契约；`client_id` / `redirect_uri` / PKCE 参数保留在握手 query（协议必需，verifier 不出 console）。`/config.json` > `VITE_IAM_*` > 默认值。未改数据库、未改迁移、未改 Go 端 `platform/pagelinks` 与共享 `testdata/cases.json`。
- **修改范围**：`apps/console-web/src/{page-links,login-page-url,oidc,console-session,api,App}.ts(tsx)`、`pages/{branding-page}.tsx` 及四个对应测试；`apps/pages-web/src/{App,runtime-config}.tsx(ts)`、`vite.config.ts` 与 `runtime-config.test.ts`；`GLOSSARY.md`；本交接文档。
- **验证结果**：`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（ui 9 / sdk-js 28 / sdk-react 45 / pages-web 26 / console-web 105）；`pnpm -r build` 两应用构建成功；`git diff --check` 干净。新增用例覆盖白名单键、失败不跳转、共享校验、query 覆盖失效、VITE_ 优先级与语言切换后文案。
- **剩余验收项**：
  - `pages-web` Playwright 全量 78 通过 / 14 失败；已用 `git stash` 对基线复测同一个 `flows.spec.ts:28`，**基线同样失败**，确认为本机既有依赖问题，非本次改动引入。浏览器 e2e 仍需在完整依赖环境补跑。
  - `go run ./packages/cli/cmd/gendeploycontract --check` 报 8 个文件 stale，包含本次完全未改动的 `apps/console-web/src/runtime-config.ts` 与部署脚本；已比对确认本次改动前后的 `pages-web/src/runtime-config.ts` 生成块逐字一致，**属既有基线漂移**，不在本会话范围内修复。
  - 未验证真实部署域名的 DNS/TLS 与邮件内链接点击（沿用 P1 1.5 的待验收项）。

---

## 会话 2 · C1 验证码四路径 + SDK `forgotPassword` 漏 `captcha_mode`

**对应项**：候选 1；附带发现「SDK 两处小缺口」中的 `forgotPassword` 漏 `captcha_mode`。

**为什么绑在一起**：都是 captcha wire 契约从请求体到权威配置的统一，跨 Go / TS 两端。

**文件**：
- `apps/auth-service/internal/usecase/auth_usecase.go:205-232`（`if captcha.ParseMode(in.CaptchaMode) == captcha.ModeBehavior`）
- `apps/auth-service/internal/handler/{loginflow.go:59-84,router.go:338-359,captcha_router.go:67-137}`
- `apps/auth-service/internal/captcha/{gate.go,captcha.go,image_generator.go,behavior_generator.go}`
- `apps/auth-service/internal/authapp/build.go:86,99,157,233,252`
- `packages/sdk-js/src/client.ts:148-159`（`forgotPassword` 第三份 captcha 映射，漏 `captcha_mode`）
- `apps/pages-web`、`packages/sdk-react` 中对应的 captcha 输入透传

**代码缺口**：`captcha.Gate.Check(ctx, Mode, Input)` 是深 module，但只有 accountrecovery 一个调用方。`/auth/login` 与 `/sso/login` 自己重写 mode 分支、坐标必填判定和错误映射，mode 取自请求体。同时 `GET /api/v1/captcha?mode=image` 的 query 覆盖是生效的（`TestCaptchaModeOverride` 断言它成立）。租户配 `behavior` 时，客户端可先领 image 挑战、再以 `captcha_mode:"image"` 提交，构成完整策略降级链。另有两个挑战端点与两个图片生成器并存：`/api/v1/auth/captcha` 限流 30/min 但不做租户准入，`/api/v1/captcha` 做准入但无限流——贵的 PNG 生成恰好没有限流。

**必须保持的不变量**：
- `captcha.Gate` 自述的不变量：「mode 由权威租户配置给出，不接受请求体自带 mode 来决定校验方式，防止降级绕过行为验证码」。请求体 `captcha_mode` 仅作传输，不参与决策。
- 验证码校验在账号查询之前完成，存在与不存在账号走同一规则；缺失/错误/过期/重放统一 400 `VALIDATION`，存储故障或未装配 gate 为 503。
- 缺失/错误/过期/重放只消费一次；存储故障不与「验证码不存在」混码。
- 租户准入在一切分支之前；地域判定不降级。
- 挑战端点必须同时有租户准入与限流。

**深化形状**：一个 captcha module 拥有「为已准入租户签发挑战」与「按权威租户 mode 校验并消费答案」两个操作。调用方交出 `*tenantadmission.Admission`，不再交 mode；三个挑战 wire 映射、两个生成器、两个挑战端点合并。

**验证**：
```bash
make test && make check-deploy-contract
pnpm --filter @iam/sdk-js test
pnpm --filter @iam/sdk-react test
pnpm --filter @iam/pages-web test
pnpm -r typecheck && pnpm -r test
```
新增/保留用例：租户配 behavior 时 body mode=image 必须被拒绝或忽略；`?mode=` 覆盖后提交行为答案；image/behavior 各自正确/缺失/错误/过期/重放；存储故障 503；零令牌写入（恢复路径）；两个挑战端点的准入与限流都被断言。

### 实施记录（2026-12-04，会话 2 完成）

- **对应项**：候选 1 + 附带发现「SDK `forgotPassword` 漏 `captcha_mode`」。
- **代码缺口与修复**：
  - `captcha.Gate` 从单一 `Check(ctx, mode, in)` 深化为两个操作：`Issue(ctx, *tenantadmission.Admission)` 与 `Check(ctx, *tenantadmission.Admission, Input)`。`Input` 不含 mode；`Gate.authoritativeMode` 是唯一 mode 读取点，`adm == nil` / 未装配实例返回 503，不猜默认 mode。
  - 删除标准库 PNG `captcha.Generator`（含点阵字模/干扰线）与 `GET /api/v1/auth/captcha`（PNG + `X-Captcha-ID` 头）整条路径；`ImageGenerator`/`BehaviorGenerator` 退为 module 内部 `imageIssuer`/`behaviorIssuer`，不再出现在调用方接口；`EncodeAnswer`/`DecodeCoordinateAnswer`/`Answer`/`ErrInvalid`/`ErrRequired` 等死代码一并删除。
  - `CaptchaRouter` 只保留 `GET /api/v1/captcha` 与 `POST /api/v1/captcha/verify`，两条端点都挂 `captcha` 限流并先经租户准入；`?mode=` 不再覆盖权威配置；admission 与 limiter 都是构造必需依赖。
  - `AuthUsecase.Login`（`/auth/login` + `/sso/login`）删除自己的 mode 分支、坐标必填判定与错误映射，改走 Gate；请求体 `captcha_mode` 仍被 `passwordLoginInput` 接收（避免 `DisallowUnknownFields` 拒绝旧客户端）但不进入领域层。`accountrecovery.CaptchaGate` port 同步改为收 Admission，`RequestReset` 不再传 mode。
  - `authapp.Build` 构造一个 `captchaGate` 供登录、找回、验证码路由共用。
  - sdk-js `forgotPassword` 补 `captcha_mode`，三条提交路径 wire 映射一致。
- **配置/模型决策**：mode 的唯一来源是 `adm.Config().Auth.CaptchaMode`；`ParseMode` 仍保留作字符串→Mode 的归一（默认 image），但只对已准入配置生效，不再用于请求体。挑战端点以 `captcha` scope（30/min）限流；准入错误 403/503 原样上抛。失败/过期/重放/缺失统一 400 `VALIDATION`（文案也统一为 `invalid or expired captcha`），不再区分「captcha required / coordinate required」。未改数据库、迁移或部署契约。
- **修改范围**：`apps/auth-service/internal/{captcha,handler,usecase,accountrecovery,authapp}` 下 Gate、两个 issuer、两个 router、登录流程、恢复服务与装配，及对应测试；`packages/sdk-js/src/client.ts` 与新增 `captcha-wire.test.ts`；`ARCHITECTURE.md` §15.9；本交接文档。
- **验证结果**：`go test`（与 `make test` 等价的 9 个包集合）中 auth-service 全部包通过，新增用例覆盖 `?mode=` 不能降级、body mode 降级被拒、`?mode=` 仍走准入、准入拒绝零写入、限流中间件挂载、存储故障 503、image/behavior 正确/错误/重放/过期。本机 `make` 不可用，故直接执行等价 go 命令。`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（ui 9 / sdk-js 30 / sdk-react 45 / pages-web 26 / console-web 105）；`git diff --check` 干净。
- **剩余验收项**：
  - `go test` 全量仍有 5 个失败，均为会话 1 已记录的既有基线漂移：`TestGeneratedTSMatchesCheckedInFile`（admincontract TS 未重生成）、`deploycontract` 的 3 个用例、`cmd/migcontract/TestCLIRunUsesPorts`（本机 `make` 缺失导致子进程 exit 127）。均未触及本次改动文件。
  - 挑战端点限流的真实 Redis 计数用例 `TestCaptchaRouterLimiterRegisteredBeforeRoutes` 需 `TEST_REDIS_ADDR`，本机未设置故跳过；已用无需 Redis 的 `TestCaptchaEndpointHasLimiter` 断言中间件挂载与 fail-closed。
  - 浏览器 e2e（`pages-web` Playwright）与真实 SMTP 发信、邮件到达仍按既有验收清单在完整依赖环境补跑。

---

## 会话 3 · C4 后置注入 + C6 Router 可选依赖

**对应项**：候选 4 + 候选 6。

**为什么绑在一起**：都是「装配完整性必须是构造期事实，不是方法体里的 nil 分支」；两者都改 `adminapp/build.go` 与测试装配。

**文件**：
- `apps/admin-apiserver/internal/service/user_service.go:34-43,71-94,99-102`
- `apps/admin-apiserver/internal/service/{user_account.go:181-192,user_events.go:30-61}`
- `apps/admin-apiserver/internal/adminapp/build.go:80-116`
- `apps/admin-apiserver/internal/handler/router.go:22-36,44-127,177-179,569-596,598-625`
- `apps/admin-apiserver/internal/handler/{branding.go:13-24,user_verification.go:26,router_test.go:124-131,router_contract_test.go:16}`
- `apps/auth-service/internal/usecase/auth_usecase.go:57-131,346-353`
- `apps/auth-service/internal/handler/router.go:177-179`

**代码缺口**：
- `assignmentScope` 在 `s.scopes == nil` 时返回 `Scope{TenantWide: true, ...}`——fail-open 授权默认。装配漏掉 `SetAssignmentScope` 就让任何组织管理员获得租户级成员分配权。
- `publish` 在 `publisher == nil` 时静默返回；生产 `build.go` 从不调 `SetEventPublisher` / `SetEventReporter`，`NewUserEventPublisher` 是纯测试 adapter——账号停用/删除/改绑的 MQ 事件在生产是关的且无信号。
- `usecase.New(Deps)` 的 nil 守卫漏了 `OrgPolicies`，而 `Deps` 注释声明「不能省略 MFA 部件」，`orgRequirement` 却是 `if u.orgPolicies != nil` 静默降级。
- `NewRouter(tenantSvc, orgSvc, userSvc, opts ...RouterOption)` + 10 个 `With*`，12 个字段里 9 个可为 nil。`getUser`/`listUsers`/`listOrgUsers` 随装配返回 `MemberView` 或完整 `managementUser`——同一个 `GET /api/v1/users/:id` 有两种不兼容 JSON 形状。`newTestRouter()` 永不注入 `WithMembers`，所以被测试的不是生产契约；`admincontract.Route` 只声明 method/path/scope，不声明响应形状。
- `markUserEmailVerified` 返回 `managementUser` 但 `LockedUntil` 永远 nil，而 `getUser` 会填——同一形状两种语义。

**必须保持的不变量**：
- ADR-0001（账号与组织成员分离）、ADR-0003（受控角色委派）：组织管理范围即使覆盖目标组织，也不足以做成员分配；必须 TenantWide 且来自权威 resolver。
- ADR-0011：无法持久记录关键身份/权限变化则操作不成功；事件投递失败必须被报告，不能静默。
- ADR-0004：无法确认当前状态时返回 503，不返回默认放行。
- 生产与测试走同一响应形状；成员读投影是用户读取的唯一响应。
- `tenantadmission.MustAdmission` 是参考形状：构造期检查，缺依赖是启动错误而不是降级请求。

**深化形状**：每个 module 一个必需依赖值、构造期检查；方法体里没有 nil 分支；测试用各 port 的内存 adapter 搭同一形状的图。

**验证**：
```bash
make test && make check-deploy-contract && go vet ./apps/admin-apiserver/... ./apps/auth-service/...
```
新增/保留用例：未装配 scope resolver 时启动失败而非 TenantWide；未装配 publisher 时启动失败或写操作失败；Router 在缺任一必需依赖时构造失败；`GET /api/v1/users/:id` 在生产与测试装配下响应形状一致；`markUserEmailVerified` 与 `getUser` 的 `LockedUntil` 语义一致。

### 实施记录（2026-12-04，会话 3 完成）

- **对应项**：候选 4（C4 后置注入）+ 候选 6（C6 Router 可选依赖），按「构造期完整性」统一收敛。
- **代码缺口与修复**：
  - `UserServiceDeps` / `UserAccountDeps` 成为唯一构造入口；`NewUserService` / `NewUserAccount` 在构造期校验全部必需 adapter，删除 `SetEventPublisher` / `SetEventReporter` / `SetRevocation` / `SetLockoutClearer` / `SetTransaction` / `SetAssignmentScope` / `SetLockoutReader` / `SetEmailVerificationRequester`。`assignmentScope`、`publish`、`Unlock`、`LockoutStates`、邮件验证请求不再有 nil 分支或未装配默认。
  - `adminapp.Build` 现在构造唯一 `service.NewUserEventPublisher(infra.Queue)` 并注入 `UserService`；`Infra` 增加必需 `Queue`，`admin-apiserver` 主程序按 `MQ_DRIVER`（默认 memory）打开并在退出时关闭。生产账号停用/删除/改绑不再静默丢事件。
  - `handler.RouterDeps` 取代 `NewRouter(three services, opts...)` + 10 个 `With*`。Tenant/Org/User/Member/ABAC/RBAC/App/Analytics/Branding/IdP/SCIM Token/IdentityMappings 都是构造必需；`Auth` / `ABACChecker` 仍是可折衷的传输策略，`Before` 是仅用于测试的受信上下文 seam。
  - `getUser` / `listUsers` / `listOrgUsers` / `markUserEmailVerified` 统一走 `memberSvc` 投影 + `writeMember` / `writeMemberPage` 填充权威 `locked_until`；删除 `managementUser` / `managementUsers` / `writeUsers` 与 `require*` 守卫。`memberRead` 的 resolver 改成 `ScopeResolver` 端口，`mapMemberError` 把 `ErrNotFound` 映射为 404。
  - `usecase.New(Deps)` 把 `OrgPolicies` 纳入构造期检查；删除 `NewAuthUsecase` 与 `SetChallengeStore` / `SetFactorReader` / `SetOrgPolicyReader`，`decide` / `orgRequirement` 不再有 nil 降级；`Login` 不再因缺挑战 store 静默跳过 MFA。
  - 新增 `internal/testsupport`：admin 侧提供 TenantWideScope、MemberStore、noop publisher/reporter/clearer/lockouts/verification/transaction/UOW/identity mappings 与完整 deps 构造器；auth 侧提供 PasswordTOTPFactors、BaselineOrgPolicy、empty user store 与完整 usecase/router 构造器。测试与生产跨同一 seam。
- **配置/模型决策**：新增 admin `MQ_DRIVER` 启动输入（与 auth-service 同名同默认），`Queue` 从可选变必需；未改数据库、迁移、`policy_version` 规则或 `admincontract.Route`。`Before` 不是运行时能力，只是测试注入受信上下文的 seam。Auth / ABACChecker 的中间件语义不变。
- **修改范围**：`apps/admin-apiserver/internal/service/{user_service,user_account,user_lockout,user_verification,member_service,member_read}.go`、`handler/{router,user_view,user_verification,branding,federation_config}.go`、`adminapp/build.go`、`cmd/admin-apiserver/{config,main}.go`；`apps/auth-service/internal/usecase/auth_usecase.go`；两侧 `internal/testsupport/`；相关测试约 40 个文件；本交接文档。
- **验证结果**：`go test` 覆盖两侧服务全部包通过（admin 15 包 / auth 29 包）；`go vet ./apps/admin-apiserver/... ./apps/auth-service/...` 干净；`git diff --check` 干净。新增断言覆盖缺 scope resolver / publisher / challenge store / Router 必需依赖时构造失败，`GET /users/:id` 与邮箱确认响应同为 MemberView 且 `locked_until` 一致，成员读 404 映射，MFA 依赖读失败 503。全量 `make test` 等价命令仍有 5 个既有基线失败（`migcontract` 1、`admincontract` TS 1、`deploycontract` 3），均为会话 1/2 已记录的生成物漂移，未触及本次改动。
- **剩余验收项**：
  - `go run ./packages/cli/cmd/gendeploycontract --check` 仍报既有基线 stale（部署脚本、values、env 示例、两端 runtime-config.ts）；`MQ_DRIVER` 已在 env 示例中存在，本次未新增漂移。
  - 真实 RabbitMQ/Kafka 下的用户变更事件投递、`broker` 故障与 reporter 告警需在完整依赖环境验收；本地只跑 memory queue 与 fail-closed 断言。
  - 浏览器 e2e、真实 SMTP / 邮件到达沿用既有验收清单，本会话未覆盖。

---

## 会话 4 · C10 错误码词汇表

**对应项**：候选 10。是会话 5 的前置。

**文件**：
- `packages/sdk-js/src/oauth.ts:21,41-43`
- `packages/sdk-js/src/envelope.ts:70`
- `packages/sdk-js/src/session.ts:64-67,172-174`
- `apps/console-web/src/{write-transaction.ts:32,57,62,origins.ts:20,console-error.ts:16-27}`
- `apps/pages-web/src/login-error.ts:14-25`

**代码缺口**：四个生产者（`oauth.ts` 的 `invalid_grant → UNAUTHORIZED`、5xx → `STATE_UNAVAILABLE`；`envelope.ts` 服务端 code 透传；`write-transaction.ts` 的 `${intent}.FAILED/.OK`；`origins.ts` 的 `${COLLECTION}.LOAD_FAILED`）产出的都是 `string`，被两张互不相识的映射消费（`console-error.ts` 认 3 个、`login-error.ts` 认另外 3 个）。已经漂移：`session.ts:64-67` 的 `isCredentialError` 仍测 `"INVALID_GRANT"`，而 `oauth.ts:21` 早已映射成 `"UNAUTHORIZED"`——死分支；`session.ts:172-174` 的 `isUnauthorized` 要求恰好 `"UNAUTHORIZED"`，但 `envelope.ts:70` 透传，401 带别的 code 就静默跳过 refresh-and-retry。

**必须保持的不变量**：不把服务端 message 当未认证 UI 文案（会话 5 会消费本 module 的安全文案映射）；401 refresh-and-retry 不能因 code 变体静默跳过；`TokenSession` 的单飞与 `onExpired` 语义不变。

**深化形状**：一个 module 拥有 code 词汇表（声明式联合）与 code →（重试？重登？安全文案？）映射；`readIAMError` 返回该联合，两处 `switch` 消失。

**验证**：
```bash
pnpm --filter @iam/sdk-js test && pnpm --filter @iam/sdk-react test
pnpm -r typecheck && pnpm -r test
```
新增用例：`INVALID_GRANT` 经 oauth 映射后仍被 credential-error 判定命中；401 带非标准 code 仍触发 refresh-and-retry；新增/未知 code 在编译期或运行时被显式处理。

### 实施记录（2026-12-05，会话 4 完成）

- **对应项**：候选 10（C10 错误码词汇表），会话 5 的前置。
- **代码缺口与修复**：
  - 新建 `packages/sdk-js/src/error-code.ts` 作为 code 语义的唯一 owner：`IAM_ERROR_CODES` 声明式联合（含 `${intent}.FAILED` / `${COLLECTION}.LOAD_FAILED` 派生态）+ `errorClassOf` 把任意 code 归入 8 个有限语义类别，`satisfies Record<KnownIAMErrorCode, IAMErrorClass>` 让新增 code 漏登记语义时编译期报错；未知/派生 code 运行期显式落 `other`。
  - TokenSession 两处漂移一起消除：`isCredentialError`（曾测死分支 `INVALID_GRANT`）与 `isUnauthorized`（要求恰好 `UNAUTHORIZED`）删除，改调 `isCredentialFailure` / `isAuthenticationFailure`。判定规则「语义优先、未知看 status」：已登记 code 按语义（故 `NEEDS_MFA` 即使带 401 也不刷新、`FORBIDDEN` 不刷新、`STATE_UNAVAILABLE` 503 不重登），未登记 code 以 HTTP 401 兜底触发 refresh-and-retry。
  - `IAMError` / `IAMErrorView` 增加 `status?`，`requestEnvelope` 与 `requestOAuth` 透传 `response.status`——这是「401 带非标准 code 仍能刷新」的权威信号来源；`readIAMError` 对 IAMError 实例与 plain object 都读 status。
  - `console-error.ts` 的 `describeConsoleError` switch 改为 `Record<IAMErrorClass, i18nKey|null>` 查表；`login-error.ts` 的 `loginErrorKey` switch 改为消费 `publicTextClass` + `Record<PublicTextClass, MessageKey>`。两处 switch 消失，安全文案类别由 module 决定、具体 key 仍由各 app 在渲染期映射。
- **配置/模型决策**：module 不持有任何 app 的 i18n key、不在加载期翻译（沿用全局不变量）；服务端 message 只在 `validation` / `other` 类别展示，未认证 UI 四类文案均不泄露账号存在性。未改数据库、迁移、部署契约，未改 Go 端 `platform/response` 的权威码表（TS 词汇表与其对齐）。`IAMErrorCode` 保留 `(string & {})` 开放尾，服务端新增 code 不会被类型系统拒绝，但落 `other` 后由 status 兜底。
- **修改范围**：新增 `packages/sdk-js/src/error-code.ts` 与 `error-code.test.ts`；修改 `packages/sdk-js/src/{envelope,oauth,session,index}.ts`、`session.test.ts`、`apps/console-web/src/console-error.ts`、`apps/pages-web/src/login-error.ts`；本交接文档。
- **验证结果**：`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（ui 9 / sdk-js 38（新增 7+1 用例）/ sdk-react 45 / pages-web 26 / console-web 105）；`git diff --check` 本范围干净。新增用例覆盖：词汇表穷举、`INVALID_GRANT` 经 OAuth 映射后仍命中凭证失效、401 非标准 code 走完整 `request()` 链路触发一次刷新重试、认证未完成/越权/503 不刷新、未认证文案按语义分流。
- **剩余验收项**：无本会话专属剩余项；浏览器 e2e 与真实部署环境仍沿用会话 1 已记录的既有验收清单。

---

## 会话 5 · C3 防枚举文案只覆盖 1/7

**对应项**：候选 3。依赖会话 4。

**文件**：
- `apps/pages-web/src/login-error.ts:1-26`
- `apps/pages-web/src/pages/{Login,Mfa,Register,Passkey,ForgotPassword,ResetPassword,VerifyEmail}.tsx`
- `packages/sdk-react/src/auth-transaction.ts:130-135`

**代码缺口**：`login-error.ts` 声明「不把服务端 message 放到未认证 UI」，只有 `Login.tsx:49` 用。其余 6 处直接渲染 `state.error.message`。而 `messageOf` 在 i18n key 缺失时回落 `readErrorMessage(error, ...)` = 服务端原文，所以 `AuthState.error.message` 本身就能带服务端文案。最需要防枚举的三个端点（forgot-password / register / resend-verification，P2 批次 0 加固的对象）恰好都在泄漏。

**必须保持的不变量**：
- 公开响应不泄露账号存在性、停用状态、恢复渠道有无；不同账号状态的公开响应一致。
- 账号无关的验证码错误可以反馈，账号状态仍保持统一响应。
- 已发布品牌的登录页文案规则不变；i18n key 全覆盖中英文。

**深化形状**：状态机（或它拥有的错误投影 module）产出未认证调用方唯一可见的文案，按 code 分流；`AuthFailure` 不再携带服务端派生 message。`login-error.ts` 这个 26 行浅 helper 删除。

**验证**：
```bash
pnpm --filter @iam/sdk-react test && pnpm --filter @iam/pages-web test
pnpm -r typecheck && pnpm -r test
pnpm --filter @iam/pages-web test:e2e
```
新增用例：7 个入口在账号存在/不存在/停用/无恢复渠道下的公开文案完全一致；错误响应不含服务端原文；i18n key 双语齐全。

**实施记录**：

- **对应项**：候选 3（C3 防枚举文案只覆盖 1/7），会话 4 之后执行。

- **代码缺口**：`AuthFailure.message` 由 `messageOf` 计算，i18n key 缺失时回落 `readErrorMessage` = 服务端原文；7 个入口中只有 `Login.tsx` 经 `login-error.ts` 按 code 分流，其余 6 处直接渲染 `state.error.message`，forgot-password / register / resend-verification 三个防枚举敏感端点全部泄漏。

- **配置与模型决策**：
  - 新增 `packages/sdk-react/src/auth-failure.ts` 作为失败投影 deep module：`failureKeyOf(code, intent)` 是唯一入口，复用 `sdk-js` 的 `publicTextClass` 做语义分流，锁定/限流/不可用跨入口共用同一组安全 key，其余 code（含未登记的 401 变体与 `VALIDATION_ERROR`）落意图通用 key。服务端 message 在 module 边界被丢弃。
  - `AuthFailure` 从 `{ code, message }` 改为 `{ code, key: MessageKey }`；`MESSAGE_KEYS` 补齐三条安全文案 key，`AUTH_MESSAGE_KEYS` 类型收窄为 `readonly MessageKey[]`，既有 pages-web `i18n.keys.test.ts` 自动获得双语覆盖检查。
  - 翻译移到渲染期：`AuthEffects.t`、`IamProviderProps.t`、`BoundAuth`、`createMemoryEffects.translations`、`readErrorMessage` 全部删除，宿主只需 `t(state.error.key)`。无兼容壳。

- **修改范围**：新增 `auth-failure.ts` / `auth-failure.test.ts`；删除 `pages-web/src/login-error.ts` 与其测试；7 个页面统一改用 `t(state.error.key)`；改 `auth-transaction.ts`、`ports.ts`、`messages.ts`、`error-normalize.ts`、`browser-effects.ts`、`memory-effects.ts`、`react.tsx`、`App.tsx`、`sdk-js/error-code.ts` 注释、`auth-transaction.test.ts`、`pages.thin.test.ts`（PAGES 补 VerifyEmail，禁 `state.error.message`）。

- **验证结果**：新增 5 个投影用例——覆盖全部 12 种 intent 的账号存在/不存在/停用/无恢复渠道 code 一致性、三类安全文案跨入口一致、投影 key 全在登记集合、失败对象仅有 `{code,key}` 且不含服务端原文、同一 code 下不同账号状态响应逐字相同。`pnpm --filter @iam/sdk-react test`（50/50）与 `pnpm --filter @iam/pages-web test`（23/23）通过；`pnpm -r typecheck` 全绿；`pnpm -r test` 全绿。

- **剩余验收项**：`pnpm --filter @iam/pages-web test:e2e` 因工具审批超时未执行，需在下一会话补跑；e2e 中「登录失败」断言与新投影输出一致（未被改动），但仍需实际浏览器验证。

---

## 会话 6 · C5 已发布品牌读取三份

**对应项**：候选 5。

**文件**：
- `apps/auth-service/internal/handler/public_router.go:17-27,71-110,147-155`
- `apps/auth-service/internal/tenantbranding/reader.go:16-79`
- `apps/admin-apiserver/internal/service/branding_service.go:32-71,224-251`
- `packages/go/platform/mail/template.go:30-38`

**代码缺口**：`tenantbranding.Reader` 存在，但同进程的 `public_router.go` 绕过它直接 `Where("published_at IS NOT NULL").Order("version DESC").First(&row)`，用自己那份 `BrandingView`（`Login any`，admin 严格校验过的 `showRegister`/`showForgotPassword` 在公开路径完全不被校验）。admin 侧是第三份 `brandingConfig`/`BrandingView`。默认品牌字面量（`"Workforce ID"` / `"IAM"` / `"© 2026 IAM"` / `"#FFE3D6"`）复制 3 份，「空字段回落默认」的 4 行循环复制 3 份，行选择谓词写 2 遍，注释只声称「与…保持一致」，无任何断言守护。错误策略与同进程的 `tenantadmission` 相反：那边任何错误 fail-closed，这边任何错误（含 DB 不可用）静默回落默认品牌，恢复邮件会带错品牌发出去。

**必须保持的不变量**：
- 公开端点只读已发布列；草稿对 pages-web 与邮件不可见。
- 品牌发布不递增 `tenants.policy_version`（品牌不改授权）。
- 品牌色只接受 `#RRGGBB` 形式（以现有 `platform/mail` 的规则为准），否则回落默认色；品牌文字必须转义。
- 语言优先级：用户偏好 → 租户已发布 locale → 默认中文。
- 渲染失败不产生误导成功事实；DB 故障不能被当成「租户没配品牌」。

**深化形状**：一个品牌 module 拥有已发布品牌的读取（行谓词、wire 类型、默认值、逐字段回落、错误语义），是唯一触碰 `tenant_brandings` 的地方；公开端点、邮件渲染、admin 草稿/发布都经它。

**验证**：
```bash
make test && make check-deploy-contract
```
新增用例：三处默认值与 wire 类型由同一声明派生（漂移测试）；DB 故障返回显式错误而不是默认品牌；草稿不泄漏；跨租户无品牌串用；公开路径的 `showRegister`/`showForgotPassword` 被校验。

### 实施记录（2026-12-05，会话 6 完成）

- **对应项**：候选 5（C5 已发布品牌读取三份）。
- **代码缺口**：`public_router.go` 自己写 `published_at IS NOT NULL` 行谓词与 `BrandingView{Login any}`；`auth-service/internal/tenantbranding` 是第二份 wire 类型、默认值与逐字段回落；admin `branding_service.go` 是第三份 `brandingConfig`/`BrandingView` 与回落循环。四个品牌字面量散在三处，`mail.DefaultBrand` 只是其中一份却无人声称是 owner；三处遇 DB 故障一律静默回落默认品牌，恢复邮件因此可能带错品牌发出；公开路径的 `showRegister`/`showForgotPassword` 是 `any`，未经任何校验。
- **配置与模型决策**：新建 `packages/go/platform/tenantbranding` 作为已发布品牌的唯一 module，对外只暴露 `Reader.Published(ctx, tenantID) (Config, error)` 与默认/归一函数。`Config` 内嵌 `mail.Brand`，四个文字/颜色字面量只在 `mail.DefaultBrand` 声明，wire 形状、逐字段回落、颜色规则、行谓词与错误语义都收在 module 内；`mail.ValidBrandColor` / `Brand.Normalized` 让颜色规则只有一份。无已发布行返回默认品牌；DB 故障、租户上下文不匹配、已发布配置损坏一律返回错误——公开端点 503、邮件取消投递并记为失败，不产生误导成功事实。`NewGormReader(db.QueryPort)` 让生产 `*db.Store` 与测试替身走同一条读取规则；`BindTenant` 拒绝跨租户上下文。写方向仍由 admin 做严格白名单/长度/URL 校验，归一化复用同一 module。未改数据库、迁移、`policy_version` 规则或部署契约。
- **修改范围**：新增 `packages/go/platform/tenantbranding/{brand,reader,brand_test,reader_test}.go`；删除 `apps/auth-service/internal/tenantbranding/`（旧 `Reader.Get` 静默回落实现与测试）；改 `platform/mail/template.go`（JSON 标签 + 单一颜色规则 + 归一方法）、`apps/auth-service/internal/{accountrecovery/service,authapp/build,handler/public_router}.go` 与三个测试文件、`apps/admin-apiserver/internal/service/branding_service.go` 与其测试、`GLOSSARY.md`、`docs/ARCHITECTURE.md` §15.3、本交接文档。
- **验证结果**：`go test` 覆盖 tenantbranding / mail / auth handler / accountrecovery / authapp / admin service 全部通过，`go vet` 上述包干净；全量 12 个 workspace 模块仅剩会话 1/2 已记录的 5 个基线失败（`migcontract` 1、`admincontract` 1、`deploycontract` 3），均为生成物漂移，未触及本次改动。`git diff --check` 干净。新增用例覆盖：默认值三处漂移、wire 键集合单一声明、草稿不泄漏、跨租户不串用、显式 false 保留、非法颜色回落、未知字段拒绝、DB 故障显式错误、公开端点 503 且不回传默认品牌、发布配置损坏即失败、品牌发布不改 `policy_version`。
- **剩余验收项**：四个真实 SQL 用例（`TestPublishedUsesPublishedColumnsOnly` / `FallsBackWithoutPublishedRow` / `DoesNotCrossTenants` / `RejectsCorruptPublishedConfig`）因本机未设 `B1_DB_DSN` 被跳过，需在已迁移数据库环境补跑；不依赖 DB 的读写错误、租户隔离与漂移断言已本地覆盖。真实 SMTP 发信、邮件到达与浏览器 e2e 沿用会话 1 的既有验收清单，本会话未覆盖。

---

## 会话 7 · C7 锁定退避 Go/Lua 双实现

**对应项**：候选 7。

**文件**：
- `apps/auth-service/internal/lockout/{lockout.go:39-49,53-71,90-153,redis_store.go:32-69,128-169,redis_store_test.go:13-25}`
- `apps/auth-service/internal/usecase/auth_usecase.go:380-397`
- `apps/auth-service/internal/authapp/build.go:87-88`

**代码缺口**：退避公式 `round=(failures-max)/max+1; duration=base*factor^(round-1)` 封顶 `MaxLock`，在 `lockUntil` 与 `recordAndLockScript` 各写一遍，注释只声称「一致」，时间源还不同（进程 `time.Now()` vs Redis `TIME`）。所有 `lockout.Service` 单测用 `NewMemoryStore()` 走 Go 非原子路径（`redis_store_test.go` 无 `TEST_REDIS_ADDR` 即 `t.Skip`），生产是 `RedisStore` 走 Lua——`make test` 默认完全不覆盖生产退避逻辑。`RecordFailure(ctx, key, overrides ...Policy)` 的变参 + `overrides[0].MaxFailures > 0` 守卫是隐式约定；可选 `AtomicStore` 靠运行时类型断言发现。`recordFailure` 用 `_, _, _ =` 吞掉全部错误，Redis 故障时失败计数静默停止，而 `Check` 是 fail-closed。

**必须保持的不变量**：
- ADR-0004：无法确认当前状态时返回 503；读写错误模式对称，不吞 Redis 错误。
- 未认证端点不暴露账号存在性与精确解锁时间；管理员端 `locked_until` 走 admin API。
- 时间源统一，亚秒不被 `int64(duration/time.Second)` 截断。
- 策略作为必需值随调用传入，不用变参 + 隐式守卫。

**深化形状**：store 拥有整条规则（只有一份实现）；module 的 interface 变成「按此策略记一次失败 / 读状态」，没有可选能力发现；两个 adapter（Redis / 内存）走同一份规则，测试覆盖生产语义。

**验证**：
```bash
make test && go test ./apps/auth-service/internal/lockout/... -v
```
新增用例：Go 与 Lua 在同一组策略下产生相同退避序列；Redis 故障时 `RecordFailure` 返回错误而非静默；亚秒 TTL 不截断；两条 adapter 的契约测试共用同一组用例。

### 实施记录（2026-12-05，会话 7 完成）

- **对应项**：候选 7（C7 锁定退避 Go/Lua 双实现）。
- **代码缺口与修复**：
  - `lockout` 收敛为深 module：`Service` 拥有退避规则（`lockUntil`）、到期归零、失败计数推进与错误语义；`Backend` seam 只有 `Load`（状态 + 后端权威时间）、`CompareAndSwap`（token CAS + 绝对到期时间）与 `Clear`。删除 `AtomicStore` 可选能力发现和 `Store.RecordFailure(ctx,key,until)` 原始写入接口；`Policy` 成为 `RecordFailure` 的必需值，变参覆盖与 `overrides[0].MaxFailures > 0` 守卫一并消失。
  - 退避规则只在 Go 中实现一次；Redis 的 Lua 脚本退化为字段搬运与 token CAS，不再含 `round` / `factor` / `baseSec` / `HINCRBY`，由 `TestRedisScriptOwnsNoBackoffRule` 守护。时间源统一为 `Load` 返回的权威时间（Redis `TIME` / 可注入内存时钟）；到期时间按秒+微秒传递避开 Lua number 精度问题，TTL 由 Service 按同一时间算出绝对到期点并走 `PEXPIREAT`，亚秒不再被 `int64(duration/time.Second)` 截断。
  - 删除 `_, _, _ =` 吞错：计数写入、清零、状态读取失败统一映射 503（`response.CodeStateUnavailable` 且保留 Cause）；`AuthUsecase.Login` 的三条失败路径与成功后的清零路径都上抛，账号存在/不存在仍得到同一条公开错误。gRPC 侧 `LockoutStore` 在构造期要求 `Check` + `Clear`，删除请求期类型断言。
  - 新增 `contract_test.go`：同一组用例驱动 `MemoryBackend` 与 miniredis 中真实 Lua（退避序列、过期归零、亚秒 TTL、stale token CAS）；原 Redis 用例保留为 `TEST_REDIS_ADDR` 可选集成测试。新增 usecase 用例证明写/清失败即 503 且不形成枚举 oracle。所有调用点改用 `NewMemoryBackend` / `NewRedisBackend` / `DefaultRetention`。
- **配置/模型决策**：`miniredis v2.5.0+incompatible` 作为测试依赖进入 auth-service `go.mod` / `go.sum`（含 gopher-json / redigo / gopher-lua 间接项）。未改数据库、迁移、`policy_version`、对外 wire 契约或部署契约。Redis 状态字段改为 `failures / until_sec / until_usec / token`，旧 key 形状不保留兼容壳（开发阶段）；未认证响应仍不带账号存在性或精确解锁时间。
- **修改范围**：重写 `apps/auth-service/internal/lockout/{lockout,redis_store}.go`；新增 `contract_test.go`，重写 `lockout_test.go` / `redis_store_test.go`；改 `authapp/build.go`、`usecase/auth_usecase.go`、`grpcserver/{server,lockout_read}.go` 与约 24 个装配/测试调用点；`go.mod` / `go.sum`；本交接文档。
- **验证结果**：`go test ./apps/auth-service/...` 全部包通过；`go vet ./apps/auth-service/...` 干净；`go mod verify` 全部模块通过；`git diff --check` 干净。全量 `make test` 等价命令仍只有会话 1/2 已记录的 5 个基线失败（`migcontract` 1、`admincontract` 1、`deploycontract` 3）。新增用例覆盖两条 adapter 的相同退避序列、亚秒 TTL、过期归零、stale token 不复活、后端错误 503 与防枚举一致性。
- **剩余验收项**：真实 Redis（`TEST_REDIS_ADDR`）下的三个集成用例本机跳过，需在连通环境补跑；多实例 token CAS 竞争与 `PEXPIREAT` 行为可在该环境再确认一次；浏览器 e2e、真实 SMTP / 邮件到达沿用既有验收清单。

---

## 会话 8 · C8 四份草稿生命周期

**对应项**：候选 8（含其中「双重报错」小项）。

**文件**：
- `apps/console-web/src/{use-tenant-policy.ts,use-abac-policies.ts,use-org-mfa-policy.ts,use-branding.ts}`
- `apps/console-web/src/{console-read.ts,collections.ts,console-error.ts,origins.ts,write-transaction.ts}`
- `apps/console-web/src/pages/orgs-page.tsx:51,94`

**代码缺口**：四个 hook 各 60–116 行同一「读自己 + 草稿 + 存」生命周期；三个（`use-tenant-policy` / `use-abac-policies` / `use-org-mfa-policy`）直连 `api.*` 并各自重抄 `messageOf`，绕过 `console-error.ts:10-27`，因此没有 `FORBIDDEN`/`UNAUTHORIZED`/`STATE_UNAVAILABLE` 分流，直接显示服务端原文。来源、错误、重试对 `origins.ts`/`collections.ts` 不可见——`LoadedCollection` 没有 `policies` 成员，尽管 `data.ts:202-205` 声明了；`orgs-page.tsx:51` 与 `:94` 在同一页走两条读路径。`write-transaction.ts:58,64` 已 `effects.notify(...)`，四个 hook 又把同一失败写进内联 error，保存失败同时出 toast 和段落。

**必须保持的不变量**：
- 服务端是规则权威；客户端校验只做即时反馈。
- 保存失败保留草稿与服务端基准；未编辑字段原样保留。
- 写后失效仍由既有 `policy_version` / 集合 invalidation 链路触发。
- `tenant-policy.ts`（298 行、interface 只有 `load`/`save`）是参考形状，不要拆回小 helper。

**深化形状**：一个 module 拥有「有服务端基准的集合 + 本地草稿 + 一个写意图」，把自己的集合声明进 `LoadedCollection` 从而免费获得 origins / errors / retry；hook 退成 ~10 行视图。

**验证**：
```bash
pnpm --filter @iam/console-web typecheck && pnpm --filter @iam/console-web test
pnpm -r typecheck && pnpm -r test
```
新增用例：三集合的来源与错误出现在 origins/errors 中；`FORBIDDEN`/`UNAUTHORIZED`/`STATE_UNAVAILABLE` 分流生效；保存失败只报一次（toast 或内联，二选一）；草稿与基准保持。

### 实施记录（2026-12-05，会话 8 完成）

- **对应项**：候选 8（C8 四份草稿生命周期，含「双重报错」小项）。
- **代码缺口与修复**：
  - 新建 `draft-collection.ts` 深 module：一个实例拥有「服务端基准 + 本地草稿 + 一个写意图」的完整生命周期（装载、投影、编辑、即时校验、保存、发布、来源、错误、重试、generation 失效保护）。对外只暴露 `snapshot / subscribe / load / update / save / publish / retry`；四个 adapter（load / project / patch / write，publish 可选）由调用方注入。
  - 新建 `use-draft-collection.ts` React adapter：spec 用 ref 固定，module 只构造一次；任意 notice / 全量重载不再冲掉正在编辑的草稿。`useSyncExternalStore` 消费稳定快照引用。
  - 四个 hook 退成领域声明：`use-tenant-policy` 保留 `tenant-policy.ts` 的 load/save 深 module 并把校验导出为 `validate` 走即时反馈；`use-abac-policies` 把 create/save/remove 作为 `save(operation)` 的命令载体，列表由服务端权威重读；`use-org-mfa-policy` 归一与因子切换进 spec；`use-branding` 复用 `branding-editor` 的字段规则与 dirty 判定，save/publish 两个意图都经 module。
  - **来源 / 错误 / 重试接进同一 seam**：`LoadedCollection` 增加 `policies` / `abac` / `orgMfa`，`data.ts` 的 `DATA_COLLECTIONS` 与 `collections.ts` 的 `COLLECTION_LABELS` 补齐成员，`origins.ts` 的 `resolveOrigins` / `resolveLoadErrors` / `OriginLoadResults` 覆盖三集合。module 用 `declaredErrors` + `resolveLoadErrors` 产出按集合归属的 errors，用 `resolveOrigins` 产出 origin，用 `describeConsoleError` 做 FORBIDDEN / UNAUTHORIZED / STATE_UNAVAILABLE 分流——三个 hook 里重抄的 `messageOf` 全部删除。
  - **双重报错**：`write-transaction.ts` 已 notify 成功 / 失败；module 的 `save` / `publish` 失败时既不写内联 error，也吞掉 adapter 抛出的 `WriteResult`，只返回 `false`。内联 error 只承载客户端即时校验与本集合读取分流文案。`orgs-page.tsx` 的 OrgMfaPanel 改走 `CollectionErrors`，与页面 orgs 集合共用同一错误展示 seam。
- **配置 / 模型决策**：写后刷新统一为「重新装载服务端基准」而非用写返回值替换草稿——草稿集合不在 `console-read` 全量计划中，基准必须在 module 内回到服务端最新值；写后失效仍由既有 `policy_version` / 集合 invalidation 链路在服务端触发，客户端只是把基准重新投影。ABAC 列表不由本地草稿编辑，服务端是唯一权威。`spec.validate` 只做即时反馈，服务端校验仍是唯一权威。新增三个集合只作草稿身份，不进 `ALL_COLLECTIONS` 全量加载计划。未改数据库、迁移或部署契约。
- **修改范围**：新增 `apps/console-web/src/{draft-collection,draft-collection.test,use-draft-collection}.ts`；重写四个 hook；改 `tenant-policy.ts`（导出 `validate`）、`origins.ts`、`collections.ts`、`data.ts`、`pages/orgs-page.tsx`、`collections.test.ts`；本交接文档。
- **验证结果**：新增 7 个 module 契约用例（三集合来源与错误归属、三类错误分流、失败只报一次、草稿与基准保持、写成功重载、即时校验不发写意图、订阅语义）+ 1 个集合声明用例。`pnpm --filter @iam/console-web test` 113/113 通过（原 105）；`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿；`git diff --check` 干净。
- **剩余验收项**：浏览器 e2e（console-web Playwright）需完整依赖环境补跑；本会话未触碰真实后端，`policies` / `abac` / `orgMfa` 三条读取路径的真实 HTTP 行为（尤其组织 MFA 的 orgID 切换与 ABAC 写后列表刷新）仍需在联调环境确认。既有 5 个 Go 生成物漂移基线失败与会话 1 已记录项不变。

---

## 会话 9 · C9 角色权限非原子 + `INTENTS[].routeID`

**对应项**：候选 9；附带发现「生成契约接了 80%：`INTENTS[].routeID` 在 TS 侧完全未被引用」。

**文件**：
- `apps/console-web/src/pages/roles-page.tsx:31-42`（自己算 added/removed，两个 `void` 写意图不 await）
- `apps/console-web/src/http-write-port.ts:72-88`（各自 `for (const code of ...) await api.grantPermission(...)`，40 分支 switch）
- `apps/console-web/src/write-transaction.ts:54`（每个 intent 各触发一次 `effects.invalidate()`）
- `apps/console-web/src/admin-contract.generated.ts:99-100`

**代码缺口**：`ROLE_PERMISSIONS_SAVE` / `ROLE_PERMISSIONS_REVOKE` 作为两个 intent 是 pass-through；adapter 再把每个 intent 扇出 N 次。第 3 个 grant 失败时前 2 个已生效、revoke 未执行，页面拿不到合并结果，而 `roles-page.tsx:21-23` 的 effect 会在重载后静默重置草稿。两次 `invalidate()` 全量重载相互竞争，两条通知。另：`INTENTS[].routeID` 在 TS 侧完全未被引用，intent → route 绑定仍由 `http-write-port.ts` 的 40 分支 switch 手工推导，契约只接了 80%。

**必须保持的不变量**：服务端 `policy_version` 递增与权限收回的即时性不变（ADR-0004）；无权限/保存失败不显示成功；`admincontract` 仍是跨语言单一 owner，`gen-contract` 生成结果不手改。

**深化形状**：一个 intent 表达目标集合（「把角色权限设为 X」），写 module 拥有差集、排序，以及服务端无法原子时如何报告；`routeID` 成为生成的 intent → route 绑定的唯一来源。

**验证**：
```bash
make gen-contract && git diff --exit-code
pnpm --filter @iam/console-web typecheck && pnpm --filter @iam/console-web test
pnpm -r typecheck && pnpm -r test
```
新增用例：一次保存只触发一次 `invalidate()`；部分失败有明确结果且草稿不重置；`routeID` 生成物与 adapter 的路由绑定无漂移。

### 实施记录（2026-12-05，会话 9 完成）

- **对应项**：候选 9（C9 角色权限非原子）+ 附带发现「`INTENTS[].routeID` 在 TS 侧完全未被引用」。
- **代码缺口与修复**：
  - 跨语言契约把 `ROLE_PERMISSIONS_SAVE` / `ROLE_PERMISSIONS_REVOKE` 合并为单一 `ROLE_PERMISSIONS_SET`：一个 intent 表达目标集合，`routeID` 为主路由（`grantPermission`），`AlsoRouteIDs` 声明服务端无法原子替换时需要的第二条路由（`revokePermission`）；`AllRouteIDs()` 与生成的 `routeIDs` 是完整绑定。两条 route 的 `Intent` 都指向新 intent，Go 侧断言 39 个 intent / 6 个 local-only / 每条绑定路由都声明该 intent。
  - 新建 `role-permissions.ts` 深 module：拥有差集、确定性排序（先授予后撤销）、code→permission_id 解析与逐步提交；部分失败返回 `PartialWrite`（已提交、未提交、失败 operation 与 code），不吞错、不说成功。HTTP adapter 不再按 intent 做 40 分支 switch，而是用生成的 `routeID` / `routeIDs` 查 `ROUTE_EXECUTORS` 表，`satisfies Record<LiveRouteID, RouteExecutor>` 让漏绑/多绑在编译期失败；角色权限的两个原语也从同一张表按生成的 routeID 取出。
  - `write-transaction.ts` 统一处理 `PartialWrite`：`${intent}.PARTIAL` 错误码、一条 error 通知、一次 `invalidate()`（服务端状态已变，基准必须回到权威值），不暴露一次性凭证；成功路径仍是单次失效与单次成功通知。
  - `roles-page.tsx` 改为一次异步 `setRolePermissions(id, current, target)`：页面不再自算 added/removed，也不再并发触发两个 `void` 写意图；保存后由 `heldRoleRef` 持有草稿，`acknowledgedRef` 只在服务端基准追上目标后释放；部分失败显示明确条数且草稿保留，切角色才重置。保存期间禁用按钮，避免用陈旧基准重试导致重复授予。
- **配置/模型决策**：服务端没有原子替换端点，本轮不新增后端接口；`policy_version` 仍由每次 grant/revoke 在服务端 UoW 内递增，权限即时收回的语义不变。契约以 `routeID`（主）+ `routeIDs`（全）表达一意图多路由，local-only 仍为空；生成物只由 `go run ./packages/go/platform/admincontract/cmd/gen-ts` 产出，未手改。未改数据库、迁移、部署契约或后端 handler/seed。
- **修改范围**：`packages/go/platform/admincontract/{contract,contract_test,intents,routes,ts}.go`；`apps/console-web/src/admin-contract.generated.ts`（生成）；新增 `role-permissions.ts` / `role-permissions.test.ts`；改 `http-write-port.ts` / `http-write-port.test.ts`、`write-ports.ts`、`write-transaction.ts` / `.test.ts`、`write-actions.ts`、`write-actions-coverage.test.ts`、`pages/roles-page.tsx`、`i18n/messages.ts`；本交接文档。
- **验证结果**：`go run ./packages/go/platform/admincontract/cmd/gen-ts` 重复执行产物哈希一致；`go test ./packages/go/platform/admincontract/... ./apps/admin-apiserver/...` 全部通过；`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（console-web 120，较会话 8 的 113 增加 7）；`git diff --check` 干净。新增用例覆盖：差集与稳定排序、先授予后撤销、code→id 映射、grant/revoke 各自部分失败时停止后续提交、用重载基准重试只提交剩余动作、`PARTIAL` 只失效一次且只报一次、action ↔ intent 全覆盖、生成 `routeID/routeIDs` 与路由表一致。
- **剩余验收项**：浏览器 e2e（console-web Playwright）需在完整依赖环境补跑，重点确认部分失败后草稿保留与重试按钮可用；真实 admin API 连续 grant/revoke 的事务与 `policy_version` 递增仍需在联调环境观察。会话 1/2 已记录的既有生成物漂移与真实外部依赖验收项不变。

---

## 会话 10 · 策略版本列名 + JSON 校验三套

**对应项**：附带发现「哪些租户字段变化要递增权威策略版本写在 repository 的列名列表里」+「管理面 JSON 严格校验有三套机制、三种错误形状」。

**文件**：
- `apps/admin-apiserver/internal/repository/gorm_tenant_repository.go:81-108`
- `apps/admin-apiserver/internal/service/tenant_service.go:112-152,172-205`
- `packages/go/domain/tenant_config.go:99-140,175-243,242-248`
- `apps/admin-apiserver/internal/handler/router.go:270-279`
- `apps/admin-apiserver/internal/handler/tenant_config_input.go:14-46`
- `apps/admin-apiserver/internal/service/branding_service.go:73-215`
- `apps/admin-apiserver/internal/handler/branding.go:52-58`

**代码缺口**：`changed := old.Status != t.Status || old.Region != t.Region || old.AuthPolicy != ...` 是 5 个硬编码列名；同一规则另两处表达在 `TenantService.Update` 注释和 `domain.Tenant.Config()`。给 `tenants` 加策略列没有任何人会记得加进这个列表 → auth-service 在 TTL 内继续用旧策略。另：全量策略 PUT 的必填字段从 struct tag 派生（`tenant_config_input.go` 用 `reflect.TypeFor` 读 `json` tag，把 `omitempty` 当可选），给 `domain.TenantConfig` 加无 `omitempty` 的字段就静默改变 wire 契约，与 `WithDefaults` 的意图相反；`requireConfigFields` 只对 `reflect.Struct` 递归；品牌走相反契约（缺字段 = 保留默认）且白名单手工同步；错误形状三种。

**必须保持的不变量**：
- ADR-0004 / ADR-0011：权威策略变更必须递增 `policy_version` 并触发快照失效；写后即时收回。
- 租户准入地域判定与服务区策略一致；`name`/`domain` 变化不递增。
- 服务端 `TenantConfig.Validate` 是唯一权威；客户端只做即时反馈。
- 品牌草稿与已发布分离，品牌发布不改 `policy_version`。

**深化形状**：租户 module 声明哪些字段是策略承载字段，repository 从该声明派生变更谓词；租户配置 module 自己拥有「解码一次全量策略替换」与「解码一份品牌草稿」两个声明式 wire 契约和统一错误形状，HTTP adapter 只绑字节。

**验证**：
```bash
make test && make check-deploy-contract
```
新增用例：「列集合 == 实体上所有非身份列」的漂移测试；新增策略列后 `policy_version` 确实递增；新增 `TenantConfig` 字段不会静默改变必填契约；三种错误形状统一。

### 实施记录（2026-12-05，会话 10 完成）

- **对应项**：附带发现「哪些租户字段变化要递增权威策略版本写在 repository 的列名列表里」+「管理面 JSON 严格校验有三套机制、三种错误形状」。
- **代码缺口**：`gorm_tenant_repository.go` 的 `changed := old.Status != ...` 硬编码 5 列，`tenant_service.go` 注释与 `domain.Tenant.Config()` 各重述一次规则；`update()` 又在自己那份 map 里写 9 个列名。给 `tenants` 加策略列时两处列表都不会自动跟上。另一面：全量策略 PUT 从 `TenantConfig` 的 json tag 反射推导必填集合（`omitempty` 当可选），给领域结构加字段就静默改变 wire 契约；品牌草稿在 service 里另有一份白名单 + 另一套错误形状；通用 `decodeJSON` 是第三种。
- **配置与模型决策**：
  - 新建 `domain/tenant_columns.go`：`TenantColumn` 声明可变列与 `Policy` 标志，`TenantPolicyChanged(old,next)` 与 `Tenant.MutableColumns()` 是仅有的两个对外操作。身份列（id/code/kind）、系统列（policy_version/created_at/deleted_at）与非持久字段不在声明内。仓储的 UoW 版本判据与写列集合全部从声明派生；service 测试替身跨同一判据。漂移测试以实体字段集合为对照面，新增列漏归类即失败；参数化用例逐列证明策略列触发版本递增、非策略列与身份列不触发。
  - 新建 `apps/admin-apiserver/internal/configwire`：一份声明式字段契约机制驱动两份 wire 契约——全量策略 PUT 的必填集合是显式快照（不从 struct tag 派生，新增领域字段不改变它），品牌草稿全部可选并显式声明白名单/长度/URL/颜色/租户归属规则；解码后归一化与合法性仍分别由 `WithDefaults`/`Validate` 与 `tenantbranding.Normalize` 拥有。
  - `platform/response.Invalid` 成为管理面严格 JSON 校验的唯一错误形状：`VALIDATION_ERROR` + `details{field, reason}`。全量策略 PUT、品牌草稿与通用 `decodeJSON` 三条路径都收敛到它；HTTP adapter 只负责把请求字节交给契约解码器。
  - 未改数据库、迁移、部署契约、品牌发布不递增 `policy_version` 的规则，也未改 `admincontract` 生成物。
- **修改范围**：新增 `packages/go/domain/tenant_columns.go` / `tenant_columns_test.go`，`apps/admin-apiserver/internal/configwire/{contract,tenant_config,branding}.go` 与 `contract_test.go`；改 `gorm_tenant_repository.go`、`tenant_service.go` 及其测试、`branding_service.go`、`handler/{router,branding}.go`、`platform/response/response.go`；`platform/mail` 的品牌规则未改；删除 `handler/tenant_config_input.go`，其测试改名为 `tenant_config_wire_test.go` 并补 HTTP 错误形状用例；更新 `GLOSSARY.md`（新增「策略承载列」）与 `ARCHITECTURE.md` 模块 6 条目。
- **验证结果**：`go test ./apps/admin-apiserver/... ./packages/go/domain/... ./packages/go/platform/response/...` 全绿；`go vet` 上述包与 `git diff --check` 干净。新增用例覆盖：声明列集合与实体非身份列相等、每列版本判据、身份列/零值不误判、必填集合显式快照、契约与领域结构双向漂移、显式 false/0 保留、null/省略必填被拒、品牌旧规则全部保留、三条写路径的 HTTP 错误信封逐字同形。全量 Go 测试仍只剩 4 个既有基线失败（`migcontract` 的 `TestCLIRunUsesPorts`、`deploycontract` 的 3 个 stale 生成物用例），均未触及本次改动文件。
- **剩余验收项**：`check-deploy-contract` 的既有 stale 生成物漂移（部署脚本、env 示例、两端 runtime-config.ts）与 `migcontract` 子进程依赖 `make` 的问题按前序会话记录保留；真实数据库下新增策略列的 UoW 版本递增、真实 HTTP 请求的三条错误响应需在联调环境确认。浏览器 e2e、真实 Redis / SMTP / broker 与 DNS 沿用会话 1 的既有验收清单。

---

## 会话 11 · `.iam-*` 类名 + 跨包测试读源码

**对应项**：附带发现「`.iam-*` 类名是未声明的跨包 interface」+「跨包测试靠相对路径读别的包源码；grep 当 lint」。

**文件**：
- `packages/ui/src/branding-view.css`
- `apps/pages-web/src/pages/{Mfa,Register,ResetPassword,VerifyEmail,Captcha,Passkey,ForgotPassword}.tsx`、`error-state.tsx`
- `apps/pages-web/src/pages/__tests__/{pages.thin.test.ts,i18n.keys.test.ts}`
- `apps/console-web/src/i18n/keys.test.ts`
- `packages/ui/package.json`（exports map）

**代码缺口**：149 处 `.iam-*` 引用分布在 7 个托管页，全部由另一个包的 CSS 解析，而 `@iam/ui` 不导出任何类名常量或对应组件。重命名 `.iam-card` 会静默让托管页失去全部样式，无编译期也无测试期守卫。三处测试绕过 `exports` map 用相对路径 `readFile` 别的包源码；`pages.thin.test.ts:20` 用 `"catch ("` / `"const [busy,"` / `"const [error,"` 的源码文本匹配证明「页面不持状态机」，改变量名即破，页面需要本地错误态就被拦。

**必须保持的不变量**：
- `@iam/ui/branding-view` 是品牌登录页唯一渲染实现；`@iam/ui` 主入口保持纯 TS（Node `--test` 不解析 `.tsx`，视图只能走子路径导出）。
- CSS 变量不写 `:root`，只挂 `.iam-view` / `<html class="iam-theme-root">`；响应式必须用 `@container`，查询容器与 `.iam-shell` grid 分两层。
- 禁止再新增第二套 `.login-*` 预览 DOM。
- i18n key 的双语契约校验必须保留，但改走公开 exports 入口。

**深化形状**：`@iam/ui` 导出卡片原语（title / subtitle / stack / label / input / button / links / error），类名不再是 interface；薄页守卫改成类型层断言；跨包 key 校验走 `exports`。

**验证**：
```bash
pnpm -r typecheck && pnpm -r test && pnpm -r build
pnpm --filter @iam/pages-web test:e2e
```
新增用例：品牌外壳改名时编译期或测试期失败；薄页守卫不再因重命名局部变量而失败；i18n key 校验仍覆盖中英文。

### 实施记录（2026-12-05，会话 11 完成）

- **对应项**：附带发现「`.iam-*` 类名是未声明的跨包 interface」+「跨包测试靠相对路径读别的包源码；grep 当 lint」。
- **代码缺口**：7 个托管页 + 错误态 + 验证码组件共百余处裸 `.iam-*` 字符串由另一包的 CSS 解析，`@iam/ui` 既无类名常量也无对应原语，改名只会静默掉样式。`pages.thin.test.ts` 用 `catch (` / `const [busy,` / `const [error,` 的源码文本证明「页面不持状态机」，改变量名即破，页面需要局部错误态就被误判；它和两处 i18n key 测试还用相对路径读别的包源码，绕过 `exports` map。
- **配置与模型决策**：
  - 新建 `packages/ui/src/view-classes.ts` 作为样式类名的唯一声明，仅在包内使用；同包 `view-classes.test.ts` 双向断言「声明 ↔ CSS 选择器」一一对应，并守住 `:root` / `@container` 两条既有不变量。类名不再是跨包 interface。
  - 新建 `@iam/ui/card-view` TSX 子路径，导出唯一的 `Card` 语义原语 seam（`Form/Section/Title/Subtitle/Stack/Field/Input/Code/Row/Button/Links/Link/StaticLink/Error/Notice/Success/Meta/Meter/Captcha*`）；原语拒绝 `className`，把强度条的填充比例与 aria 文案也收进 `Meter`。主入口仍为纯 TS，`branding-view` 自身改走同一组原语，托管页与预览共享一份 DOM 实现。
  - 薄页守卫改为类型层断言：`pages/page-contract.ts` 声明 `PageProps → ReactNode` 的 `HostedPage` 与页面键集合，测试文件只对页面做 `import type` 并 `satisfies` 该 seam；字段级本地 state 允许，提交状态机 / MFA 挑战 / 服务端原文由 `AuthIntent`、`AuthResult`、`AuthFailure` 的公开类型保证留在 module。两处 i18n key 校验改从 `@iam/ui` 的 `exports` 入口取 `sharedZhCN`，双语覆盖断言不变。
  - 未改数据库、迁移、部署契约、翻译时机、品牌草稿规则与 `admincontract` 生成物；CSS 中 6 个从未定义规则的 `.iam-qr-*` / `.iam-secret` / `.iam-recovery*` 语义类随裸字符串一并删除，视觉表现不变。
- **修改范围**：新增 `packages/ui/src/{view-classes,view-classes.test,card-view}.ts(x)`、`apps/pages-web/src/pages/page-contract.ts`；重写 `branding-view.tsx`、7 个托管页、`error-state.tsx` 与 `components/Captcha.tsx`；改 `pages.thin.test.ts`、两处 `i18n.keys.test.ts`、`packages/ui/package.json`、`tsconfig.base.json`、`packages/ui/src/node-test-shims.d.ts`（仅补 `node:fs` 与 `assert.match` 的最小类型声明）；本交接文档。
- **验证结果**：`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（ui 12（+3）/ sdk-js 38 / sdk-react 50 / pages-web 22 / console-web 120）；`pnpm -r build` 两应用与三包均构建成功；`git diff --check` 干净。新增用例覆盖 CSS 类名双向漂移、`:root`/`@container` 约束、页面键与路由解析一致；类型层覆盖 7 页只接受 `PageProps`、MFA `recovery` 意图与 `mfa-required` 结果在公开 seam 内、`AuthFailure` 不含服务端原文。浏览器 e2e 78 通过 / 14 失败，失败集合与会话 1 记录的既有基线完全一致（`flows.spec.ts:28` 等），非本次改动引入。
- **剩余验收项**：Playwright 14 个既有失败（`branding` 链接开关、`flows` 登录失败与行为验证码、`mfa-enroll` 首码确认、英文标题）仍需在完整依赖环境补跑确认；类名漂移测试只读本包 CSS，真实浏览器中的卡片视觉一致性仍需 e2e 环境复核。真实 Redis / SMTP / broker / 邮件到达 / DNS 与会话 1–10 的既有验收项不变。

---

## 会话 12 · 可恢复资格四处 + 挑战归一化 / `recovery`

**对应项**：附带发现「账号恢复的可恢复资格在四处用不同组合内联判据」+「挑战归一化写了两遍；`recovery` 意图字段无人读」。

**文件**：
- `apps/auth-service/internal/accountrecovery/{service.go:173,250,354,497-499,management.go:31}`
- `packages/sdk-react/src/{challenge-normalizer.ts:15-30,auth-transaction.ts:130-135,157-168,258,ports.ts:16,85-86,113}`
- 消费 `MfaChallenge` 的托管页

**代码缺口**：`recoverableEmail` 已是命名规则但只在一处用，另三处各自内联不同变体的 `!CanAuthenticate()` 组合。`challenge-normalizer.ts` 产 `ChallengeOrVoid`，`auth-transaction.ts` 的 `challengeOf` 再重推 `purpose ?? "login"` / `availableFactors ?? []` / 条件 `expiresAt`；同一对象混读 snake_case 与 camelCase；`ports.ts:85-86` 说服务端发相对 `expires_in`，所以 `MfaChallenge.expiresAt` 永远不会被填却是对外 interface 的一部分；`ports.ts:16` 的 `recovery: boolean` 从未被读，`Mfa.tsx` 收集 9 位恢复码却被当普通 `code` 提交；`auth-transaction.ts:258` 把 `ops.verifyMfa(...)` 强转成 `MfaVerifyResult | void` 并防御 `void`，而端口声明的是 `Promise<MfaVerifyResult>`。

**必须保持的不变量**：
- 防枚举：账号存在/不存在、停用、无恢复渠道的公开响应一致；统一响应不表示验证码错误必须伪装成功。
- 恢复限流三级（IP / identifier / tenant）与 decoy 令牌语义不变；投递结果与请求受理是两条独立审计事实。
- ADR-0009（MFA 认证器与恢复凭据生命周期）：恢复码与普通 TOTP 的验证路径不得混同。
- 管理员兜底恢复路径不被破坏。

**深化形状**：一个恢复资格 predicate 被四处共用；一个归一化器直接产出页面消费的 `MfaChallenge`，去掉 `ChallengeOrVoid` 中间态；`recovery` 要么成为真分支，要么离开 intent；`expiresAt` 与 `expires_in` 只保留一种表达。

**验证**：
```bash
make test && pnpm --filter @iam/sdk-react test && pnpm --filter @iam/pages-web test
pnpm -r typecheck && pnpm -r test
```
新增用例：四种资格判据一致（参数化）；恢复码走恢复分支；`expiresAt` 由 `expires_in` 正确推导或接口中移除；`verifyMfa` 不再需要 `void` 强转。

**实施记录**：
- **恢复资格**：新增 `apps/auth-service/internal/accountrecovery/eligibility.go`，`eligible(user, requirement)` 是唯一判据，四个等级 `emailIgnored / emailPresent / emailUnverified / emailVerified` 只在这里读 `CanAuthenticate()`、`Email`、`EmailVerifiedAt`。四处改为声明等级：`RequestReset`=verified、`ResendVerification`=unverified、`consume`=ignored、`SendVerification`=present（已验证冲突另由 `alreadyVerified` 表达）；删除 `recoverableEmail`。`eligibility_test.go` 参数化覆盖 nil / 停用 / 删除 / 无邮箱 / 未验证 / 已验证 × 四等级，并加源码守卫禁止调用点重新内联资格判据。防枚举 decoy、三级限流、投递与受理两条审计事实、管理员兜底的 400/404/409/503 语义全部保持不变。
- **挑战归一化**：`challenge-normalizer.ts` 的 `readChallenge(value, origin, base?)` 是唯一 wire → `MfaChallenge` 读取器，直接产出页面消费对象；`normalizeLogin` 返回 `LoginOutcome{challenge, authorizationURL?}`。删除 `ChallengeOrVoid`、`auth-transaction.ts` 的 `challengeOf` 默认值重推与 `expiresAt`；`expires_in` / `expires_at` 不再复制到客户端，类型层契约禁止 `MfaChallenge` 重新携带有效期字段。受限 purpose 在续试令牌中继承，不因服务端只回 `mfa_token` 而降级。
- **`recovery` 分支**：从 `AuthIntent` 移除从未被读的 `recovery`（页面本地 state 只控制输入框形态，恢复码仍原样提交）；新增 `normalizeVerification`，服务端 `MFA_RECOVERY_REQUIRED` / `MFA_ENROLLMENT_REQUIRED` + 新 mfa_token 归一为 `purpose:"enroll"` 挑战，普通输错只换 token，`INVALID_MFA_CHALLENGE` 无挑战，系统错误原样上抛。状态机收到 enroll 挑战时清掉旧绑定视图并留在 mfa 屏，恢复码不再被当作普通 TOTP 的成功升级；`verifyMfa` 的 `MfaVerifyResult | void` 强转与 `void` 防御删除。生产与测试 adapter 共用同一 `verifyMfa(code, challenge)` port；因子种类仍由服务端 `VerifyFactor` 判定，符合 ADR-0009。
- **验证**：`go test ./apps/auth-service/internal/accountrecovery/...` 与 `go vet` 通过；`pnpm -r typecheck` 5 包全绿；`pnpm -r test` 全绿（ui 12 / sdk-js 38 / sdk-react 56（+6）/ pages-web 22 / console-web 120）；`git diff --check` 干净。本环境无 `make`，全量 Go 测试以等价 `go test` 包列表执行：仅剩 4 个既有生成物漂移基线失败（deploycontract 3 + migcontract 1），与会话 11 记录一致，非本次引入。
- **剩余验收项**：真实 Redis / SMTP / broker / 邮件到达 / DNS 与会话 1–11 的既有验收项不变；浏览器 e2e 仍需补跑「输入 9 位恢复码 → 收到受限重绑挑战 → 绑定并首码确认 → 取得完整凭据」这一条新链路，不能由本地归一化单测替代。

---

## 会话 13 · 审计页合成数据 + 可删残留

**对应项**：附带发现「审计页展示的是合成数据」+「可删的残留（deletion test 通过）」。

**文件**：
- `apps/console-web/src/api.ts:228-237`（`auditSummaryToView`）
- `apps/console-web/src/pages/audit-page.tsx:16-22`
- `apps/console-web/src/write-ports.ts:105,107,114-116,126-129`
- `apps/console-web/src/adapter-contracts.ts:22`
- `apps/console-web/src/pages/roles-page.tsx:11`（`useState<string>("r3")`）

**代码缺口**：`auditSummaryToView` 把 analytics trend 合成 `event: t("audit.summary")`、`actor: "—"`、`ip: "—"` 的假 `AuditEvent`，而 `audit-page.tsx` 的事件类型过滤把翻译后的字符串当 option value 与 `event.event` 匹配——actor / 类型过滤永不命中，审计页展示的是 2 行合成数据。`WriteMode = "live"`（单成员联合）、`WritePort`（空基类）、`LocalOnlyWriteSpec`（零引用）、`WriteModeSource`（1 方法、1 生产 adapter + 1 测试替身）都是被移除的 local adapter 残留；`ADAPTER_PORT_COUNT = 6` 把 3 个测试替身算作「真实 adapter」。

**必须保持的不变量**：审计事件是「实际主体、目标、时间及结果的业务发生事实」（GLOSSARY），不伪造 actor / 类型 / IP；缺失数据要显式标注不可用，不能拿摘要冒充事件。真实审计事件来自后端，不合成。

**深化形状**：审计页只读真实 `AuditEvent`，摘要单独呈现；残留类型与常量直接删除，不保留兼容壳。

**验证**：
```bash
pnpm --filter @iam/console-web typecheck && pnpm --filter @iam/console-web test
pnpm -r typecheck && pnpm -r test
```
新增用例：事件类型过滤用稳定的 code 而非翻译后字符串；摘要不出现在事件列表；删除残留后 adapter 计数反映真实 adapter 数量。

### 实施记录（2026-12-05，会话 13 完成）

- **对应项**：附带发现「审计页展示的是合成数据」+「可删的残留（deletion test 通过）」，本轮最后一个条目。
- **代码缺口**：`auditSummaryToView` 把 analytics 的每日趋势映射成 `event: t("audit.summary") / actor: "—" / ip: "—"` 的假 `AuditEvent`，`console-read` 取最近两天塞进 `data.audit`；审计页用 `t("audit.loginEvent")` 等翻译后文案当 `<option value>` 与 `event.event` 比较，过滤永不命中。后端只有 `analytics/overview` 聚合，没有审计事件列表端点，所以页面展示的 2 行完全是无主体的合成事实。另一面：local adapter 删除后留下 `WriteMode`（单成员联合）、`WritePort`（空基类）、`LocalOnlyWriteSpec`（零引用）、`WriteModeSource`（一个 `connected()` + 两个 adapter）、`consoleMode` 与 `ADAPTER_PORT_COUNT = 6`（把 3 个测试替身算作真实 adapter）；`roles-page.tsx` 还把演示角色 id `"r3"` 写成初始选择。
- **配置/模型决策**：`OverviewMetrics` 的所有权从 `api.ts` 移到 `data.ts`，作为与事件列表分离的摘要视图模型 `ConsoleData.overview`；`api.loadOverview` 只做 wire → 摘要映射。审计事件的 `event` 收窄为稳定 code 联合 `AuditEventType`（login / role / branding / password / other），code → i18n key 映射与过滤谓词由 `audit-time.ts` 拥有，翻译只在渲染期发生；CSV 导出也用翻译文案而非内部 code。后端没有真实事件端点，`data.audit` 在 overview 成功时被显式清空，页面用独立空态说明「明细不可用」，摘要卡不混入事件表；不为合成数据新增兼容路径。写模块只保留两个 seam：`HttpWritePort.perform` 与 `isConnected: () => boolean`（不再有模式联合与模式 port）；生产 `isConnected` 来自 `api.ts`，测试用局部布尔 seam。每个 port 的生产/内存适配关系由 `adapter-contracts.ts` 的 4 个编译期断言表达，数值常量删除。`roles-page` 不再预设样本 id，首屏由 `roles[0]` 兜底。未改数据库、迁移、`policy_version`、后端 handler 与 `admincontract` 生成物。
- **修改范围**：`apps/console-web/src/{data,api,console-read,console-read.test,audit-time,audit-time.test,write-ports,write-transaction,write-transaction.test,console-effects,memory-effects,memory-write-ports,http-write-port,adapter-contracts,store,use-branding,use-tenant-policy,draft-collection.test,write-actions-coverage.test}.ts(tsx)`、`pages/{audit-page,roles-page}.tsx`、`i18n/messages.ts`（新增 6 个双语 key）、`test-fixtures/data.ts`；本交接文档。共 24 个文件，217 行新增 / 154 行删除。
- **验证结果**：`pnpm --filter @iam/console-web typecheck` 与 `pnpm -r typecheck` 全绿；`pnpm --filter @iam/console-web test` 121/121（较会话 9 的 120 净增 1：去掉合成时间用例，新增稳定 code 过滤与 CSV 文案用例）；`pnpm -r test` 全绿（ui 12 / sdk-js 38 / sdk-react 56 / pages-web 22 / console-web 121）；`git diff --check` 干净。新增断言覆盖：overview 趋势不变成事件且 `data.audit` 为空、摘要数值独立保留、每个下拉 code 都能过滤同 code 事件且文案变化不影响匹配、CSV 事件列输出译文而非 code、匿名写只走最小 seam 且零 HTTP 调用。
- **剩余验收项**：真实审计事件列表端点尚未在后端落地，页面事件表在联调环境会持续显示空态；接入真实端点时须让 wire adapter 产出带主体 / IP / instant 的 `AuditEvent`，不得复用本次删除的合成路径。浏览器 e2e（console-web Playwright）需在完整依赖环境补跑，重点确认摘要卡、空态文案与筛选控件；真实 Redis / SMTP / broker / 邮件到达 / DNS 与会话 1–12 的既有验收项不变。

---

## 全部完成后的收尾

- 把本文件 `git mv` 到 `docs/archive/2026-12-04/`，按 `docs/README.md` 的维护约定更新索引。
- 汇总实现记录到 `ARCHITECTURE.md` 对应章节；`docs/TODO.md` 中已完成项删除，剩余验收项（真实 Redis / SMTP / broker / 邮件到达 / DNS / 浏览器 e2e）保留并说明不能由本地测试替代。
- 若某个条目被用户以实质理由否决，才提出 ADR；临时理由（「现在不值得」）和自明的理由不记录。
