# P2 代码评审与执行计划

> **归档（2026-12-04）**：P2 批次 0～6 已全部实施并通过本地验证。现状以 [ARCHITECTURE.md](../../ARCHITECTURE.md) §15.2～15.8 与 [TODO.md](../../TODO.md) 为准；本文仅保留评审依据与逐批交接记录。

评审日期：2026-12-04。状态：**批次 0～6 全部实施并通过本地验证；本评审轮结束并归档**。用户要求先评审，将结论写入文档，再在其他 session 执行。

## 接手入口

1. 读取 [TODO](../../TODO.md) 与本文，确认本 session 要执行的批次。本文覆盖 TODO 的 P2 1.1、1.2、1.4、3.4、3.5、3.7；“待核实”和“候选能力”不自动纳入本轮。
2. 检查工作区 diff 和当前代码。上一轮 P1 已有实现与本地验证记录，见 [ARCHITECTURE §15.1](../../ARCHITECTURE.md)；不能假定改动已提交或部署。保留其他工作的改动。
3. 先处理批次 0 的恢复前置修正，再按下表推进。每批留下实施范围、验证结果与剩余问题；已有实现不重复开发。

目前只有测试环境，尚无验收收件邮箱，实际邮件可达性保持待办。模板渲染、通知投递 adapter 和页面自动化可以在本地验证；外部收件、DNS、退信和告警按 [邮件验收清单](../../email-delivery-acceptance.md) 单独执行。

## 执行顺序

| 批次 | TODO 对应项 | 范围 | 完成条件 |
|---|---|---|---|
| 0 | 新增前置修正 | 恢复限流、防枚举路径和失败审计 | 当前设计与实现差距被修复或有明确阶段性决策，错误路径通过验证 |
| 1 | 1.1 | 邮件模板、i18n、品牌与 Subject | 中英文渲染、已发布品牌、投递及收据链验证通过 |
| 2 | 1.2 | 租户托管页面地址与共享链接契约 | 域名来源和缺省规则已明确，前后端契约用例通过 |
| 3 | 1.4 | 找回验证码与 SDK/页面衔接 | 两种验证码模式、单次消费、错误响应及防枚举验证通过 |
| 4 | 3.4 + 3.7 | 高级 JSON 编辑与旧 demo 模型清理 | 非法输入拦截、未编辑字段保留、真实模型与 fixtures 一致 |
| 5 | 3.5 的 OIDC 部分 | 应用级 OIDC 策略编辑 | 后端允许的字段完整往返，凭据交付和保存失败流程正确 |
| 6 | 3.5 的 ABAC 部分 | 服务端条件校验与独立管理页 | 非法条件在保存时拒绝，合法策略与鉴权语义一致 |

批次 5、6 分开实施和验收。新一轮实现完成后，把记录写入 ARCHITECTURE 对应章节，从 TODO 删除完成项；本评审轮全部结束后按 [文档维护约定](../../README.md) 归档。

## 0. 恢复前置修正

### 已核实的差距

- [认证路由](../../../apps/auth-service/internal/handler/router.go)的 forgot-password 与重发验证端点使用 recovery_request 限流；[Limiter.Middleware](../../../apps/auth-service/internal/ratelimit/limiter.go)按客户端 IP 计数，默认 5 次/15 分钟。
- [accountrecovery.RequestReset](../../../apps/auth-service/internal/accountrecovery/service.go)没有按账号标识和租户限流，也没有设计中的 decoy 令牌路径。不存在、停用或无已验证邮箱的账号直接结束；可恢复账号才执行令牌写入与通知发布。
- RequestReset 的发信失败分支只记日志，随后仍记录 account.recovery_requested 的 success；RequestVerification 同样在投递失败后记录 success。管理员专用 SendVerification 已有显式失败处理，应区分公开响应与真实审计结果。
- uniform 的 150ms 是响应耗时下限，超过下限的存储/发布操作仍可能造成分支差异，不能据此认定“耗时完全一致”。

[账号恢复设计 §5.3/§12](../design/account-recovery-design.md)描述了三级限流和 decoy 骨架，但其“已落地”记录不能替代当前代码事实。

### 建议实施与验收

- 在恢复模块内集中标识归一化、账号标识级与租户级限流，保留 IP 防护；限流及权威存储故障按既有 fail-closed 规则处理。
- 对齐账号存在/不存在、停用、无恢复渠道的公开响应和可观察路径；按设计落实 decoy，或明确记录替代方案与依据。耗时验证覆盖操作超过默认等待下限的场景。
- 将“请求已受理”和“通知已成功入队”区分为准确审计事实；投递失败可观察，公开接口继续保持防枚举语义。审计中只保存非敏感元数据。
- 完成条件：两种新增限流能独立触发，Redis 故障拒绝；各账号状态的公开响应一致；通知失败不会产生虚假的发送成功审计，也不泄露账号存在性。

### 批次 0 实施记录（2026-12-04）

- **对应项**：TODO P2「前置」（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.2](../../ARCHITECTURE.md)。
- **代码缺口与修复**：`accountrecovery.Service` 现在持有 `Throttle` seam；路由 IP scope 改名为 `recovery_ip`，模块内新增 `recovery_identifier` / `recovery_tenant`。identifier 归一化在模块内完成；不可达账号写 1 分钟 decoy 令牌；用户/令牌/限流存储故障统一 503；投递结果与请求受理拆成两条审计事实。
- **配置/模型决策**：新增 scope 默认值 5/3/60 次每 15 分钟；decoy 用户 ID 为 `tenantID + 归一化 identifier` 的 SHA-256 摘要前缀，不落明文标识；审计 outcome 使用 `accepted` 表示受理，投递使用 `success`/`failure`。未新增表或迁移。
- **修改范围**：`accountrecovery/{service,store 调用方,throttle,management}`、`ratelimit`、`handler/router` 与其测试、`authapp/build`、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：`go test ./apps/auth-service/...` 全绿；新增用例覆盖两级限流独立拒绝、限流故障 fail-closed、nil 限流 fail-closed、decoy 写入与 TTL、标识归一化、投递失败审计、超过 150ms 下限的耗时路径及默认 scope 契约。
- **剩余验收项**：真实 Redis 故障注入与反向代理 `X-Forwarded-For` 信任链仍依赖部署环境；邮件实际可达性继续留在 TODO P1 1.5，不因本地测试通过而关闭。

## 1. 邮件模板、i18n 与品牌（1.1）

当前 [SMTPMailer.RegisterTemplate](../../../packages/go/platform/mail/mailer.go)只属于 SMTP adapter；恢复模块直接拼中文 HTML。[Notification](../../../packages/go/notify/notifier.go)没有 Subject，[Delivery.Send](../../../packages/go/notify/delivery.go)把 Template 当邮件主题。当前名为 TestTemplateRendering 的测试只验证模板注册，未验证实际渲染。

- 提供可脱离 SMTP 验证的模板渲染模块；应用层交付模板标识、变量与品牌信息，HTML 留在模板资源内。
- 增加 Notification.Subject，邮件投递优先使用它；Template 保持模板标识语义，并保留短信模板 code 的用途。同步直发、worker payload 与收据测试。
- 品牌读取使用已发布配置，草稿不进入邮件。语言优先级及缺省值需明确记录；建议用户偏好语言优先、租户已发布语言次之、最后使用默认语言。
- 完成条件：重置、验证和改密通知的中英文正文/主题正确；TTL 来自实际令牌配置；品牌文字正确转义，品牌色符合约束；不同租户无品牌串用；渲染失败不产生误导成功事实。
- 验证应包含新 payload 经 worker 投递及重试/收据处理。需要真实 broker 或外部 SMTP 的用例须单独报告执行或跳过，不能只用测试命令退出码代表全部验收。

### 批次 1 实施记录（2026-12-04）

- **对应项**：TODO P2 1.1（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.3](../../ARCHITECTURE.md)。
- **代码缺口与修复**：新增 `platform/mail.Renderer` 与固定 HTML 模板，删除 SMTP adapter 的模板注册和 accountrecovery 的中文 HTML 常量；`Notification` 增加 `Subject`，`Delivery.Send` 用它作邮件主题；新增 `tenantbranding.Reader` 只读已发布品牌，渲染语言按用户偏好、Locale、租户 locale、默认中文排序。
- **配置/数据模型决策**：品牌色仅接受 `#RRGGBB`，否则回落默认色；草稿或未发布配置不进邮件；缺失/非法 TTL 直接渲染失败并记录投递失败，不生成误导文案；邮件缺少 Subject 视为本地校验错误。未新增表或迁移。
- **修改范围**：`packages/go/{notify,platform/mail}`、`apps/auth-service/internal/{accountrecovery,tenantbranding,authapp}`、`apps/worker/internal/consumer` 及相关测试、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：`make test` 与定向包测试通过；新增测试覆盖双语主题/正文、品牌转义与颜色回退、语言优先级、已发布品牌读取（草稿不泄漏）、渲染失败审计、worker 载荷 Subject 与改密通知主题。DB 品牌读取用例在无 `B1_DB_DSN` 时跳过。
- **剩余验收项**：真实 SMTP/broker 投递、退信和邮件实际到达仍属 TODO P1 1.5；本批没有把本地渲染通过当作外部收件验收。

## 2. 租户链接契约（1.2）

当前 [resolveLoginPage](../../../apps/console-web/src/login-page-url.ts)使用部署级 loginBase；恢复邮件使用全局 PAGES_BASE_URL。租户实体虽有 [Domain 字段](../../../packages/go/domain/entity.go)，尚不能直接认定它就是托管页面根地址。

**本批先确定配置契约，再实现：**

- 从现有代码与部署配置确认租户托管页面地址的权威来源；明确 Domain 是否承担该职责。依据不足时集中向用户确认，不能将认证域名猜作页面域名。
- 明确空配置是否回退部署级页面地址、无效配置的错误处理、测试 HTTP/生产 HTTPS 规则及带路径前缀的含义。
- 将校验与拼装下沉为共享契约。Go 与前端各自的语言实现使用同一组契约用例，覆盖 login、reset-password、verify-email，避免两套独立规则漂移。
- 完成条件：链接强制带正确 tenant_id；恢复链接带对应 token；拒绝占位域名、非法协议和 URL 内凭据；清除来源地址已有 query/hash；不携带 api_base/issuer；路径前缀和尾斜杠处理一致。验收范围中的占位域名规则须明确，不能仅默认检查三个顶级域名。

### 批次 2 实施记录（2026-12-04）

- **对应项**：TODO P2 1.2（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.4](../../ARCHITECTURE.md)。
- **用户确认的契约**：页面根地址采用部署级唯一来源 `PAGES_BASE_URL`；Helm 的 `CONSOLE_LOGIN_BASE` 改为读取同一 `pagesBaseURL`，`Tenant.Domain` 不承担页面域名职责。占位规则按严格公网 URL：拒绝 `*.example.*`、`.test`、`.internal`、`.local`、私网/回环地址，`localhost` / `127.0.0.1` 作为显式本地开发覆盖保留。
- **代码缺口与修复**：新增 `platform/pagelinks` 与 `console-web/src/page-links.ts`，共用 `testdata/cases.json`；auth-service 的重置/验证/管理员重发链接统一走 `Resolve`，启动配置走 `ValidateBase`；console 登录页预览不再自带一份校验。部署模板默认 `PAGES_BASE_URL` 从占位域名改为 localhost 开发值，saas profile 同步。
- **配置/数据模型决策**：空配置在需要发信时启动失败；非空占位值在启动期拒绝；链接只带 `tenant_id` 与可选 `token`，保留路径前缀并清除原 query/hash；不带 `api_base`/`issuer`。未新增表或迁移。
- **修改范围**：`packages/go/platform/pagelinks`、`apps/auth-service/internal/{accountrecovery,authapp}`、`apps/console-web/src/page-links*`、`login-page-url*`、`deploy/helm`、deploycontract 默认值与相关文档/测试。
- **验证结果**：`make test`、`make check-deploy-contract`、Go 契约用例与 console 92 条单测全绿；Go/TS 读取同一份 JSON 用例集，覆盖合法根/前缀/localhost、空值、非法 URL、协议、凭据、占位域名、私网地址、租户缺失、query/hash 清理与特殊字符转义。
- **剩余验收项**：真实部署域名的 DNS/TLS 与邮件内链接点击仍属 TODO P1 1.5；本地用例不能替代外部收件验收。

## 3. 找回验证码（1.4）

当前 forgotPassword handler 和 [ForgotPasswordPage](../../../apps/pages-web/src/pages/ForgotPassword.tsx)只提交 identifier；sdk-js、sdk-react 的相关输入也要一起扩展。现有 [captcha.Store](../../../apps/auth-service/internal/captcha/captcha.go)校验会单次消费挑战，行为验证码读取结构化坐标。

- 在账号查询前按租户 CaptchaMode 校验挑战；存在与不存在账号走同一校验规则。账号无关的验证码错误可以反馈给用户，账号状态仍保持统一响应；“统一响应”不表示所有验证码结果必须伪装成功。
- 复用现有验证码能力，同时覆盖 image 与 behavior；明确找回触发规则，不能直接把登录失败次数阈值当作找回策略。
- 同步 SDK 输入、React 状态机和页面。失败或消费后刷新挑战，避免重试已经用过的验证码；完成态保留统一找回文案。
- 完成条件：缺失、错误、过期、重放、正确挑战与存储故障均有验证；验证码校验和错误路径不依赖账号是否存在；不影响租户准入拒绝及原有恢复限流。

### 批次 3 实施记录（2026-12-04）

- **对应项**：TODO P2 1.4（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.5](../../ARCHITECTURE.md)。
- **代码缺口与修复**：新增 `captcha.Gate`，在 `accountrecovery.RequestReset` 的 admit/限流之后、用户查询之前按租户配置校验验证码；handler 接收 `captcha_id/answer/x/y`，请求体 `captcha_mode` 仅作传输不参与决策。sdk-js、sdk-react、pages-web 找回页同步答案透传与挑战刷新。
- **配置/数据模型决策**：缺失/错误/过期/重放统一为 400 `VALIDATION`，存储异常或未装配 gate 为 503；验证码校验不区分账号是否存在，仍在 `uniform` 内执行。未新增表或迁移。
- **修改范围**：`apps/auth-service/internal/{captcha,accountrecovery,handler,authapp}`、`packages/sdk-js`、`packages/sdk-react`、`apps/pages-web` 及相关测试、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：`make test` 全绿；新增用例覆盖 image/behavior、正确/缺失/错误/过期/重放、存储故障、租户模式来源、失败响应一致性与零令牌写入；sdk-js 28、sdk-react 47、pages-web 23 条单测及四个包 `tsc --noEmit` 通过。
- **剩余验收项**：真实浏览器 e2e 与真实邮件收件不在本批本地验证范围；租户启用 behavior 模式时仍需部署环境确认挑战加载与点击坐标一致。

## 4. 高级 JSON 与 demo 清理（3.4、3.7）

[tenant-policy.withDraft](../../../apps/console-web/src/tenant-policy.ts)已通过 base.auth 保留 features/custom_claims；[TenantConfig.Validate](../../../packages/go/domain/tenant_config.go)已有键名和保留声明校验。[旧 Policies 模型](../../../apps/console-web/src/data.ts)仍存在于 ConsoleData/空数据/fixtures，但真实 PoliciesPage 已使用 TenantConfig。

- features 编辑值为 JSON 对象，值限布尔；custom_claims 为 JSON 对象，值限字符串。语法合法的数组/null/错误值类型也应给出输入错误。
- 在现有策略模块中维护草稿、解析与字段是否编辑的事实；未编辑字段原样保留。保存失败保留草稿和服务端基准；后端 Validate 继续作为规则权威。
- password_grant 保持预留标注；本轮不因增加高级区而启用 ROPC。
- 清理旧 Policies 类型、空状态与 fixtures 中对应 demo 结构，保留“policies”页面路由名称；逐一核对集合来源和测试依赖。
- 一并修正 [policies.adminHint 中英文文案](../../../apps/console-web/src/i18n/messages.ts)：它仍声称管理端建号/重置使用默认策略，与 P1 实现不符。实际权限提示应与租户自助配置路由一致。
- 完成条件：非法 JSON/类型在请求前拒绝；未编辑字段正确保留；保留声明仍由后端拒绝；旧 demo 不再参与数据模型；单测与策略页面 e2e 通过。

### 批次 4 实施记录（2026-12-04）

- **对应项**：TODO P2 3.4 + 3.7（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.6](../../ARCHITECTURE.md)。
- **代码缺口与修复**：`PolicyDraft.advanced` 持有 features/custom_claims 原始 JSON 文本；保存前做对象、值类型、键长度与保留声明校验，未编辑时不覆盖服务端基准。清理 `Policies` demo 类型/空数据/fixtures，并修正 adminHint 文案。
- **配置/数据模型决策**：客户端校验只做即时反馈，服务端 `TenantConfig.Validate` 仍是权威；`password_grant` 保持预留标注；`policies` 仍作为路由键存在但归入 live 数据源，不再有 demo 数据。
- **修改范围**：`apps/console-web/src/{tenant-policy,use-tenant-policy,pages-config,data,i18n/messages}`、`src/test-fixtures/data.ts`、`e2e/{fixtures,policies.spec.ts}`、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：console 93 条单测与 `tsc --noEmit` 通过；新增用例覆盖非法 JSON/数组/null/类型/保留键、未编辑字段保留、保存失败草稿保持。Playwright 规格新增 2 条高级 JSON 用例，`playwright test --list` 解析 35 条通过。
- **剩余验收项**：本机前端依赖故障导致浏览器 e2e 未实际执行，需在有完整依赖环境补跑 `pnpm --filter @iam/console-web test:e2e`；服务端 `Validate` 未改动。

## 5. 应用级 OIDC 策略（3.5 的第一部分）

[AppService](../../../apps/admin-apiserver/internal/service/app_service.go)已有策略校验和 CRUD。当前 scopes 白名单为 openid/profile/email/phone，resource audiences 仅允许 iam-userinfo；public 对应 none，confidential 对应 client_secret_basic。当前 [appView](../../../apps/console-web/src/api.ts)和 AppsPage 只保留少量展示/创建字段，不能直接支撑完整策略编辑。

- 扩展读模型、写 adapter 与现有 AppsPage，完整往返 scopes、audiences、redirect URIs、登出回调、grant types 和 token endpoint auth 等本批开放字段；选项遵循服务端实际能力。
- **凭据交付缺口：** AppService.Update 将 public 切成 confidential 时生成并保存 secret 哈希，但没有返回明文。建议首版将客户端类型设为只读，并保留独立的 secret 轮换流程；若要开放类型切换，先解决一次性凭据交付和失败/重试语义。
- 保留创建 confidential 客户端后一次性展示 secret 的既有模式；后续查询不返回明文。任何字段扩展都应覆盖 mapper、write port 和页面测试。
- 完成条件：修改单项不覆盖未编辑策略；服务器拒绝非法 scope/audience/回调及不匹配认证方式；保存失败保留草稿；凭据流程可用；不把预留能力展示为已支持。

### 批次 5 实施记录（2026-12-04）

- **对应项**：TODO P2 3.5a（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.7](../../ARCHITECTURE.md)。
- **代码缺口与修复**：`AppItem`/`api.appView` 补齐完整 OIDC 策略读模型；新增 `app-policy.ts` 负责列表文本投影、白名单校验与 PATCH 负载；`saveApp` action 复用 `APP_TOGGLE` 更新意图并把策略 patch 透传到现有 `PATCH /api/v1/apps/:id`。
- **配置/数据模型决策**：客户端类型与 token endpoint auth 只读，PATCH 不带 `client_type`/`client_secret`；创建 confidential 的一次性 secret 展示不变，类型切换未开放；服务端 `ValidateAppPolicy` 保持唯一权威，客户端校验只做即时反馈。
- **修改范围**：`apps/console-web/src/{api,data,app-policy,pages-config,write-actions,write-ports,http-write-port,i18n/messages}` 与相关单测/e2e、e2e fixtures、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：`make test`、`make check-deploy-contract` 全绿；console 97 条单测与 `tsc --noEmit` 通过；新增用例覆盖完整字段往返、白名单拒绝、本地回环、saveApp 意图、失败保留草稿。Playwright 规格新增 2 条应用策略用例，`playwright test --list` 解析 37 条通过。
- **剩余验收项**：浏览器 e2e 未在本机实际执行；secret 轮换/类型切换的一次性凭据交付仍是独立缺口，未在本批开放。

## 6. ABAC 条件校验与管理页（3.5 的第二部分）

[normalizeABACInput](../../../apps/admin-apiserver/internal/service/abac_service.go)目前只校验 effect、resource/action 和 JSON 序列化，没有条件树语义校验。[rbac.Condition](../../../packages/go/rbac/abac.go)在鉴权时才检查缺失 attr/不支持的操作符等错误；空 Conditions 对资源/动作无条件生效。

- 先建立保存时的服务端条件校验，规则与实际 evaluator 一致。覆盖节点结构、支持操作符、必要字段和值类型，明确空条件及组合节点语义；非法条件在持久化前拒绝。
- 初版提供独立 ABAC 页面及 JSON 条件编辑、列表、增改删、启停流程；复用现有 CRUD、写模块、路由权限与失效机制。可视化规则构建器不属于本次评审范围。
- 页面明确 allow/deny、资源/动作、启停和优先级的实际含义；对空条件的全量生效行为给出明确提示。
- 完成条件：非法条件保存返回校验错误，不留到鉴权阶段失败；合法策略按预期匹配；deny 优先、租户隔离和写后权威策略变化有验证；无权限/保存失败时不显示成功。

### 批次 6 实施记录（2026-12-04）

- **对应项**：TODO P2 3.5b（已完成并从 TODO 移除），实现记录见 [ARCHITECTURE §15.8](../../ARCHITECTURE.md)。
- **代码缺口与修复**：新增 `rbac.ValidateCondition` 并在 `normalizeABACInput` 与 `decodeCondition` 共用；空条件归一为 `{}` 并在求值时按全量生效处理。新增独立 ABAC 管理页及 `ABAC_CREATE/ABAC_SAVE/ABAC_DELETE` 生成契约意图，支持列表、JSON 编辑、增改删与启停。
- **配置/数据模型决策**：条件规则与 evaluator 支持的 `all/any/not` 和 `eq/ne/gt/gte/lt/lte/in/not_in/contains/starts_with/pr` 一致；未知字段/组合混用/空组合/缺值/错误值类型在保存前拒绝。客户端只做基础校验，服务端是条件语义权威；写路径仍由 UoW 递增 `policy_version` 触发权威快照失效。
- **修改范围**：`packages/go/rbac/abac.go`、`apps/admin-apiserver/internal/service`、`packages/go/platform/admincontract` 与生成 TS、`apps/console-web/src/{abac-policy,use-abac-policies,api,data,pages-config,write-*,i18n,App.tsx}` 及相关单测/e2e、ARCHITECTURE/TODO/本评审文档。
- **验证结果**：`make test`、`make check-deploy-contract` 全绿；新增 Go 条件树校验与保存前拒绝用例；console 99 条单测与 `tsc --noEmit` 通过，新增 ABAC 草稿、写意图与页面 e2e 用例；`playwright test --list` 解析 39 条通过。
- **剩余验收项**：浏览器 e2e 未在本机实际执行；可视化条件构建器不在本轮范围；实际部署后的写后生效仍按既有 `policy_version` 验收链路执行。

## 验证与交接记录

- 本轮批次 0～6 均已留下「对应项 / 代码缺口 / 配置决策 / 修改范围 / 验证结果 / 剩余验收项」记录，结论已汇总到 [ARCHITECTURE.md](../../ARCHITECTURE.md) §15.2～15.8。
- Go 全量 `make test`、`make check-deploy-contract`、`git diff --check` 通过；console 单测 99 条与 `tsc --noEmit` 通过；sdk-js 28、sdk-react 47、pages-web 23 条单测通过。Playwright 因本机依赖故障只完成 `--list` 解析（39 条），未执行浏览器交互。
- 未配置/未执行的外部依赖：真实 Redis 故障、SMTP/broker、邮件实际到达、DNS/SPF/DKIM/DMARC、退信与配额告警仍在 TODO P1 1.5；真实浏览器 e2e 需完整前端依赖环境补跑。
- 本评审轮已全部实施，按 [文档维护约定](../../README.md) 归档为历史记录；后续以 ARCHITECTURE §15 与 TODO 为准。
