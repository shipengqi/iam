# 架构体检交接 — 2026-12-02（第五轮候选）

> 基线：`main @ 460290a`（`implementation/2026-12-02-deepening-4` 已合入）。
> 生成时间：2026-12-02 16:10 GMT+8。本文件用于把「体检结果」交给另一个会话直接执行，不需要重新扫描。
> 可视化报告：`$TMPDIR/architecture-review-20261202-160946.html`（本机绝对路径
> `/var/folders/z2/1fb89bzn3ll2f7h7z7w66wjc0000gn/T/architecture-review-20261202-160946.html`）。
> 临时目录文件不进仓库；若换机器，以本文件为准。

---

## 0. 本轮范围与方法

- 已完成的四轮深化（`implementation/2026-12-02-deepening` 至 `-4`，共 18 个候选）已全部排除，不在本轮重复建议。
- 扫描范围：`apps/auth-service/**`、`packages/go/rbac`、`packages/go/sdk`、`apps/console-web/**`、`apps/pages-web/**`、`packages/sdk-js/**`、`packages/sdk-react/**`、`packages/ui/**`；admin/shared 包由主会话直接读 `apps/admin-apiserver/internal/scim/**` 与 `internal/repository/**` 补齐。
- 三个并行探索中，admin/shared 那个因 429 限流失败；其两个结论（SCIM 读路径、内存仓储）来自主会话的直接阅读，证据仍逐条标注，但**尚无人做第二遍独立核实**。
- 所有候选都过过 deletion test：删除/合并后复杂度应集中，而不是平移或扩散。
- 术语严格按 `codebase-design`：module / interface / implementation / depth / seam / adapter / leverage / locality；领域名按 `GLOSSARY.md`（用户账号、组织、组织成员关系、角色授权、角色作用域、认证上下文、审计事件、登录会话、目标租户等）。

## 1. 候选清单（按报告顺序）

### C1 — Give the auth HTTP surface one seam · **Strong** · in-process

- **Files**：`apps/auth-service/internal/handler/oidc_handler.go:784–840`（CombinedRouter 与 `strings.HasPrefix` 分发）、`router.go:110–143`、`webauthn_router.go:52–82`、`federation_router.go:23`、`captcha_router.go:29`、`public_router.go:41`、`authapp/build.go:216–231`（装配）。
- **证据**：7 个独立 `gin.New()` engine 挂在一个按路径前缀转发的 `CombinedRouter.ServeHTTP` 后；请求级事实各写各的——`tenant header` 检查 6 处、`cookieSecure` 3 处、`decodeJSON` 2 处、错误映射 3 处。同一「缺租户」条件在 `end_session` 返回 `CodeValidation`，其他路由返回 `CodeTenantMissing`。新端点落在错误前缀上会静默 404。
- **深化方向**：一个 HTTP module 持有 route table；租户解析、解码、cookie 策略、错误映射、准入判定都在它的 interface 之下；端点只声明策略。
- **测试**：一个 HTTP surface 上的表驱动测试覆盖租户缺失 / 错前缀 / cookie 策略；删除各 router 内的重复请求缝。
- **风险**：路由多、改动面大；`CombinedRouter` 的 nil 适配（WebAuthn / federation 未装配时返回 404）要保留。

### C2 — Resolve a token once · **Strong** · in-process · **首选**

- **Files**：`apps/auth-service/internal/grpcserver/server.go:212–231`（ValidateToken）、`:424–436`、`:447–469`（Authorize）、`apps/auth-service/internal/handler/oidc_handler.go:763–779`（userinfo）。
- **证据**：`VerifyToken → 按错误分类 reason code → BindTenant → Admit → 用户账号 UserActive` 在 ValidateToken 与 Authorize 各写一遍；`strings.Contains(strings.ToLower(err.Error()), "expired")` 两处逐字重复；`userinfo` 走第三套子集（只区分 `ErrRevocationUnavailable` → 503，其余 401），完全不做准入与 active 检查。语义已经分叉：ValidateToken 把 `claims.TenantID != requested` 判为 `CodeTenantMismatch` 拒绝；Authorize 把 requested 当作 `目标租户`，跨租户平台操作是合法路径。
- **深化方向**：`identity.Resolve(ctx, token, requestedTenant) (Resolved, reasonCode, error)` 一个 module 产出 claims、绑定后的租户、准入后的事实；RPC 只把结果映射成各自的响应。
- **测试**：revoked / expired / revocation-unavailable / tenant mismatch / disabled 一张表测一次；RPC 测试只断言决策映射。
- **风险**：Authorize 的跨租户平台分支（`platform.manage` / `tenant.manage`）不能丢；`CodeTenantMismatch` 在新 module 里要能表达「拒绝」和「目标租户不同」两种语义，或在 module 外由调用方区分。

### C3 — Declare `Evaluate` on the policy interface · **Strong** · in-process

- **Files**：`apps/auth-service/internal/grpcserver/server.go:72–76`（`PolicyChecker` 只有 Check/RolesFor/Invalidate）、`:497–539`（匿名 interface 断言 + 完整 fallback）、`apps/auth-service/internal/policysnapshot/snapshot.go:155–174`（同款断言）。
- **证据**：生产 adapter `Snapshot` 始终实现 `Evaluate`，所以 grpcserver 永远走断言分支；下面的 `RolesFor + Check + adm.PolicyVersion()` fallback 生产不可达，却是很多单测唯一走到的路径，而且 fallback 用准入时的旧 `policy_version` 给新决策贴标签。
- **深化方向**：把 `Evaluate(...) (rbac.Decision, error)` 写进 `PolicyChecker` / `Checker`，删除两处断言与 fallback。
- **测试**：一个决策路径；测试用 adapter 必须实现同一 interface。
- **风险**：ADR-0011（权威策略版本）不能重开——本候选只移除第二条贴标签路径。

### C4 — One encoding for an 审计事件 · **Strong** · local-substitutable

- **Files**：`packages/go/notify/audit.go:46–70`（`Auditor.Record` → MQ payload）、`apps/worker/internal/consumer/dispatcher.go:126–155`（`auditFromDomainChange`）、`apps/worker/internal/consumer/audit.go:28–115`（`AuditHash` + `GormAuditSink`，`:113–114` 把 `outcome`/`occurred_at` 塞进 `Details`）、`apps/worker/internal/consumer/audit_chain.go:279–310`（`auditEventFromRow` 反向拆包）、`:245–258`（pre-F2 legacy 哈希分支）。
- **证据**：同一个 `审计事件` 有四种表示（内存 struct、MQ payload、row + metadata 打包、反向投影重算哈希）；打包规则在两个文件里镜像；验证器已经因为一次编码变更背上 legacy 兼容分支（"Pre-F2 rows hashed an absent details map as JSON null"）。
- **深化方向**：一个 audit module 拥有 `Encode(event) → row`、`Decode(row) → event`、`Hash(prev, event)`；sink 与 verifier 都过同一个 seam，metadata 打包不再泄漏到调用点。
- **测试**：encode/decode 往返 + 链重算，固定时间/固定 details；legacy 分支显式化并保留测试。
- **风险**：ADR-0011 的交付与幂等语义不动；历史行必 exploded 通过 legacy 路径验证。

### C5 — Give SCIM reads one query interface · **Worth exploring** · local-substitutable

- **Files**：`apps/admin-apiserver/internal/scim/users.go:91–137`、`groups.go:94–137`、`filter.go:217–438`、`router.go:25–26`（`maxResults = 10000`）。
- **证据**：两条 list 路径都先按 200 一页扫到 10,000 行，再对每行做 `loadUserExt` 或 `ListMembers`（N+1），随后在 Go 里对 `[]any` 做 filter / project / sort / pageSlice。`totalResults` 只能反映被扫到的前缀；`schema.go:16` 又对外声明 `filter.supported.maxResults = 200`，与实际 10,000 不一致。
- **深化方向**：`List(criteria) Page` 小 interface；filter AST 与 projection 留在 module 内，adapter 负责 pushdown 与真实 total。
- **测试**：criteria → page 的表驱动测试；超过扫描上限的 filter 能返回真实总数。
- **风险**：改动面大，且仓库已有 SCIM 契约测试（`scim/*_test.go`）；先确认 filter 的全部语法都要能下推，否则只能先收口「扫描 + 投影 + 分页」而保留内存 filter。
- **核实优先级**：这是 admin/shared 扫描失败后由主会话直接读出的候选，落地前建议再读一遍 `filter.go` 与现有分页测试。

### C6 — One issuer for pending-login challenges · **Strong** · in-process

- **Files**：`apps/auth-service/internal/usecase/auth_usecase.go:224–257`、`apps/auth-service/internal/handler/webauthn_router.go:262–292`、`apps/auth-service/internal/handler/mfa.go:284–308`（`failWithRestricted`）。
- **证据**：「`认证上下文` 未完成 → 签发受限事务 → 组装 `needs_mfa` envelope（`mfa_token`/`expires_in`/`purpose`/`available_factors`）」写了三遍。账密路径按 `authn.State` 决定 `PurposeEnroll`/`PurposeLogin` 并用 `decision.Available`；Passkey 路径硬编码 `PurposeLogin` 且带 `UserVerified`；MFA 路径硬编码 `PurposeEnroll` 且 `available_factors` 写死 `[TOTP, WebAuthn]`。
- **深化方向**：`pending.Begin(ctx, challenges, subject, binding, decision)` 一个 module 拥有 state→purpose/code/message/factors/envelope 的映射；三个入口只提供 decision。这里绝不签发 token 或 `登录会话`。
- **测试**：四个 `authn.State` 一张表；入口测试只断言调用了同一 module。
- **风险**：ADR-0008/0009 不重开；三种入口的 HTTP 状态码虽都在错误分支，仍要逐字保持。

### C7 — A console 组织 directory · **Strong** · in-process

- **Files**：`apps/console-web/src/pages-basic.tsx:71–107`、`pages-access.tsx:116–117`、`components.tsx:66–85`、`scope.ts:33–37`、`data.ts:46`。
- **证据**：`组织` 树从物化 `path` 字符串读取，六处各自解释：rail 用 `paddingLeft: parentId ? 28 : 10`，孙子节点与子节点同缩进；「有子节点」由 `path !== ""` 推断；原始路径 `/1/12/18` 直接显示给用户；`RoleBinding.orgID` 与写意图 `orgId` 拼法不同，本地新增绑定拿不到 `orgID`，于是从 `inScope` / `roleScope` 里消失。
- **深化方向**：`org-directory.ts`，`createOrgDirectory(orgs)` → `{ name, org, children, ancestors, flatten }`；`ScopeRail` 消费 `flatten()`，绑定统一用一个 `OrgRef`。
- **测试**：纯表格测试深度、孤儿、环、多根；本地绑定加入后仍在作用域内。
- **风险**：`scope.ts` 是上一轮刚落地的 `角色作用域` module，本候选是补它的输入形态，不要重写 `inScope` 语义。

### C8 — Declare page data dependencies once · **Worth exploring** · in-process

- **Files**：`apps/console-web/src/store.tsx:84, 109–111, 246–249`、`pages-basic.tsx:11–13`、`pages-access.tsx:11–12`。
- **证据**：每个页面把集合集合手写两遍（error pick 与 retry 序列）；store 用单个 `retryOnlyRef` 槽并在加载后清空，所以 `retryCollection("roles"); retryCollection("permissions")` 只重试 permissions；Overview 只重试 apps。页面还用 `errors.a ?? errors.b` 只露第一个错误。
- **深化方向**：`useCollections(["roles","permissions"])` → `{ loading, errors, retry }`；store 暴露 `retryCollections(list)`，保留按集合的错误。
- **测试**：依赖集合 reducer；声明 N 个集合就产生 N 次重试的回归测试。
- **风险**：与上一轮「按集合错误」是同一条 seam 的延伸，不要回退到全局 error。

### Set aside（本轮明确不单列）

- 联邦 provider 解析在 6 处重复 `ParseIdPConfig` / `callbackURL` —— 与 C2 同形，做 C2 时可顺带收口。
- `Status != "active"` 仍 5 处；`iam_sso` cookie→session reader 3 处且错误码不一致（`401`/skip/`400`）。
- 三份品牌主题形态；五种时间表示，其中 audit 过滤器用 `event.at.includes("今天")` 匹配中文展示串，live 数据永远匹配不上。
- 内存仓储 adapter 手工镜像软删与 version-CAS 语义（约 1000 行、14 个测试文件依赖）；seam 已有两个真 adapter，需要的是测试策略取舍，不是再加一层。

## 2. Top recommendation

**C2 — Resolve a token once。** 三个调用点、安全关键规则集、已经出现语义分叉（租户不匹配一处拒绝一处当成平台目标；revoked/expired 在第三处塌成一个码）。interface 小、波及面只有两个 RPC 加一个端点，一张表测试能替掉三份残缺测试。之后的每个 auth 改动都落在一个 seam 上。

## 3. 下一个会话怎么开始

1. 读本文件与 `GLOSSARY.md`、`docs/adr/`（尤其 0004、0005、0007、0008、0011）。
2. 用 Skill `grilling` 走决策树：约束、依赖、深化后 module 的形状、seam 后面放什么、哪些测试能活下来。
3. 决策中若产生 `GLOSSARY.md` 里没有的概念，用 Skill `domain-modeling` 就地补术语；若用户以 load-bearing 理由否决候选，可提供 ADR 记录。
4. 若要设计 alternative interfaces，用 Skill `codebase-design` 的 design-it-twice 并行子代理模式。
5. 新分支建议命名 `implementation/2026-12-02-deepening-5`（历史四轮按此递增）。

可直接粘贴的开场：

> 读 `docs/DEEPENING-REVIEW-HANDOFF-2026-12-02.md`，从候选 C2「Resolve a token once」开始 grilling；先核实文件行号与跨租户平台分支，再决定 module 的 interface。不要动前四轮已落地的候选。

## 4. 验证与交付习惯（来自前四轮的实际做法）

- Go：`make test`、`make lint`；TypeScript：`pnpm -r test`。
- admin repository/service 集成测试需要本地 DB：`B1_DB_DSN=postgres://postgres@localhost:5432/iam_arch`（22 个迁移手工 apply）。已知基线失败 `TestSoftDeletedBusinessKeyCanBeReused` 与改动无关。
- 用户在前几轮要求落地后做部署验证：`deploy/ecs/deploy.sh` 全量发布 → 公网 healthz / Discovery / config.json / 未登录 admin API 401 → 用远端 0600 密码文件里的 bootstrap admin 真实登录 smoke（密码不得写入日志）→ 检查容器无 panic/fatal/ERROR。
- 前几轮交付路径：推分支、开 PR、`gh pr merge --merge` 合入 main，本地 main ff。是否部署/合并需按当轮用户指令确认，不要默认执行。
- 历史执行记录见 `.workbuddy-ai/memory/2026-12-02.md`（append-only，勿覆盖）。
