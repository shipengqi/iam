# 架构体检交接 — 2026-12-02（第八轮候选）

> 基线：`main @ c5e02fa`（第七轮 8 个候选已提交推送，工作区干净）。
> 用途：交给另一个会话**直接执行**，不需要重新扫描。
> 可视化报告：[architecture-review-round8.html](architecture-review-round8.html)（同一目录，含每个候选的 before/after 图）。
> 本轮只做评审：未改代码，未提出任何 interface 签名。

---

## 0. 范围与方法

- 已排除前七轮 17 个深化提交（`4840b7f` … `c5e02fa`）涉及的 **220 个文件**与全部已落地候选：auth 装配图、密码登录、MFA 完成、logout、OIDC client eligibility、cookie policy surface、SSO store contract、federation resolved/binding/recent-auth、worker dispatcher、notify delivery、authoritative policy、console-web transport/write ports/status/audit-time/OIDC/Role Scope、datascope predicate、SCIM 事务写、account eligibility、error shape、outbox/uow 等。
- 已读 `GLOSSARY.md`、`docs/adr/0001`–`0011`、`git log --oneline -60`；近 60 提交的高频文件优先（worker consumer、auth handler/federation/oidc、admin service/repository、console-web、platform/mq、db、outbox、deploy/ecs），并扩到历次深化未拥有的区域。
- 每个候选都过过 deletion test：删除/合并后复杂度应**集中**，而不是平移或扩散。
- 术语严格用 `codebase-design`：module / interface / implementation / depth / seam / adapter / leverage / locality；领域名按 `GLOSSARY.md`（用户账号、组织成员关系、角色授权、角色作用域、认证上下文、凭据代际、登录会话、Refresh 轮换链、审计事件、组织数据范围、身份源命名空间等）。

## 1. 候选清单

### C1 — 把凭据代际判定收进一个 deep module · **Strong** · in-process · **首选**

- **Files**：`apps/auth-service/internal/oidc/{keys.go,verify.go,flow.go,refresh_store.go,refresh_commit.go}`、`internal/authapp/{build.go,config_test.go}`。
- **证据**：`keys.go` 有两套构造子 `NewKeyManager(issuer)` / `NewVersionedKeyManager(issuer, checker)`；`CheckGeneration` 在 `credentialChecker == nil` 时直接 `return nil`。校验以 `if checker != nil` 散在 6 处（`keys.go:63`、`verify.go:148`、`refresh_store.go:207`、`refresh_commit.go:314/420`、`flow.go` 三处代理判断）。全仓约 **40 处 `NewKeyManager`，全部在 `_test.go`**；`NewVersionedKeyManager` 唯一生产装配在 `build.go:107`。`verify.go:133` 还把 client eligibility 与 checker 的 nil 绑在一起：用弱构造子时 access token 验签会同时跳过代际校验、客户端资格与 503 fail-closed。`flow.go:171/210/265` 跨 seam 读 `f.keys.credentialChecker` 私有字段；`authapp/config_test.go:10–30` 用 `os.ReadFile("build.go")` 扫源码文本来证明生产装配没回退，测试越过 interface 直达源文本。
- **深化方向**：一个 module 拥有 `credentialstate.Checker` + client 策略 + revocation store 的组合不变量，对外只回答「这个认证上下文能否继续用于签发 / 验签 / Refresh 轮换链续期」。测试注入显式、确定性的 adapter，而不是用 nil 关掉守卫；`Flow` 不再读私有字段。弱构造子与源文本断言测试消失。
- **测试**：一张表覆盖代际不匹配 → 拒绝、状态不可确认 → 503、权威状态有效 → 放行；签发 / 验签 / 刷新共用同一判定。
- **风险 / ADR**：**实现已偏离** ADR-0005（代际不匹配即拒绝、无法确认权威状态返回 503）、ADR-0007（回取时重检代际/会话/family）、ADR-0008（状态不可确认时不采用旧的较弱策略）。`refresh_commit.go` 的 `revalidateResult` 在 nil checker 下跳过重检，正落在 ADR-0007 验收点上。不要重开 ADR，只把实现拉回 fail-closed。

### C2 — 给双方言迁移一个拥有 parity 契约的 module · **Strong** · ports & adapters

- **Files**：`migrations/mysql/*.up.sql`（23）、`migrations/postgres/*.up.sql`（22）、`deploy/docker/migrate.sh`、`scripts/verify-{b1,b2,b3,c1}-migrations.sh`、`packages/go/platform/db/dbtest/fixture.go`。
- **证据**：「按版本顺序应用 + 跳过已应用 + 记录版本」被复制 6 份（`migrate.sh` 2 个方言循环 + 4 个 verify 脚本），版本截断各不同（000016/17/18/19），**没有任何脚本执行到 `000023`**。编号已分叉：`000013_jwks_active_unique` 只存在于 mysql，PG 把同一约束内联在 `000012`；mysql 用生成列模拟 PG 的部分唯一索引。更实质的是 `000023_f2_delivery_receipts` 的审计链头回填：mysql `ON DUPLICATE KEY UPDATE` 覆盖链头并声明支持部分应用恢复，pg `ON CONFLICT DO NOTHING` 保留旧链头，差异只在失败恢复路径暴露。
- **深化方向**：一个 migration module 拥有版本顺序、幂等、方言翻译、失败恢复语义；生产 `migrate.sh` 与 4 个 verify 脚本都调用它；contract test 让两个 adapter 从同一声明产出 DDL 并断言链头回填等副作用等价。
- **测试**：无 DSN 也能跑的 parity 契约；现有 `dbtest/fixture.go` 与 `*_integration_test.go` 无 DSN 即 `t.Skip`，无法覆盖该链路。
- **风险 / ADR**：与 ADR-0011（审计链头与业务写入同事务）的**实现契约**相抵触：链头初始化语义在两方言间分叉会削弱不变量。非决策冲突，不重开 ADR。
- **C2 已完成**：`packages/go/platform/migrate` 拥有顺序/幂等/方言/恢复声明，`packages/cli/cmd/migcontract` 为唯一 CLI adapter，`migrate.sh` 与四个 verify 脚本改走该 adapter；`000023` MySQL 链头回填改为保留既有值，与 PG `ON CONFLICT DO NOTHING` 等价；000012/000013 以不可重编号的 alias 记录。DSN-free 契约可用 `make test-migrate`。

### C3 — 让每个进程拥有一个 LoadConfig module · **Strong** · in-process

- **Files**：`apps/auth-service/internal/authapp/config.go`、`apps/worker/cmd/worker/main.go`、`apps/admin-apiserver/cmd/{admin-apiserver,platform-bootstrap}/main.go`、`apps/admin-apiserver/internal/auth/resilient.go`、`apps/auth-service/internal/ratelimit/limiter.go`、`packages/go/platform/httpmiddleware/cors.go`（另有 transport.go、webauthn/config.go、mq、secret、tenantadmission 各自读 env）。
- **证据**：全仓 4 个重复定义的 `env()/envInt()`，另有 `secondsEnv`/`millisEnv`/`splitEnv`/两套 `EnvInt`。默认值已漂移：`DB_DSN` 在 worker 是 `admin:Aa123456@…`、在 authapp/admin 是 `iam:iam_dev@…`；`SMTP_FROM` 是 `no-reply@iam.local` vs `noreply@localhost`。`worker/main.go:62/99/100` 的 `strconv.Atoi(env(...))` 用 `_` 静默吞掉解析错误（`SMTP_PORT="abc"` → 0），而 `ratelimit.EnvInt`（仅 2 个调用点）与 `internalauth.EnvInt`（仅 1 个）严格校验且有单测 —— 纯函数抽出来便于测试，真实 bug 留在 locality 之外的调用点。只有 authapp 有 deep `LoadConfig(version) (Config, error)`。
- **深化方向**：每个进程一个 deep `LoadConfig` module，拥有键名、类型、默认值、校验与错误模式，产出 typed Config；散落的小 helper 被吸收进 implementation，env 读取成为唯一 adapter 下的实现细节。
- **测试**：三个进程共用的默认值一致性断言 + 非法值启动期负例；`config_test.go` 的源文本断言测试可由 typed Config 的断言替代。
- **风险 / ADR**：无直接冲突；ADR-0002/0008 依赖 `AUTH_ISSUER`、`COOKIE_SECURE`、`AUTH_REGION` 跨进程一致，默认值漂移会侵蚀前提。

### C4 — 把重试熔断从 6 个 RPC 包装器收成一个 interceptor · **Worth exploring** · in-process

- **Files**：`apps/admin-apiserver/internal/auth/resilient.go`、`packages/go/proto/auth.proto`、`packages/go/sdk/authorizer.go`、`apps/admin-apiserver/internal/auth/{middleware.go,resilient_test.go}`。
- **证据**：`resilient.go:180–245` 是 6 段逐字相同的 7 行转发样板，interface 宽度（`authpb.AuthServiceClient` 6 个方法 + `...grpc.CallOption`）几乎等于 implementation 宽度；唯一有价值的是 `invoke` 里 40 行重试/熔断状态机。生产只调用 3 个 RPC（`Authorize`、`RevokeUserTokens`、`ClearLockout`），另 3 个只为满足 `var _ authpb.AuthServiceClient` 断言而存在。proto 每加一个 rpc，这里就被迫加一段样板 —— 方法列表跨 seam 泄漏。`sdk.AuthRPC`（2 方法）与 `AuthorizeClient`（1 方法）证明窄 interface 可行。`resilient_test.go` 的 `fakeAuthClient` 必须实现全部 6 个方法，还要直接改 `c.now` / `c.sleep` 私有字段才能触达状态机。
- **深化方向**：策略改为 `grpc.UnaryClientInterceptor`（一个函数），现有与未来 RPC 自动获得同一策略；调用方 port 窄化到实际 3 个 RPC。
- **测试**：不再伪造 6 方法 client；状态码映射（`codes.Unavailable → 503`）保持。
- **风险**：删除测试表明 `ResilientClient` 的行为 earns its keep（删掉会把状态机推进 3 个调用点），浅的是 seam 形状，不是行为。ADR-0004 的 503 语义一致，无冲突。

### C5 — 给管理面 HTTP interface 一个跨语言 owner · **Worth exploring** · ports & adapters

- **Files**：`api/openapi/.gitkeep`（目录内只有占位文件）、`apps/admin-apiserver/internal/handler/router.go`（851 行 / 68 条注册）、`apps/console-web/src/{api.ts,write-ports.ts,http-write-port.ts,local-write-port.ts,write-actions-coverage.test.ts}`、20 个硬编码 `/api/v1` 的测试。
- **证据**：同一「管理面接口」概念被复制成 68 条 Go 注册、34 处 TS 路径、32 个写意图（两份并行 switch）、20 个测试字面量 + 32 条手工 `CASES`（注释写 31、断言写 `CASES.length === 32`，已漂移）。新增写意图要改 `WriteParams`、两个 port 的 switch、`ACTION_META`、覆盖表与 router。`http-write-port.ts` 的 `default: throw` 与 `local-write-port.ts` 的 274 行 switch 是两份并行枚举。已有 2 个 adapter 却无共享 module，seam 是 real 但 interface 真相源是四处字符串。
- **深化方向**：一个 contract module 拥有路由描述符（path + method + 请求/响应类型 + 所需权限），gin 注册与 TS client 由它生成；`WriteIntent` 与覆盖表由同一声明派生。
- **测试**：覆盖测试不再手工枚举；集成测试不再自己拼路径字符串。
- **风险**：console-web 的 transport seam / write ports / status / audit-time / Role Scope 已在 `c6019ee`、`d7cba8d`、`c02b7d7`、`c5e02fa` 深化过，本条不是重提那些，而是补跨语言契约 owner。ADR-0001/0003 的服务端判定不搬进前端。

### C6 — 让部署 env 契约与 OIDC 客户端登记各有一个 owner · **Speculative** · ports & adapters

- **Files**：`deploy/ecs/deploy.sh`、`deploy/ecs/docker-compose.yml`、`deploy/ecs/test-env.env.example`、`deploy/helm/iam/{templates/configmap.yaml,values.yaml}`、`deploy/docker/config-{console,pages}.json.template`、`docker-compose.yml`、`configs/*.env.example`、`apps/{console-web,pages-web}/src/runtime-config.ts`。
- **证据**：`deploy.sh:181–192` 的 14 键 `grep -v` 黑名单手工镜像 `authapp/config.go`/`worker/main.go`/`resilient.go`/`webauthn/config.go` 所读键名，新增 env 键不会报错、只会静默沿用旧值；`:250–270` 内联 `INSERT INTO apps (13 列)` 手工镜像表形状，而 `000019`/`000021` 仍在给 `apps` 加列。`external_url()`（L172）与 `url()`（L311）是同一函数写两遍，两个 `runtime-config.ts` 几乎逐字相同。唯一断言是两次 healthz curl；没有测试校验「生成键 ⊆ 被解析键」或内联 SQL 与迁移后的表一致。
- **深化方向**：一个部署契约 module 拥有 env 键（键名/类型/默认值/消费方）与 OIDC 客户端登记形状，compose/helm/ecs/docker/frontend runtime 作为 adapter 由它生成；登记改走受控 module 而非内联 SQL；两个 contract test 校验键集合与实体一致性。
- **风险**：与 ADR-0010（OIDC 客户端登记）、ADR-0008（授权事务条件）相关但无直接冲突。改动落在部署链路，需按 `docs/REMOTE-DEV-ENV.md` 的 ECS 测试环境验收。

## 2. Top recommendation

**C1**。其余五条是结构摩擦，这一条是语义正确性：ADR-0005/0007/0008 要求的 fail-closed 判定被约 40 个测试使用的降级构造子关掉，同一判定分散在 `KeyManager`、`RefreshStore`、`Flow` 三处，seam 真实存在却无人拥有。深化后 locality 与 leverage 一次性回归，测试终于能经由 interface 触达生产行为。

## 3. 执行前须知

- **不要重开 ADR**：C1 与 C2 是「实现偏离已接受规则」，不是决策冲突；修复方向是把实现拉回规则。
- **不变量**：不得重新引入 `err == nil → 默认配置放行` 的吞错分支（租户准入 fail-closed，`HANDOFF §4.20`）；C3 的解析错误同样应显式失败而非静默回退。
- **不做过度旧代码兼容**：项目处于开发阶段，可直接删除旧接口、deprecated 包装层与旧签名兼容壳，以 deep module 为唯一真相源。
- **验证**：落地后跑 Go 全包 `go test ./...` + `go vet`，`pnpm -r test` / `pnpm -r typecheck` / `pnpm -r build`；DB/E2E 依赖测试按环境跳过。
- **部署、提交、推送需用户明确授权**，不默认执行；本轮交接文档与报告的提交推送已获本次授权。
- 一轮结束、候选全部验收后，按 `docs/README.md` 的维护约定把 `reviews/2026-12-02/` 整轮 `git mv` 进 `archive/<日期>/` 并加结局横幅。
