# IAM 平台全面代码体检报告（2026-11-29，已归档）

> **状态：已被取代，仅作历史追溯。** 2026-12-01 移入 `docs/archive/2026-11-29/`。当前审查见 [reviews/2026-11-30/](../../reviews/2026-11-30/00-OVERVIEW.md)。
> 审查目标：验证「项目能否稳定跑通」，优先于代码/性能优化。
> 方法：实际执行构建/测试 + 三路独立代码审查（auth-service / admin+RBAC / 前端+部署），所有关键结论逐条核实源码，不采信文档宣称。
> 审查时工作区：干净，`git log` 最新 `f0c147a`。

---

## 一、实际验证结果

| 检查项 | 命令 | 结果 |
|---|---|---|
| Go 全量构建 | `go build <9 个模块>` | ✅ 通过 |
| Go 全量测试 | `go test <9 个模块>` | ✅ 通过（40+ 包） |
| Go 静态检查 | `go vet` | ✅ 通过 |
| 前端全量构建 | `pnpm -r build` | ✅ 通过（5 包） |
| 前端 E2E | `pnpm --filter @iam/pages-web test:e2e` | ❌ **62 通过 / 6 失败** |
| 未完成标记扫描 | TODO/FIXME/stub | 无生产代码残留 |

**关键判断**：编译与单测全绿 ≠ 真库跑通。单测大量使用内存替身，绕开了下述真实故障。

---

## 二、问题清单

### 🔴🔴 P0 — 默认配置下用户必然触发的登录死锁

**SSO 登录路径丢弃 captcha，输错 3 次密码后永久无法登录**

证据链（四环相扣，均已核实）：

1. `packages/go/domain/tenant_config.go:65` 默认 `CaptchaAfter=3`（`MaxFailures=5`）。
2. `apps/auth-service/internal/usecase/auth_usecase.go:130-155`：失败次数达阈值后，在**密码比对之前**强制要求 captcha，缺失即 400。
3. `apps/auth-service/internal/handler/oidc_handler.go:150-152`：`/api/v1/sso/login` 请求结构体只定义 `identifier`/`password`，且 `decodeJSON`（`router.go:95-102`）启用 `DisallowUnknownFields()` → 客户端连 captcha 字段都传不进来；`LoginInput` 也未塞 captcha。
4. `apps/auth-service/internal/lockout/lockout.go:58-62`：`Check` 在锁定期满时只置 `Locked=false`，**不重置 `Failures`**；`redis_store.go:27-45` 的 `Get` 原样返回计数。清计数唯一路径是登录成功（`auth_usecase.go:186`）。

上游同样丢弃：`packages/sdk-js/src/index.ts:179` 的 `ssoLogin` 入参不含 captcha；`packages/sdk-react/src/auth-transaction.ts:196` 的 SSO 分支只传 identifier/password。pages-web 登录页采集了 captcha 但在 SSO 分支被丢弃。

**影响**：默认 `SSOEnabled=true`，任何用户输错 3 次密码即被卡死，永远走不到密码比对、永远无法清计数，直到 Redis 24h TTL 到期或管理员解锁。现有测试只覆盖非 SSO 的 `/api/v1/auth/login`，完全未覆盖此链路。

**修复**：
1. `oidc_handler.go` 的 ssoLogin 请求结构体补 `captcha_id/captcha_mode/captcha_answer/captcha_x/captcha_y` 并透传 `LoginInput`；
2. `sdk-js.ssoLogin` 与 `auth-transaction.ts` SSO 分支透传 captcha；
3. `lockout.Check`/`Get` 在锁过期时归零 failures；
4. 补端到端测试：3 次错误密码 → 第 4 次带 captcha 成功登录。

### 🔴 阻塞级

**1. 软删除完全失效，删除用户/租户必报外键错**
- `packages/go/domain/entity.go:20,37,63,86`、`abac.go:19`、`scim.go:13,28` 用 `DeletedAt *time.Time`；GORM 仅对 `gorm.DeletedAt` 自动软删。
- `apps/admin-apiserver/internal/repository/gorm_user_repository.go:163` 注释称"自动转 UPDATE"，实际 `s.Delete()` 为物理删除；同类见 `gorm_org_repository.go:210`、`gorm_tenant_repository.go:113`、`abac_repository.go:108`。
- `migrations/postgres/000001_init.up.sql:63,100,136` 外键无 `ON DELETE CASCADE` → 删除在组织/有绑定的用户直接 500。
- 读方法（`gorm_user_repository.go:32-77`）无 `deleted_at IS NULL`。
- **修复**：统一改 `gorm.DeletedAt`；或保持 `*time.Time`，所有 Delete 改 `Updates({"deleted_at": now})`、读方法补过滤、外键加级联/部分唯一索引。

**2. `iamctl` 在生产配置下 100% 401**
- `packages/cli/cmd/iamctl/main.go:52-70` 的 `apiCall` 只设 `Content-Type` 与 `X-Tenant-ID`，不发 `Authorization`。
- `apps/admin-apiserver/internal/handler/router.go:43` 无条件挂 `WithAuth`；`auth/middleware.go:52` 无 Bearer 直接 401。
- **修复**：增加 `--token`/`IAM_TOKEN`，写 `Authorization: Bearer ...`。

### 🟠 必须修复

**3. 前端 E2E 6 个用例持续红灯** — `make test-e2e-web` 永远失败。根因为实现与测试脱节：`apps/pages-web/e2e/flows.spec.ts:5,20` 等待注册/找回页的验证码，但源码（`Register.tsx`、`ForgotPassword.tsx`）已故意不渲染验证码；`:28` 期望透传服务端错误文案，但 `packages/sdk-react/src/auth-transaction.ts:139-145` 的 `messageOf` 设计上优先 i18n 兜底。修复二选一：更新测试断言，或恢复功能。

**4. console 9 个写操作"后端有端点却只改本地内存、刷新即丢失"**
- `apps/console-web/src/write-actions.ts:64-71` 将 `ROLE_CREATE`、`ROLE_PERMISSIONS_SAVE`、`ROLE_BINDING_ADD/REMOVE`、`PERMISSION_CREATE/DELETE`、`IDP_CREATE`、`USER_PASSWORD_RESET` 标为 `localOnly: true`；`write-transaction.ts:57` 使其走 `local-gap`。
- 但后端 `router.go:154,162,171-183` 这些端点均已存在。
- 注：WEBHOOK/APP/BRANDING/POLICY/AUDIT_EXPORT 标 localOnly 属后端确实无端点的合理降级，不算缺陷。
- **修复**：在 `http-write-port.ts` 补这些 intent 的 HTTP 分支，把对应 `localOnly` 改为 false。

**5. 默认租户错配，首次启动必然对不上**
- `apps/console-web/src/oidc.ts:42` 默认 `acme-corp`；`apps/pages-web/src/App.tsx:70` 默认 `t_test`；`configs/seed.example.json` 建的是 `t-bootstrap`/`bootstrap`。
- 仓库无任何 `.env` 文件、无 README。
- **修复**：提供 `.env.local.example`，统一默认租户为 `t-bootstrap`。

**6. 示例 env 与实际代码严重漂移**
- `configs/private.env.example`、`saas.env.example` 写满代码不读的变量：`JWT_KEY_FILE/JWT_TTL/REFRESH_TTL/SSO_TTL/MAX_SESSIONS/CAPTCHA_PROVIDER/SMS_PROVIDER/EMAIL_PROVIDER/HIBP_CHECK`。
- 漏掉实际必需：`CORS_ALLOWED_ORIGINS`、`AUTH_REGION`、`IDP_ENCRYPTION_KEY`、`PAGES_BASE_URL`、`AUTH_GRPC_ADDR`、`RATE_LIMIT_*`。

**7. `make dev && make test-e2e` 凭据不通** — `Makefile:16-17` 的 `dev` 用基础 compose（PG 用户 `iam/iam_dev`），`test-e2e` 默认 DSN 却是 `admin/Aa123456`（仅在 `docker-compose.dev.yml` 覆盖层）。

**8. HANDOFF 启动文档端口陈旧** — `docs/HANDOFF.md:756` 写 `:8080`，实际 `vite.config.ts` 与 `main.go` 用 `:8080/:8081`，而文档 `:693,698` 又写 `:18080/:18081`，三处矛盾。

**9. 策略版本读-改-写竞态回退** — `apps/admin-apiserver/internal/service/tenant_service.go:140,204` 用 `t.PolicyVersion++` 整体写回，与 `gorm_tenant_repository.go:133-152` 的 `BumpPolicyVersion` SQL 原子递增竞态，会把版本写小；`:204` 注释声称发 MQ，实际无 notifier、不发事件。

**10. 多处认证链路起点未过准入**
- `apps/auth-service/internal/passwordreset/service.go:77-110` 的 `RequestReset` 注入 admission 却从不调用 → 任意 `X-Tenant-ID` 可对跨区租户发信+写令牌。
- `federation/service.go:107-142` 的 `Begin`、`handler/webauthn_router.go:147-174` 的 `loginBegin` 不做准入（只有 finish 做）。

**11. `/api/v1/sso/login` 与 `/oauth2/authorize` 无限流** — `oidc_handler.go:100-123` 只给 token/introspect 挂限流；且 `:341-344` 从 URL query 读账号密码，密码进访问日志/浏览器历史/Referer。

**12. MySQL 部署下 JWKS 并发启动竞态** — `migrations/mysql/000012_jwks_keys.up.sql` 无 active 唯一索引（PG 有）；`oidc/key_store.go:124-158` 的 `EnsureActiveKey` 无锁、无重读 → 多副本冷启动各签各的 key，水平扩展承诺在 MySQL 上不成立。

### 🟡 建议改进

- `rbac_admin_repository.go` 角色软删后读方法不过滤 `deleted_at`；唯一键含软删行 → 管理端可见但鉴权端无效，同名角色无法重建。
- `seed.go:188-199` 省略 `id` 时幂等破裂（先把随机 UUID 写入映射再 continue）。
- `rbac_admin_service.go:148-163` 的 `CreateBinding` 不校验 user/role/org 属于当前租户。
- `oidc/verify.go:49-63` 用 `WithValidate(false)`，验签不校验 `iss`/`aud`，影响 gRPC/userinfo/revoke/Bearer 主体。
- MQ 默认 `memory`（`main.go:254`），跨进程策略失效只靠 30s TTL / 5min 对账。
- `main.go:63` 忽略 `gdb.DB()` 错误，`defer sqlDB.Close()` 异常路径可能 nil panic。
- `tenantadmission/admission.go:29` 等注释与实现矛盾（重构残留），会诱导后续维护者写出降级分支。

---

## 三、确认无问题的方面

- **fail-closed 核心不变量完整保持**：`tenantadmission/service.go:82-97` 空租户 400、DB 故障且缓存过期 503、跨区 403、0→1 版本归一化全部落实；全进程唯一实例 + request memo + `main_wiring_test.go` 源码断言守护。
- `ErrNotFound → 默认配置` 有明确测试覆盖（`service_test.go:236`），属既定设计，非 fail-open。
- 五入口会话签发均经 `sessionissue.Issuer` 的 `Ticket` 类型约束，无法绕过。
- gRPC 主链路顺序（验签→租户一致→准入→用户状态 DB 直读→策略快照）正确；superadmin 仍要求 token 租户匹配。
- OIDC PKCE、授权码一次性消费、refresh 轮换+重放检测、`ErrRefreshInvalid→401` 与 `503` 语义分离均正确。
- 策略同步（启动预热、5min 对账、MQ 版本短路、重载失败不更新基线）完整。
- 迁移表/列与代码引用一致（PG/MySQL 双方言）；MQ payload 生产端与消费端契约一致。
- 13 个 RBAC 端点 handler 全部有实现，无空壳；DI 装配无 nil 漏装。

---

## 四、质量门禁结论

**❌ 打回修改 —— 当前状态不能称为"稳定跑通"。**

编译与单测健康，但真实 PG + 生产鉴权下存在：
- 1 个默认配置必然触发的登录死锁（P0）；
- 2 个确定性故障（软删外键 500、CLI 全量 401）；
- 前端 E2E 红灯与首次启动租户/env 错配。

**建议修复顺序**：
1. 🔴🔴 SSO captcha 死锁（P0）
2. 🔴 软删除外键 + CLI token
3. 🟠 前端 E2E 红灯 + 默认租户/env/Makefile/HANDOFF 漂移
4. 🟠 准入缺口 + sso 限流 + JWT iss/aud + MySQL JWKS
5. 🟠 版本竞态 + seed 幂等 + 跨租户绑定校验
6. 之后才进入性能/代码优化阶段

**正面结论**：`AUDIT-GAPS.md` 声称的改造主体是扎实的；问题集中在改造覆盖不到的**链路起点**、**跨组件契约（前端↔后端）**与**部署默认值**上。

---

## 五、修复实施记录（2026-11-29 晚，同日完成）

由 software-company 团队按 BugFix 快捷路径实施，工程师完成 8 项修复，QA 独立回归验证中。

### 已修复（含验证）

| 项 | 修复要点 |
|---|---|
| P0 SSO captcha 死锁 | ssoLogin 请求结构与 SDK 两层透传 captcha；lockout 锁过期归零计数。新增 SSO 回归测试 + 锁过期单测 + SDK 透传单测 |
| 🔴 软删除失效 | domain 实体 DeletedAt 统一改 gorm.DeletedAt（7 个实体），GORM 自动加软删条件，无需改历史 migration。新增 SQL 形状断言测试 |
| 🔴 CLI 401 | iamctl 增加 --token/IAM_TOKEN + Authorization: Bearer，含单测 |
| 🟠 前端 E2E 6 红灯 | 以现有实现为真相源更新测试断言（注册/找回不渲染验证码、错误文案优先 i18n），68/68 全绿 |
| 🟠 默认配置漂移 | 默认租户统一 t-bootstrap；pages proxy 8080；env 示例删 9 个失效变量、补 7 个必需变量；Makefile dev 用 dev 覆盖层；新增 .env.local.example |
| 🟠 console 写操作 | 7 个 RBAC/IdP intent 接 HTTP 端点；新增 POST /api/v1/users/:id/reset-password（管理端重置，与需旧密码的自助改密分离）；一次性密码通过 onCredential 只在 live 成功时展示 |
| 🟠 认证链路安全 | passwordreset.RequestReset / federation.Begin / webauthn.loginBegin 补准入；authorize 与 sso/login 补限流；移除 GET query 账密兜底（经核实前端不依赖）；JWT iss 严格校验；MySQL 000013 生成列唯一索引 |
| 🟠 权限版本竞态等 | （未纳入本批，见遗留项） |

### 全量门禁（工程师实测）
- go build / go vet / go test -count=1：11/11 模块 OK
- pnpm -r build：5 包 Done
- pnpm -r test：sdk-js 21/21、sdk-react 39/39、pages-web 6/6、console-web 28/28，fail 0
- pages-web E2E：68/68

### 本批未修的遗留项（明确边界）
1. **aud 未校验**：token 的 aud=client_id（非 issuer），`VerifyToken(ctx, token)` 签名不带 expected audience，验签端无 client 注册表；强行校验会误拒全部合法 token。前置条件：调用方传 expected audience 或按 tenant 查 client 注册表。
2. console 的 roles/permissions/bindings 仍从 demo 数据加载（store.tsx:101 只拉 orgs/users/providers/scim/overview），新接的 RBAC live 写带 demo ID 真库可能 404；需后续补服务端 load 方法。
3. lockout 的 Get+Clear 两步在 Redis 多实例并发下有理论竞态，彻底解决需 Lua 原子脚本。
4. 唯一索引仍含软删行，同名角色/用户重建需部分唯一索引。
5. 版本读-改-写竞态（tenant_service.go:140/204）、seed 省略 id 幂等破裂、CreateBinding 跨租户 ID 校验（报告 🟠-9 及 🟡）未纳入本批。
6. 本机无 make，Makefile 改动仅内容核对；Helm 与 docs（本报告除外）未改。


### QA 独立回归结论（严过关，Task #8）
**✅ 通过，路由判定 NoOne（无源码 Bug）。**
- 全量门禁独立重跑：Go build/vet/test 全绿、前端 build 5/5、单测 94/94、E2E 68/68。
- 7 项修复逐点验证生效，证据见各测试文件。
- 反向验证 2 处：临时删 captcha 透传 → P0 回归测试变红；临时禁用 iss 校验 → foreign issuer 测试变红。恢复后文件 sha256 与改动前完全一致，无残留。
- **验证盲区**：38 条真库集成测试因未配 TEST_PG_DSN/TEST_REDIS_ADDR/MQ 被 skip（跨租户隔离、seed 幂等、策略版本 CAS、RabbitMQ/Kafka 等），本机未实跑。上线前应在 CI 真库环境补跑。
- QA 静态发现 3 项并在收尾轮修复：MySQL 000013 up 迁移加幂等收敛（历史重复 active key 先转 retired 再建唯一索引）；oidc_handler.go 过时注释；HANDOFF.md 端口/租户文档同步（:128/:693/:698/:756）。

### 最终状态
体检报告 🔴🔴 P0 + 2×🔴 + 7×🟠 中，**除明确列出的遗留项外全部修复并验证**。质量门禁从 ❌ 打回 转为 ✅ 有条件通过（条件：真库集成测试需在 CI 补跑；遗留项按优先级排期）。

---

## 六、遗留项修复（2026-11-29 晚第二轮，同日完成）

首轮报告第 163–168 行列出的 6 项遗留，本轮逐项关闭（aud 项经评估决定维持现状，理由见下）。所有关键修复都做了反向验证（临时改回旧逻辑 → 测试变红 → 逐字节恢复）。

| # | 遗留项 | 本轮处置 | 验证 |
|---|---|---|---|
| 1 | aud 未校验 | **维持现状**：token 的 aud=client_id（非 issuer），6 个生产调用点无「期望 RP」上下文，验签端 `KeyManager` 无 client 注册表；签名私钥不出 auth-service、iss 已严格校验、tid 与请求租户一致性已检查。强行传参会污染 6 调用点+2 port 且多为传空值，属过度设计。源码注释已留痕，重开条件见分析 | 无代码改动；决策记录在源码 `oidc/verify.go` 与本表 |
| 2 | console roles/permissions 仍 demo，live 写带 demo ID → 404 | api.ts 新增 `loadRoles/loadPermissions/loadBindings`，登录后从后端加载真实数据替换 demo；`origins.ts` 三集合来源如实标记；`Role.permissions` 对外保持 code 语义，HTTP 写 adapter 新增 code→permission_id 映射（根除 code/id 错配） | console 单测 29/29（含新增映射用例）；反向验证去映射 → 用例变红；typecheck + build 通过 |
| 3 | lockout Get+Clear 并发竞态 | 新增 `AtomicStore`（`CheckAndReset` / `RecordAndLock`），RedisStore 用 Lua 脚本把读状态+过期清零+递增+设锁合成单条原子操作；Service 优先走原子路径，MemoryStore/测试替身保留原路径 | 真库 3 用例（锁定/过期清零/并发交错自洽）；反向验证禁用原子路径 → 并发测试 5/5 稳定复现矛盾状态，恢复后 3/3 绿 |
| 4 | 唯一索引含软删行，同名角色/用户重建撞键 | 新增 000014 迁移（PG 部分唯一索引 `WHERE deleted_at IS NULL`；MySQL 生成列模拟），覆盖 tenants/orgs/roles/users | PG+MySQL 真库集成测试 `TestSoftDeletedBusinessKeyCanBeReused`；反向验证恢复全量约束 → 测试变红 |
| 4b | 空字符串被当有效唯一键，多个「无手机号/邮箱」用户无法共存（JIT 开户必现） | 新增 000015 迁移：users 三项唯一索引排除空串（`phone <> ''` / `email <> ''` / `username <> ''`），双方言一致 | 全量并行真库测试此前稳定复现 `idx_users_tenant_phone` 冲突，迁移后消失 |
| 5 | tenant_service 版本读-改-写竞态、UpdateConfig 谎称发 MQ | `TenantService` 注入 `VersionBumper`（policychange.Service），地域/策略变更走原子 bump + 广播；`GormTenantRepository.Update` 移除 `policy_version` 写回；main 装配 bump | 单测 `TestTenantMutationsBumpViaOrchestrator` + bump 失败上抛；SQL 形状断言排除 policy_version；真库 CAS 并发测试 |
| 6 | seed 省略 id 幂等破裂、CreateBinding 跨租户校验缺失 | seed 4 处（tenants/orgs/roles/permissions）改为「已存在则回读库里真实 ID 填映射」，不再用随机 UUID 覆盖；CreateBinding 新增 `SetEntityLookup` 校验 user/role/org 属于当前租户 | 真库 `TestSeedIdempotentWhenIDsOmitted`（反向验证破坏映射 → 多插 1 条孤儿绑定变红）；service 单测 4 例（反向验证禁用校验 → 3 例变红） |

### 本轮新增/修改文件
- 后端：`apps/admin-apiserver/internal/service/tenant_service.go`、`rbac_admin_service.go`(+test)、`repository/gorm_tenant_repository.go`、`seed/seed.go`、`cmd/admin-apiserver/main.go`；`apps/auth-service/internal/lockout/lockout.go`、`redis_store.go`(+test)；迁移 `migrations/{postgres,mysql}/000014_unique_exclude_soft_deleted.{up,down}.sql` 与 `000015_unique_exclude_empty_keys.{up,down}.sql`
- 前端：`apps/console-web/src/{api.ts,store.tsx,origins.ts,data.ts,http-write-port.ts}` + 测试
- 文档：本文件

### 附带修复：真库集成测试可重复跑
首轮 QA 标记「38 条真库测试因未配 DSN 被 skip」；本轮配齐 DSN 实跑后，暴露出测试隔离缺陷：
- `webauthn/e2e_test.go`、`abac_integration_test.go` 的清理用 `Delete(&Model{})`，但实体已改为 `gorm.DeletedAt` 软删——清理只留下「幽灵行」，主键/唯一键仍被占用，第二次跑必然撞 `users_pkey` / `idx_users_tenant_phone` / `abac_policies_pkey`。
- 已改为 `Unscoped().Delete()` 物理清理；连续两轮真库测试稳定通过。
- 另 `mysql_integration_test.go` 的断言随本轮设计更新：`repo.Update` 不再写 `policy_version`，改由 `BumpPolicyVersion` 原子递增验证。

### 门禁
Go 11 模块 build/vet/test、前端 build（5 包）/单测（95/95）/E2E（68/68）全量重跑；真库测试（PG 5432 / MySQL 3307 / Redis 6379）已实跑，不再是盲区。CI 仍需配置同等 TEST_* 环境变量以持续守护。
