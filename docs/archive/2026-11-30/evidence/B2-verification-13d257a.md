# B2 授权作用域与独立平台模型验收（2026-11-30）

B2 已完成指定模型与正式进程验收。接手 `005fcb3`，分支 `implementation/2026-11-30`；主体实现 `f7f7c44`，正式进程测试 `13d257a`。45 个变更文件与 ECS 快照逐项 SHA-256 一致，见 [源码清单](B2-source-manifest.json)。三个业务二进制及独立 `platform-bootstrap` 已构建；auth/admin 正式进程验收两次通过。

## 实现及准确边界

- `Role.scope_type` 独立表达 tenant/organization；定义归属 OrgID 为空不再意味着租户权限。共享组织角色需要授予组织及当前有效成员，tenant 角色需要独立 tenant 来源，不能附组织或继承标记。binding 来源由后端写入，声明的成员 ID/来源不能取代权威查询。
- `RoleBinding.source_type` 区分 membership/tenant/unverified，保留 B1 成员 ID、撤销/到期。策略读取过滤来源与角色/定义归属不匹配及失效成员。跨作用域/归属的角色继承边由迁移清理，读模型也拒绝。
- `RoleDelegation` 将一个委派来源绑定、一种目标角色及完整范围成对保存。读取重检来源成员/绑定、角色及到期；组织来源不能产生 tenant 目录，目录不提供目标角色业务使用权限，暂停/移出/重入不能恢复旧来源。**目录发布和 grant/revoke 动作权限的正式端点编排仍在 D2**，存储模块不声称授予发布权限。
- `rbac.Scope` 明确空范围、租户、精确组织及子树，路径按段匹配。`ScopedPermission` 保持动作与范围成对，目录判断保持角色与范围成对，不能交叉组合。**仓储列表/总数/字段过滤及可信资源解析仍在 D1**，共同模型不等于 P0-02/P0-03 全部关闭。
- Tenant.kind、单一 platform_domains、platform_accounts、platform_grants 独立于普通角色。认证存储复用 users，平台账号由受控入口新建；普通角色名称、历史绑定及 JWT roles 都不证明平台身份。auth/admin 的 superadmin 名称绕过均删除，普通角色创建/改名及新绑定该保留名称被拒绝。业务角色即使拥有 /api/v1/tenants 策略也不能取得平台治理资格。
- auth 在身份域准入/用户检查后读当前平台授权。RPC tenant_id 为目标，响应保留 identity_tenant_id、真实主体和目标；admin/Go SDK 保留相同事实。普通主体不能选其他域，平台主体按获准目标处理；租户对象路径 ID 不被请求头覆盖，冲突身份 context 拒绝。
- 平台授权支持 superadmin、tenant.manage（全业务租户或指定目标）、platform.manage、platform.grants.manage。指定目标不能扩大为全平台目录或平台身份管理。业务目标停用仍可恢复治理，身份域/主体停用拒绝；不同地域不能通过参数改变存储拓扑。平台 grant 直接读主库，撤销后旧 Token 的 roles 不提供回退。
- 平台 grant 管理锁定平台域，在事务内重检管理者、写入数据及版本，拒绝撤销最后有效 superadmin grant。普通 tenant CRUD 不能创建/移除平台域，business seed 不能修改平台域。平台配置读取始终强制 MFA、关闭注册和 password grant。**平台账号完整生命周期、MFA 首登及认证保证仍属 C2/D2**，不将 grant 守卫描述成全部最后管理员治理已完成。

B3 一致快照、普通授权即时收回、Unit of Work/outbox 以及 D1/D2 完整资源/委派流程待实施。正式进程验收采用生产密钥和当前 credential_version 的签名测试凭据；验证真实 auth/admin，**没有冒充平台 MFA 登录、标准 RP 或真实浏览器验收**。C1～C4、E～G 不因此完成。

## 迁移、初始化及恢复

新增 `000017_authorization_scopes`（PG/MySQL）。空组织字段/绑定不证明 tenant 权限：角色默认保持 organization，只有操作员事先填入 `role_scope_migration_decisions(tenant_id, role_id, reason)` 的明确 ID 决策保留已证明的旧 tenant 角色；已有组织绑定证据优先阻止升级。此表没有业务写端点。其余来源不明/不匹配绑定标记 unverified、撤销并保留历史。

演练显式批准一份独立 tenant 角色，验证共享组织、混合、孤立、归属错误及未批准的同名 superadmin 不升级。实际 iam/iam_verify 无批准映射；原 bootstrap 业务 superadmin 空组织绑定保留为已撤销历史，**没有转换成平台身份**。

| 数据库 | 实际状态 |
|---|---|
| PG iam | 16 条迁移；受控平台域/账号/有效 grant 各 1 |
| PG iam_verify / iam_b2_migration | 各 16 条迁移，无平台或目录夹具残留 |
| PG iam_b2_backup_restore | 恢复 B1 iam_verify 备份，15 条迁移；独立恢复证据库 |
| MySQL iam_b2_migration | 17 条迁移，模型夹具清理 |
| MySQL iam 业务 profile | 未接成 auth/admin 运行 profile，不声明正式进程验收 |

PG 原缺 000013，不补造编号。两库分别完成升级/回填、晚期 DDL 故障、恢复、重复和空库初始化。PG 失败整份事务回滚；MySQL 部分 DDL 不提交版本，恢复独立夹具备份后通过。Down 拒绝恢复旧提权模型，回退使用已验证备份。

`/opt/iam-dev/backups/B2-20261130/` 保存 iam/iam_verify B1 dump、原配置/二进制、覆盖前源码与原远端 RBAC module 文件。同步前发现 go.mod/go.sum 的先前工具生成差异，已保留；本机整理新增 domain 依赖，没有主动升级既有依赖。最终 45 文件摘要一致。

受限 runtime 配置下实际执行独立命令：

~~~sh
/opt/iam-dev/bin/platform-bootstrap \
  --tenant-id p-platform --tenant-code platform-control --region cn-east \
  --user-id p-platform-admin --username platform-admin \
  --password-file /opt/iam-dev/config/platform-admin-password
~~~

地域沿用 AUTH_REGION（未设置时本开发环境 cn-east）。新密码由远端生成，只在上述 0600 文件与同权限备份中保存，未打印/上传。新平台域/账号创建成功；第二次返回非零 already initialized，不覆盖账号或恢复 grant。账号尚无认证器，完整首登绑定交付在 C2。

## 验证命令与证据

日志根 `/opt/iam-dev/logs/implementation/B2-20261130/`。指定用例无跳过；本机未配置依赖时的既有默认跳过不计作真库通过。

~~~sh
# cwd /opt/iam-dev/repo，evidence 为上述日志根
bash scripts/verify-b2-migrations.sh postgres "$evidence/final-migrations"
bash scripts/verify-b2-migrations.sh mysql "$evidence/final-migrations"
# shell 先加载受限 toolchain.sh/runtime.env，禁止打印环境
python3 scripts/verify-b2-models.py postgres "$evidence" final-1
python3 scripts/verify-b2-models.py postgres "$evidence" final-2
python3 scripts/verify-b2-models.py mysql "$evidence" final-1
python3 scripts/verify-b2-models.py mysql "$evidence" final-2
/opt/iam-dev/bin/iam-dev build
go build -o /opt/iam-dev/bin/platform-bootstrap ./apps/admin-apiserver/cmd/platform-bootstrap
~~~

模型脚本在进程内从私有配置生成 DSN，PG/MySQL 各 11 个 B1/B2 模型/接口用例，第二次仍通过；singleton 平台夹具按包清理后顺序执行。

| 检查 | 结果 / 原始日志 |
|---|---|
| 本机 make test / 受影响 go vet | 通过；新增正式进程测试编译及默认入口检查通过 |
| SQL 升级/保守回填/失败恢复/重复/空库 | 两库通过；postgres/mysql-migrations-final.log、final-migrations/ |
| 成员/角色来源、目录完整范围、暂停/重入、独立 tenant grant | 两库两次通过；postgres/mysql-models-final-1/2.log |
| 平台 bootstrap 碰撞/重复、业务主体不能授予、目标限定、过期/撤销/最后 grant | 两库两次通过；同上 |
| auth 身份/目标、假角色/冲突域/失效 grant 拒绝 | 两库两次通过；同上 |
| A1 生产构造、普通角色冷加载、TTL/显式/对账/MQ 回调重载 | 通过无跳过；A1-regression.log；夹具明确 scope/source、自建普通策略 |
| A2 准入/源生命周期/路由限流/GetSession/错误码/tenant 版本 | 六组通过无跳过；A2-*.log |
| console typecheck / tests | 29 pass，0 fail/skip；console-typecheck.log、console-tests.log |
| 三个业务二进制及 platform-bootstrap | 构建退出码 0；binaries-build.log、binaries-sha256.txt |
| 受控 bootstrap / 拒绝第二次初始化 | 通过；platform-bootstrap.log、platform-bootstrap-repeat.log |
| auth/admin HTTP 与 gRPC | 就绪、gRPC SERVING；auth-production.log、admin-production.log |
| 正式业务拒绝/平台目标查询/保留角色拒绝/目标恢复/当前 grant 收回 | 两次通过；production-tests-first/second.log；签名测试凭据范围 |

正式端点测试加载受限配置，在独立 auth/admin 进程就绪后设置 B2_AUTH_GRPC_TARGET=127.0.0.1:18090、B2_ADMIN_URL=http://127.0.0.1:8081、B2_PLATFORM_TENANT=p-platform、B2_PLATFORM_USER=p-platform-admin，执行：

~~~sh
go test github.com/iam-platform/iam/apps/auth-service/internal/grpcserver \
  -run TestB2ProductionAuthorization -v -count=1
~~~

测试不打印 Token/密钥，在临时业务租户操作状态，在真实平台域建立临时受限账号/grant，验证旧 Token 在撤销后拒绝，然后清理。新平台 root 保留为受控初始化结果。

## 失败修正与结束状态

- 演练首跑 shell 函数缺空格失败，修正后两库完整矩阵通过，原始日志保留。
- 平台事务首跑发现多次 GORM Session/WithContext 保留旧 tenant WHERE；改为同一次 Session{NewDB:true, Context:...} 建立隔离 statement，保持原 ConnPool/事务，两库及正式进程重复通过。
- 旧 superadmin 绕过测试改为拒绝；ABAC CRUD 测试使用明确 policy-manager 普通授权。protobuf 使用原生成器 v1.36.10，避免无关降级。
- 四项 PG/Redis/RabbitMQ/MySQL 基础容器 healthy；auth/admin 已 SIGINT 正常停止，worker 未运行，无故障开关。
- iam/iam_verify 无 B1、A1/A2、临时平台账号/grant/目录夹具；独立模型库为空。只保留 iam 新平台 root 与 1 份有效 grant；密码及备份权限 0600。

下一批 B3：读 ADR-0004/0011 与专题 05，先为主库版本、一致快照及 Unit of Work/outbox 的同提交补失败/回滚用例；不把平台 grant 直读当作全部普通旧缓存即时收回完成。

A1/A2 回归的完整命令（同一受限 runtime/toolchain shell，TEST_PG_DSN 指向 iam_verify，TEST_DB_DRIVER=postgres，TEST_REDIS_ADDR 使用原真实 Redis）：

~~~sh
go test github.com/iam-platform/iam/apps/auth-service/internal/policysnapshot -run TestProductionWiringWarmupColdLoadAndReload -v -count=1
go test github.com/iam-platform/iam/apps/auth-service/internal/tenantadmission -run Test -v -count=1
go test github.com/iam-platform/iam/apps/auth-service/internal/handler -run 'Test.*(Limiter|RateLimit)' -v -count=1
go test github.com/iam-platform/iam/apps/auth-service/internal/grpcserver -run 'Test(GetSession|CheckUsersRejectsDeniedTenants|ClearLockoutFailsClosed|ValidateTokenRejectsCrossRegionTenant|ValidateTokenRejectsUnavailableTenant)' -v -count=1
go test github.com/iam-platform/iam/apps/admin-apiserver/internal/auth -run Test -v -count=1
go test github.com/iam-platform/iam/apps/admin-apiserver/internal/service -run 'TestTenant(StatusChange|RegionChange)BumpsPolicyVersion' -v -count=1
pnpm --filter @iam/console-web typecheck
pnpm --filter @iam/console-web test
~~~
