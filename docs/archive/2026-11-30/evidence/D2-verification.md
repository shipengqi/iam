# D2 指定批次验收证据（2026-12-01）

范围：专题 02 的 D2 指定边界——受控目录发布、grant/revoke 编排、角色定义/继承约束、建号与成员分配权限分离。基线 `77ef1a3`；业务/测试提交 `389a905`、`58b7beb`、`c88f264`、`1b18c43`（均在本机，未推送）。服务端契约见 [D2-DELEGATION-PROVISIONING-CONTRACT.md](../../../contracts/D2-DELEGATION-PROVISIONING-CONTRACT.md)。

## 1. 同步、备份与构建

- 同步前远端 11 个已有文件与 `77ef1a3` 逐项 SHA-256 一致，2 个新文件不存在，无独立改动；远端另有历史 `._*` AppleDouble 附件，未参与比对或覆盖。
- 最终 `HEAD` 的 126 个相关源码文件在单会话批量比对中 `checked=126 mismatches=0`；后续三次测试夹具修正也单独同步。
- 备份在 `/opt/iam-dev/backups/D2-20261201/`（0600）：原源码、三个旧二进制、PG `iam_verify` 与 MySQL `iam_c4_migration` dump，共 17 个文件。
- `/opt/iam-dev/bin/iam-dev build` 退出码 0；最终二进制摘要在 `/opt/iam-dev/logs/implementation/D2-20261201/binaries-final.sha256`：auth `f0cac74e…c3ba7`、admin `b3a0a5b5…020d6`、worker `61634e15…cea4d18`。
- 本批未新增 schema。PG `iam_verify` 19 条、MySQL `iam_c4_migration` 20 条迁移；MySQL 业务 profile 仍未接线，PG 原缺 000013 未补造。

## 2. 真库矩阵

在远端加载 toolchain/runtime/services 配置后执行：

~~~sh
/opt/iam-dev/bin/iam-d2-verify.sh
# 内部对 postgres=iam_verify、mysql=iam_c4_migration 各执行两次：
go test ./apps/admin-apiserver/internal/repository -run '^TestD2RealDependencies$' -v -count=1
go test ./apps/admin-apiserver/... ./packages/go/platform/membership/... -count=1
~~~

结果（`D2_VERIFY_FAIL=0`）：

| 检查 | 日志 | 结果 |
|---|---|---|
| PostgreSQL `TestD2RealDependencies` 两次 | `postgres-d2-first.log`、`postgres-d2-second.log` | PASS，无跳过 |
| MySQL `TestD2RealDependencies` 两次 | `mysql-d2-first.log`、`mysql-d2-second.log` | PASS，无跳过 |
| PostgreSQL admin 全量 + platform membership | `admin-full-postgres.log` | 全部包 PASS |

本机 `go test`/`go vet` 对受影响包、`git diff --check` 通过；本机没有 `B1_DB_DSN`，真库用例按既有约定跳过，真实执行均在远端两库完成。

矩阵覆盖：A/A1/A11/B 组织；A 精确与继承来源、租户根/HR 操作者；A1/B 成员、无组织目标与暂停成员。逐项验证：

- A 来源不能发布 B 目录、不能用成员来源发布租户角色；可发布 A1 精确目录并列出/撤回。
- A 目录可授予 A1 已有成员；不能授予 B 成员，不能以 `inherit=true` 越过精确目录，不能创建独立租户绑定；给本人的相同角色/范围按同一规则允许。租户根可授予租户角色。
- 组织操作者不能撤回 B 绑定或租户绑定，能撤回目录内绑定。
- 租户级 HR 可建号并分配 A；组织管理员不能建号带组织、不能新增 B 账号关系；HR 新增 A 关系时保留 B 关系，重复请求幂等，暂停关系不被隐式恢复；组织管理员不能全量替换组织关系。
- 组织管理员不能定义共享角色；租户维护者拒绝继承环、组织角色继承租户角色和未持有权限的授予，可授予自己持有的权限。
- 目录撤回后不再列出。仓储提交把版本与 outbox 同事务写入；本批未验证 relay 投递（F1）。

## 3. 正式二进制与路由

~~~sh
/opt/iam-dev/bin/iam-d2-smoke.sh
# timeout 30 iam-dev admin / auth 后探测
~~~

- 新路由无 token 探测均为 HTTP 401：`GET/POST /api/v1/role-delegations`、`DELETE /api/v1/role-delegations/:id`、`POST /api/v1/users/:id/memberships`。
- auth `/.well-known/openid-configuration` 为 HTTP 200；admin/auth 由 timeout 正常停止，退出码均为 124；`ss -ltn` 检查 8080/8081/18090 无残留监听。
- 日志与探测响应见 `admin-start.log`、`auth-start.log`、`probe-*.body`。401 只证明正式装配注册了新路由，不冒充真实 token 授权矩阵通过。

## 4. 失败与修正

原始失败日志保留，最终通过日志为单独文件：

1. 初次误用仅迁移到 000016 的 `iam_b1_migration` 库，所有真库用例在创建租户夹具时失败；改用 PG `iam_verify`（19 条）与 MySQL `iam_c4_migration`（20 条）后通过。
2. 建号夹具只提供手机号，命中既有空邮箱唯一性检查；改为显式唯一邮箱。
3. HR 夹具曾被租户角色授予测试污染，导致“未持有权限仍可授予”断言失效；租户角色改授予独立目标账号，并给 HR 单独授予角色维护权限但不授予业务权限。

最终 PostgreSQL/MySQL 指定矩阵两次无跳过。

## 5. 清理、状态与边界

- PG `iam_verify` 与 MySQL `iam_c4_migration` 的 `b1_%` 夹具租户均为 0；无新增 Redis 键；无故障开关。
- 四项基础容器 healthy；admin/auth 正常停止，worker 未运行，8080/8081/18090 无监听。
- 未执行：真实 token 经正式 admin HTTP 的完整授权矩阵、真实浏览器、真实 IdP、MySQL 业务 profile、Kafka、多副本正式进程、组织内职务修改、Back-Channel、审计 relay 与完整 E2E。D2 证据不冒充这些边界通过。
