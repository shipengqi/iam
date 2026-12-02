# D1 指定批次验收证据（2026-12-01）

范围：专题 02 的 P0-02、P0-03、N13、N14、N15 在成员数据范围、字段投影、可信目标与事务复核上的指定边界。基线为本机 `966919e`；业务/测试提交为 `3982147`、`38b8db2`、`980f6a5`、`b8e560f`、`9ead069`、`3e144a7`、`8198cbb`、`f54e314`（均在本机，未推送）。服务端契约见 [D1-DATA-SCOPE-CONTRACT.md](../../../contracts/D1-DATA-SCOPE-CONTRACT.md)。

## 1. 同步、备份与构建

- 同步前远端 8 个已有文件与 `966919e` 逐项 SHA-256 一致，5 个新文件不存在，无远端独立改动。最终 13 个文件与 `f54e314` 逐项一致（单会话批量比对，`checked=13 mismatches=0`）。
- 备份在 `/opt/iam-dev/backups/D1-20261201/`：原 8 个源码文件、三个旧二进制与 `iam_verify` 的 custom-format dump（0600）。
- `/opt/iam-dev/bin/iam-dev build` 两次退出码 0；最终摘要在 `/opt/iam-dev/logs/implementation/D1-20261201/binaries-final.sha256`。
- 本批未新增 schema；迁移状态不变：PG `iam`/`iam_verify` 各 19 条，MySQL 验证库仍为独立演练库，业务 profile 未接线。PG 原缺 000013 未补造。

## 2. 真库/真 Redis 用例

在 `iam-dev shell` 下设置 `B1_DB_DSN=$E2E_DB_DSN`、`B1_DB_DRIVER=$DB_DRIVER`、`B1_REDIS_ADDR=$E2E_REDIS_ADDR` 后执行：

~~~sh
cd /opt/iam-dev/repo/apps/admin-apiserver
go test ./internal/repository -run TestD1RealDependencies -count=1 -v
go test ./... -count=1
cd /opt/iam-dev/repo/packages/go/platform && go test ./membership ./db -count=1
cd /opt/iam-dev/repo/packages/go/rbac && go test ./... -count=1
cd /opt/iam-dev/repo/apps/auth-service
go test ./internal/handler -run 'TestC2RealDependencies|TestC3RealDependencies' -count=1
~~~

结果均为退出码 0：

| 检查 | 日志 | 结果 |
|---|---|---|
| `TestD1RealDependencies` 第一次 | `d1-real-first.log` | PASS，无跳过 |
| `TestD1RealDependencies` 第二次 | `d1-real-second.log` | PASS，无跳过 |
| admin-apiserver 全量 | `admin-full-real.log` | 全部包 PASS |
| platform membership/db | `platform-membership-real.log` | PASS |
| rbac | `rbac-real.log` | PASS |
| C2/C3 跨批回归 | `c2-c3-regression.log` | PASS |

`TestD1RealDependencies` 覆盖：A 精确、A 继承与 B/无组织用户；列表、总数与导出同范围；暂停成员可查、已结束成员不可见；假 `X-Org-ID` 选择器不扩权；多组织用户的范围外主组织隐藏；完整联系方式可见而认证安全字段不返回；角色查询权限分离；源/目标租户不同且无平台授权时范围为空；事务内组织范围复核拒绝越界成员状态变更并允许范围内暂停/恢复/结束。

本机执行 `go test ./...`、`go vet ./...`、`git diff --check` 通过；本机真库用例在无 `B1_DB_DSN` 时按既有约定跳过，真实的两次执行都在远端 iam_verify 上完成。

## 3. 正式二进制与路由

~~~sh
timeout 30 /opt/iam-dev/bin/iam-dev admin
timeout 30 /opt/iam-dev/bin/iam-dev auth
~~~

- admin：无 token `GET /api/v1/users` → HTTP 401（`admin-probe.txt`）；启动日志含三条新路由注册、版本/地址与正常停止日志；timeout 退出码 124。
- auth：`GET /.well-known/openid-configuration` → HTTP 200（`auth-probe.txt`）；`policy snapshots warmed`（tenants=2）且正常停止；timeout 退出码 124。
- `ss -ltn` 检查 8080/8081/18090 均无残留监听。新路由的 401 只证明装配存在，不冒充真实 token 管理矩阵通过。

## 4. 失败与修正

原始失败日志未被改写，最终通过日志为单独文件。逐项修正：

1. 首轮精确范围为空：测试权限资源写成 `/api/v1/users/*`，casbin `keyMatch2` 不匹配列表路径 `/api/v1/users`。改为与策略引擎一致的四条精确/子资源权限。
2. 联表查询 `tenant_id` 歧义：成员列表/单读改用 `db.TenantOf(ctx, "users")`，角色投影改用 `db.TenantOf(ctx, "role_bindings")`，保留限定列名。
3. 计数断言未把三位操作者算作 A 成员：按真实夹具改为精确 6、继承 7、导出 6。
4. 目标用户没有可投影角色：为其增加 A 组织内的有效角色绑定。
5. 裸 `*` 不被引擎当通配符：改为 `/*` 与精确路径组合。
6. 夹具手机/权限 ID 超出 36 列：缩短为合法长度。
7. 角色投影 `Scan` 缺模型绑定：显式 `Model(&domain.RoleBinding{})`。

最终指定矩阵两次无跳过；上述失败均已定位并复跑。

## 5. 清理、状态与边界

- iam_verify 中 `d1_%` 租户/用户为 0，`b1_%` 夹具沿用既有清理。无新增 Redis 键；测试只使用 SQL 夹具。
- 四项基础容器 healthy；admin/auth 由 timeout 正常停止，worker 未运行，无故障开关。
- 未执行：真实 token 经正式 admin HTTP 的完整授权矩阵、真实浏览器、真实外部 IdP、MySQL 业务 profile、Kafka、多副本正式进程与完整 E2E。D2 委派/建号分配、E/G 前端与部署、F 审计投递仍待实施。模拟/真库测试不冒充这些边界。
