# E1 验收证据（2026-12-01）

源码分支 `implementation/2026-11-30`，业务提交 `7e5b115`、`33c5c78`、`3e256b2`、`a7d008f`、`d892b78`、`a7983b5`。
契约见 [E1-ADMIN-CLIENT-CONTRACT.md](../../../contracts/E1-ADMIN-CLIENT-CONTRACT.md)。原始日志与脚本保存在
`/opt/iam-dev/logs/implementation/E1-20261201/`；备份在 `/opt/iam-dev/backups/E1-20261201/`。

## 1. 源码与构建

- 同步前：28 个已有文件 SHA-256 与 `7e3ceda` 一致、10 个新文件不存在，无远端独立改动。
- 最终 38 个文件与 HEAD 逐项 `sha256sum -c` 通过（`E1-20261201-source-sha.txt`；
  后续修正文件另有 `e1-fix2.sha`、`e1-fix3.sha`、`e1-prod-test.sha` 校验记录）。
- `iam-dev build` 退出码 0。最终二进制摘要见 `E1-20261201/binaries-final.sha256`：
  auth-service `f0cac74e…`、admin-apiserver `a1dbcfc3…`、worker `61634e15…`。

## 2. 本机静态与单元测试

- `make test`、`make lint`、`git diff --check` 均通过。
- 远端 `pnpm -r typecheck` 通过；`sdk-js` 24、`sdk-react` 44、`console-web` 31、`pages-web` 6 个测试全部 PASS，无跳过。

## 3. 真库指定矩阵（PG / MySQL 各两次）

`/tmp/e1-verify.sh` 最终 `E1_VERIFY_FAIL=0`：

| 检查 | 结果 |
|---|---|
| PostgreSQL `iam_verify` `TestE1RealDependencies` 第一/第二次 | PASS / PASS |
| MySQL `iam_c4_migration` `TestE1RealDependencies` 第一/第二次 | PASS / PASS |
| admin-apiserver 全量 + membership + uow（PG） | PASS |

覆盖：两个仅邮箱用户、两个仅手机号用户依次创建；不存在组织时整体回滚且无半成品账号；
同 `operation_id` 同输入回取同一用户、不同输入返回 `CONFLICT`；返回实体的
`version`/`credential_version` 为已持久化值；运行时客户端注册→读取→停用→删除全链路。

## 4. 正式进程与独立 RP 登录

`/tmp/e1-prod.sh` 在独立会话启动正式 auth（8080/18090）与 admin（8081）二进制，
`E1-20261201/production-final-accepted/` 记录：

- 路由无条件存在且未鉴权失败关闭：`GET/POST/PATCH /api/v1/apps`=401，
  `POST /api/v1/users/:id/logout-all`=401，auth Discovery=200。
- `TestE1ProductionClientLogin` 两次 PASS，无 SKIP：由 E1 `AppService`（与 admin handler 同一路径）
  注册 public 与 confidential 客户端；正式 auth 上完成 SSO 登录、PKCE S256 authorize、
  code 兑换、userinfo；confidential 使用轮换后的 client_secret 走 `client_secret_basic`。
  随后将账号状态改为 suspended，重新登录不再返回 200，恢复 active 后可继续。
- C1 `TestC1ProductionIndependentRP` 回归两次配置中一次 PASS、无 SKIP（见 `c1-regression.log`）。
- 两进程 TERM 退出码 0；8080/8081/18090 已释放，无残留应用进程。

## 5. 失败与修正记录（原始日志保留）

1. 首次真库：重放被唯一性预检查当成重复邮箱。修正为有 `operation_id` 时先让 UoW 收据判定。
2. 第二次：同一操作键不同输入返回 API 错误后 `errors.Is` 丢失哨兵。修正为在 APIError.Cause 保留根因。
3. 第三次：SCIM 创建用户的 ETag 为空——UoW 收据用 `domain.User` JSON 序列化，
   而 `version` 是 `json:"-"`。修正为收据仅存 ID、提交后重读完整实体，并加真库断言。
4. 正式进程首轮：fixture 建在 `iam_verify`，正式二进制读 `iam`，登录 404。
   修正验证脚本使真库夹具与目标进程使用同一 DSN。
5. 正式进程第二轮：生产用例直接调用 `UserService.SetStatus` 但测试未装配 gRPC 撤销器，
   报 503。改为在测试内写同一权威状态列；服务层映射由单测/真库套件覆盖。
6. C1 回归最初因缺少 `C1_AUTH_URL`/`C1_ADMIN_URL` 而 SKIP；补齐环境变量后无跳过 PASS。
7. 脚本日志文件名含 `@`/`/` 导致写入失败；改用稳定名称。

上述失败目录和最终日志均保留；最终指定矩阵无跳过。

## 6. 迁移、配置与清理

- 新增 schema：无。PG `iam` 与 `iam_verify` 各 19 条迁移；MySQL `iam_c4_migration` 20 条。
  PG 原缺 `000013` 未补造；MySQL 业务 profile 仍未接线。
- 运行配置/凭据未改动。备份含原源码、旧二进制与迁移状态快照。
- E1 失败运行遗留的 `b1_*` 租户、apps 与 Redis 会话已定向清理：两库 `b1_tenants=0`、
  `b1_apps=0`，`iam:sso:b1_*`/`iam:sso-user:b1_*`/`iam:oidc:refresh:*` 均为 0。
- 四项基础容器 healthy；无故障开关。

## 7. 明确边界

管理 HTTP token 全矩阵未通过真实浏览器操作证明；自助联邦绑定 UI、真实 IdP/LDAP/SAML、
Kafka、MySQL 业务 profile、多副本完整矩阵、Back-Channel Logout 与最终部署均不在 E1 范围。
本批以服务层真库提交 + 正式二进制独立 RP 登录证明“新注册应用可实际登录”，
不冒充完整 IAM 功能验收。
