# C4 指定批次验收证据（2026-12-01）

范围：ADR-0010 / 专题 03 的 C05、C47、C48、C49；明确外部主体绑定、禁止隐式邮箱合并、
JIT 默认关闭、双向确认、受控管理预置与解绑。基线与续接点见
[HANDOFF](../../../IMPLEMENTATION-HANDOFF-2026-11-30.md) §8 的 C3 记录。

## 1. 源码、同步与构建

- 本机分支 `implementation/2026-11-30`；接手 `3aa882a`，业务/测试 `2884d2d`，
  真库失败修正 `7642de0`（均在本机，未推送）。未跟踪的 `.codegraph/`、`.ignore`、
  `.workbuddy-ai/`、`graft/` 保持原样，未提交。
- 同步前远端 10 个已存在文件与 `3aa882a` 逐项 SHA-256 一致，8 个新文件不存在，
  无远端独立改动。随后用 `git archive HEAD` 同步 18 个文件到 `/opt/iam-dev/repo`，
  修正提交后单独同步 2 个文件；最终 18/18 与 `7642de0` 逐项一致（单会话批量比对）。
- `/opt/iam-dev/bin/iam-dev build` 两次退出码 0；最终二进制摘要在
  `/opt/iam-dev/logs/implementation/C4-20261201/binaries.sha256`。
- 备份在 `/opt/iam-dev/backups/C4-20261201/`：iam、iam_verify 与 MySQL iam_c1_migration
  的 dump、原三个二进制及 runtime.env（0600）。首轮失败关键行转录保留在
  [C4-initial-failures.txt](C4-initial-failures.txt)；远端最终
  `c4-real-{first,second}.log` 是修正后复跑结果，原始失败未被改写成通过。

## 2. 迁移

| 库 | 执行 | 结果 |
|---|---|---|
| PG iam | `iam-dev migrate` | 19 条迁移（新增 000020） |
| PG iam_verify | 容器内对 `/migrations/000020_*.up.sql` 加版本记录 | 19 条 |
| PG iam_c4_migration | 从 C4 前 iam_verify dump 恢复；up → up → down → up | 19 条，唯一索引 `idx_identities_source_subject` 存在，列 `source_namespace`/`status` 存在 |
| MySQL iam_c4_migration | 从 C4 前 iam_c1_migration dump 恢复；up → up → down → up | 20 条，五个索引列均存在 |

日志：`.../C4-20261201/migrations/{iam-dev-migrate.log,pg-up.log,pg-down.log,pg-{iam,verify,c4}-count.txt,mysql-{restore,up,down,final-counts}.log}`。
MySQL 业务 profile 仍未接线，本批没有把迁移验证库冒充业务库。PG 原缺 000013 未补造。

## 3. 真库/真 Redis 用例

在 `iam-dev shell`（加载 runtime.env）下设置 `B1_DB_DSN=$E2E_DB_DSN`、
`B1_REDIS_ADDR=$E2E_REDIS_ADDR`，执行：

~~~sh
go test ./internal/federation -run TestC4RealDependencies -count=1 -v
go test ./... -count=1
cd packages/go/platform && go test ./federation -count=1
cd apps/admin-apiserver && go test ./internal/handler -run IdentityMapping -count=1
~~~

- `TestC4RealDependencies` 两次执行均 PASS、无跳过（`c4-real-first.log`、`c4-real-second.log`），
  覆盖：旧 `link_by_email=true` 与已验证/未验证邮箱均不合并；JIT 默认拒绝而显式开启后在
  PG 事务内建号且 `user_orgs`/`role_bindings` 为 0；更换 issuer 后旧 subject 与邮箱均不被继承；
  停用账号和 JIT 都不恢复停用邮箱；自助绑定拒绝登录用途 state、绑定后 metadata 带
  `self_service_mutual`、state/nonce 指纹；同 subject 不能绑到第二账号；过时代际和过期认证被拒；
  无 actor 的管理预置被拒；最后一种登录方式不能解绑，撤销后旧绑定不再解析。
- auth-service 全量 `go test ./... -count=1` 退出码 0（`full-suite-real.log`）；
  platform federation 与 admin mapping 单测退出码 0。
- 跨批真库回归（均 PASS、无跳过）：`TestC2RealDependencies`、`TestC3RealDependencies`
  （`c2-c3-regression.log`）；`TestE2EFederationOIDCWithRealInfrastructure`、
  `TestGormFederationIntegration`、`TestRedisStateStoreIntegration`（`federation-regression.log`）。
- 本机 `go test` 覆盖相同包、`go vet`、`git diff --check` 均通过。

## 4. 正式二进制

`timeout 40 /opt/iam-dev/bin/iam-dev auth`（加载 runtime.env，真实 PG/Redis）：

- HTTP `GET /.well-known/openid-configuration` → `HTTP 200`（`http-probe.txt`）；
- gRPC health → `SERVING`（`grpc-health.log`）；
- 日志含 `policy snapshots warmed`（tenants=2）与 `auth-service started`；
- timeout 正常停止，退出码 124（`production-auth-exit.txt`），无 8080/8081/18090 残留监听。

## 5. 首轮失败与修正

1. 真库首轮 `source replacement`：JIT 检查只在邮箱声明已验证时触发，未验证邮箱落到 DB
   唯一索引冲突。已改为任何已占用邮箱都先返回 `409 CONFLICT`，不让数据库错误成为隐式合并证据。
2. 真库首轮 `mutual confirmation`：测试在同一个模拟 IdP 上先后发起绑定和登录，覆盖了单次
   PKCE challenge/nonce。已改为直接写入登录用途 state 验证用途隔离，不覆盖绑定 flow。
3. 真库首轮 `last login method`：测试在第一次解绑前就清空了本地密码，且保留了第二条绑定。
   已调整为先在真实密码下解绑、清掉其余绑定，再验证最后一种方式拒绝。
4. 管理映射测试在无可信 actor 的装配下曾返回 201：handler 现在显式检查 `actor_id`，
   缺失即 403，不依赖 writer 实现。

原始失败日志与最终通过日志同名文件的前后内容已保留在证据目录；最终指定矩阵无跳过。

## 6. 最终状态与边界

- 基础容器四项 healthy；正式 auth 由 timeout 正常停止，admin/worker 未运行，无故障开关。
- C4 相关 Redis 键 `iam:federation:*` 为 0；`iam:sso:*` 22、`iam:sso-user:*` 10、
  `iam:oidc:refresh:*` 11 为先前批次保留数据，不是本批残留。iam_verify 中 `b1_%`
  租户的 identities/identity_providers/users/user_orgs 均为 0。
- 未执行：真实外部 IdP/LDAP/SAML、真实浏览器、MySQL 业务 profile、Kafka、多副本正式进程、
  完整 E2E 与 UI；外部保证到 MFA 的受控映射、审计/outbox 投递和 SDK 接线仍属后续批次。
  签名模拟 IdP 的 PASS 不冒充真实提供方验收。
