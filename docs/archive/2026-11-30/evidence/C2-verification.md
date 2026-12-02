# C2 验收证据（2026-12-01）

批次定义见 [07 实施计划](../07-IMPLEMENTATION-PLAN.md)，规则见
[ADR-0008](../../../adr/0008-unified-authentication-context.md) /
[ADR-0009](../../../adr/0009-mfa-authenticator-and-recovery-lifecycle.md) /
[专题 03](../03-AUTHENTICATION-CREDENTIAL-LIFECYCLE.md)。接口事实见
[docs/C2-AUTH-CONTRACT.md](../../../contracts/C2-AUTH-CONTRACT.md)。

## 1. 交付范围与提交

| 提交 | 内容 |
|---|---|
| `8198349` | C2 主体：authn/authn + authtxn、会话/签发/挑战/MFA/登录/授权/Passkey/联邦装配、Token `amr`/`auth_time`、单测与 handler 用例（37 文件） |
| `194e547` | 真实 PG/Redis 验收用例 `c2_integration_test.go` |
| `ca9c723` | 修正该用例的 App JSON 列默认值 |
| `49738e5` | 按新契约更新 B1 会话确认回归（确认后重签会话） |

本机分支 `implementation/2026-11-30`，起点 `acd5e96`。未跟踪的 `.codegraph/`、
`.ignore`、`graft/`、`.workbuddy-ai/` 保持原样，未提交。

## 2. 本机检查

- `make test`：全仓通过（auth-service、admin-apiserver、worker、packages）。
- `go vet`（Makefile 的全部 Go 包）：退出码 0。
- `git diff --check`：退出码 0。
- 新增/修改的关键用例：
  - `internal/authn/authn_test.go`：判定矩阵（C03/C34/C36/C40、恢复码、联邦单因子）。
  - `internal/authtxn/authtxn_test.go`：一次性消费、绑定逐字段校验、故障 503。
  - `internal/mfachallenge/transaction_test.go`：受限目的、验证结果恢复、Clear、Inspect。
  - `internal/handler/c2_authentication_context_test.go`：C01/C03/C04/C33/C39/C42/C45。
  - `internal/handler/c2_integration_test.go`：真实依赖端到端。

## 3. 远端同步与构建

- 目标 `/opt/iam-dev/repo`。同步前对 28 个已存在文件逐项 SHA-256 与本机基线 `acd5e96`
  比对，**0 处独立改动**；旧源码、二进制与 `iam_verify` dump 保存在
  `/opt/iam-dev/backups/C2-20261201/`。
- `git archive HEAD apps/auth-service packages/go/platform/response` 同步后，
  37 个文件 SHA-256 与本机 HEAD `8198349` **逐项一致**；后续 3 个测试提交同样单独同步。
- `/opt/iam-dev/bin/iam-dev build` 退出码 0。新二进制摘要见
  `/opt/iam-dev/logs/implementation/C2-20261201/binaries.sha256`：
  - auth-service `81ad0b8e…2828ee`
  - admin-apiserver `1ba327fe…93ceaf`
  - worker `5702aae…6f71`（与 C1 相同，本批未改 worker）

## 4. 真实 PostgreSQL / Redis 验收

日志目录：`/opt/iam-dev/logs/implementation/C2-20261201/`。
环境变量 `B1_DB_DSN` 指向 `iam_verify`（18 条迁移），`B1_REDIS_ADDR=localhost:6379`。

| 执行 | 命令 | 结果 |
|---|---|---|
| 1 | `go test ./internal/handler -run TestC2RealDependencies -count=1 -v` | PASS (1.77s)，`real-dependencies-first.log` |
| 2 | 同上第二次 | PASS (1.756s)，`real-dependencies-second.log` |
| 3 | `go test ./... -count=1`（带真实 DB/Redis） | 全部 20 个包 PASS，`full-suite-real.log` |

`TestC2RealDependencies` 的分阶段断言：

1. **首登受限绑定**：强制 MFA 的新账号密码通过后返回 `MFA_ENROLLMENT_REQUIRED/401`
   且无 Cookie；`authenticators` 中存在 `pending` 且 `mfa:v1:` 加密密钥；确认首码后
   Redis 会话含 `pwd` + `otp`，代际递增。
2. **真实签发**：授权码 → Token 的 ID Token `amr=[pwd, otp]`、`auth_time` 为秒级原认证时间。
3. **策略升级**：把租户改为 `require_mfa=true`（`policy_version` 递增）后，原仅密码
   会话的 `/authorize` 返回 `error=login_required`，无 `code`。
4. **非 SSO 事务**：`sso_enabled=false` 时登录返回 `authorization_url` 且无 Cookie；
   带 `txn` 访问 `/authorize` 得到 code，Token `amr=[pwd]`；重放同一 txn 返回 400 且无 code。
5. **恢复码**：一次性恢复码返回 `MFA_RECOVERY_REQUIRED`，不签发凭据；同码再次使用被拒；
   受限事务内重新绑定并确认后获得完成会话。

指定问题/用例覆盖：P1-06/C01/C38、P1-07/C02/C03/C41/C42、N04/C04/C35（会话侧）、
N12/C03、N17/N18（B1 已落库，本批复用真库夹具）、N19/C45、C32/C33/C34/C36/C37/C39/C40。

## 5. 正式二进制启动

- `timeout 45 /opt/iam-dev/bin/iam-dev auth`：HTTP `GET /.well-known/openid-configuration`
  返回 200；日志 `policy snapshots warmed tenants=2`、`auth-service started`，
  gRPC `127.0.0.1:18090`；`grpc-health= SERVING`（`grpc-health.log`）；退出码 124 为
  限时停止，`production-auth-start.log` / `production-auth-third.log`。
- admin/worker 未在本批启动；它们的源码与 C1 相同。

## 6. 验收过程中的失败与修正（原始日志保留）

- 第一次真实依赖执行：`client fixture: invalid input syntax for type json` —— 新建 App
  夹具未给 `post_logout_redirect_uris`/`allowed_origins` 填 `[]`；修正后通过（`ca9c723`）。
- 第一次带真实依赖的全量执行：`TestB1MFAConfirmationWithPersistentSession` 返回 503 ——
  C2 起确认首码会重签会话，旧 B1 用例以 `auth=nil`、`sessionIss=nil` 装配；按新契约
  补齐依赖后通过（`49738e5`），且仍断言旧代际会话失效。
- 本机 handler 用例中两条旧断言随语义变化改写：`TestNeedsMFANotEnrolledIsDiagnostic400`
  改为受限绑定成功用例；`TestStepUpWithoutTokenUnchanged` 改为验证会话证据升级。

## 7. 最终状态与边界

- PG：iam / iam_verify 各 18 条迁移，本批未新增 schema；`b1_*` 夹具租户/用户/应用/认证器剩余 0。
- MySQL：未接线业务 profile，未动；Kafka 未安装。
- Redis：测试产生的 `iam:sso:*`、`iam:sso-user:*`、`iam:mfa:challenge:*`、
  `iam:oidc:refresh:*` 已清理，剩余 0（见 `redis-clean.log` 与 `redis-final.txt`）。
- 进程：auth 由 timeout 正常停止，无 HTTP/gRPC 监听；admin/worker 未运行；无故障开关。
- **未完成边界**：Token 资源端的 amr 强制检查仍属 D/G；刷新记录保留 `auth_time` 属 C3
  刷新事务改造；外部 IdP 保证映射/JIT/明确绑定属 C4；平台管理员重置因子属 D/E；
  SDK/pages-web 消费 `authorization_url` 与两个新错误码属 E1（见 C2 契约 §5）。
  真实浏览器、真实外部 IdP、MySQL/Kafka、完整 E2E 未执行。
