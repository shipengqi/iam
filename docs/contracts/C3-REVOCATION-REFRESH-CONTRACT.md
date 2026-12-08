# C3 撤销范围与刷新提交契约（服务端已实现）

本文件记录 C3 已落地的服务端接口事实，供 SDK/前端在 E1 接入。
规则来源见 [ADR-0005](../adr/0005-persistent-credential-generation.md)、
[ADR-0006](../adr/0006-explicit-revocation-scopes.md)、
[ADR-0007](../adr/0007-refresh-commit-and-result-recovery.md) 与
[专题 03](../archive/2026-11-30/03-AUTHENTICATION-CREDENTIAL-LIFECYCLE.md)。它不是对整个 IAM 的验收声明。

## 1. 撤销范围（唯一判定为目标，不再由 UserID 推断）

| 端点/调用点 | `Target` | 效果 | 不影响 |
|---|---|---|---|
| `POST /api/v1/sso/logout`（Cookie 会话） | `session` | 撤销当前会话及其关联 code/Access/Refresh；删除该会话 | 其他浏览器/设备、账号代际 |
| `POST /api/v1/sso/logout`（仅 Bearer） | `token` | 只撤销该 Token | family、账号代际 |
| `POST /api/v1/sso/logout-all` | `account` | 权威 `credential_version` 递增 + 用户标记；全部旧代际失效 | 新登录的新代际 |
| `POST /oauth2/revoke` | `token` | 只撤销获准 JTI | family、其他 Token、账号代际 |
| `GET|POST /oauth2/end_session` | `session`（hint 含 sid）或 `token` | 关闭本次会话或该 Token | 账号代际；无目标时 400 |
| 管理面改密/停用/删除 | `account` | 先递增代际，再写标记；关键失败 503 | — |
| Refresh 重放 | `family` | 只终止当前 family 及关联访问凭据 | 其他 family、账号代际 |

- 主体 ID 仅用于归属、权限与审计，不扩大范围；缺少可信当前会话标识时不退化为全局下线。
- 会话/family/单 Token 标记的保留期由 `domain.MaxTokenRefreshTTL + 24h` 派生（默认配置下 31 天，覆盖默认 7 天 refresh 寿命），并随租户可配置的最长 refresh 寿命一起变化；不再依赖 1 小时 marker 承担正确性。
- 全局作废以数据库 `users.credential_version` 为权威；Redis 用户标记只是加速/审计副本，`IsRevoked` 不再读它做时间比较。
- 因此不存在「秒级 iat 与毫秒 marker 比较误伤同秒新登录」的问题；新登录必须来自新的权威代际。

## 2. 刷新请求扩展（可选）

`POST /oauth2/token`（`grant_type=refresh_token`）新增表单字段：

| 字段 | 必填 | 说明 |
|---|---|---|
| `request_id` | 否 | 同一次刷新的稳定关联 ID；重试必须保留原值。不提供时不承诺结果回取。 |

- 服务端对全部参数做规范化指纹；相同 `request_id` 搭配不同参数不能取得旧结果。
- `request_id` 不是身份凭据，仍须验证 Refresh Token、客户端绑定、账号代际、会话与 family。
- 普通 OAuth 客户端不发送该字段时正常轮换，不引入新必填参数。

## 3. 提交状态与结果回取

| 场景 | 响应 | 语义 |
|---|---|---|
| 准备/签名失败，确认未提交 | 503 `temporarily_unavailable` | 旧 Token 未消费，原认证有效时可重试 |
| 已提交但响应丢失，同 ID + 同参数 30 秒内重试 | 200，同一组 access/refresh/id token | 不再次轮换；`expires_in` 按绝对到期时间回算，不延长寿命 |
| 提交结果不可确认 | 503 | 重试时查询同次提交记录，不直接断言未提交或重放 |
| 不同请求 ID 在短暂窗口内使用同一旧 Token | 400 `invalid_request`（可识别并发冲突） | 不交付另一请求结果，也不终止 family |
| 结果已过 30 秒窗口 | 400 `invalid_grant` | 明确要求恢复最新状态或重新认证 |
| 结果已被后继轮换取代 | 400 `invalid_grant` | 不交付已消费的后继 Token |
| 回取前会话/账号/family 已撤销 | 401/503（按当前状态语义） | 不交付已撤销的历史凭据 |
| 确认旧 Token 重复使用（非同次重试） | 401 + family 作废 | 其他 family 保留 |

- 提交使用 Redis Lua 条件写入：旧记录仍 active 且同次结果不存在时才原子写入 `used`、新 refresh 与结果记录。
- 结果记录仅在 30 秒内保存，包含敏感凭据，不写普通日志；回取时重新检查权威状态。
- Token 继续携带 `amr`/`auth_time`，并新增 `fid`（family）用于链级撤销；刷新不更新原认证时间。

## 4. SDK/UI 待接入（E1，不属于本批验收）

SDK 重试须保留原 `request_id` 与参数；多标签页共享 Token 状态，并发冲突时读取最新状态或重新认证，
不从已消费 Token 无限重试。`logout-all` 需要显式 UI 入口与管理员权限接线；本批只交付服务端端点与权限边界。
资源端的保证强制检查仍属 D/G。
