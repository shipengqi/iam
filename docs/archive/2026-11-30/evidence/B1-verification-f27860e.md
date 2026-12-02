# B1 持久身份模型验收（2026-11-30）

B1 已在指定模型与生产装配范围内实现并验收。代码提交 `f27860e`，分支 `implementation/2026-11-30`，接手基线 `8ea2299`。67 个代码、迁移、配置示例及测试文件与 ECS 快照逐项 SHA-256 一致，见 [源码清单](B1-source-manifest.json)。同步前检查已确认的本轮候选快照，未发现其他远端改动；本机私有配置、Git、索引和缓存未上传。

## 实现与边界

- User 增加独立 `credential_version`、`mfa_required` 与主成员关联。账号状态迁移为 active/suspended；凭据、账号暂停、认证器确认/撤销等持久变更与代际同提交。资料乐观锁仍为 `version`，普通资料与成员变更不递增凭据代际。
- UserOrg 改为独立成员 ID，保留 active/suspended/ended 生命周期和组织内职务。主组织从账号指向准确成员，返回 `is_primary` 投影。SetOrgs 保留未变化成员的 ID/资料/暂停状态；移出保留历史、结束来源授权，重入生成新 ID。
- RoleBinding 增加成员来源、撤销及到期时间；写入绑定服务器查出的当前有效成员。权威策略读取过滤暂停、结束、撤销、过期及归属不匹配来源，独立租户绑定保留。新唯一约束允许撤销后显式重新授权，不复活旧生命周期授权。
- 长期 TOTP 与恢复批次使用数据库事务。TOTP 使用 AES-256-GCM，密文绑定租户/用户/认证器；`MFA_ENCRYPTION_KEY` 必须是 32 个随机字节的标准 Base64，启动没有明文回退。恢复码每批 10 个、每码保留 128 位随机数，仅持久化随机盐与校验值，不依赖 90 天 Redis TTL。
- 待确认/启用/撤销分别保存。首码确认及 OTP 时间步消费原子提交；撤销同时结束恢复批次，保留用户 MFA 要求。Passkey 注册持久创建已确认认证器，不通过共享布尔标记改变认证要求；删除保留撤销历史。
- 原认证代际贯穿密码结果、MFA 挑战、SSO、授权码、Access/ID Token 和 Refresh。正式生产构造必需权威校验器；缺代际的旧凭据重新认证，不补当前值。改密后旧 JWT/session/code/refresh 无法派生新代际，状态不可确认保持 503。

**没有关闭完整认证或授权链路。** 统一方法/保证、首登受限绑定及受限恢复仍在 C2。现有恢复码 Verify 未接成受限恢复，不能宣布恢复流程完成。明确撤销范围、实际全局下线写入持久代际、刷新条件提交/响应恢复/幂等仍在 C3/B3。成员模型和重载过滤不等于各副本旧快照即时收回，后者在 B3/D。平台域、目录委派、组织数据范围、标准 OIDC/RP、管理 UI 和可靠事件按 B2～G 继续验收。

## 实际环境、备份与迁移

PostgreSQL 16.16、Redis 7.4.12、RabbitMQ 3.9.11；本批启用 MySQL profile，镜像实际为 **8.0.27**，维护版本及镜像固定仍属 G。

- 初始 iam/iam_verify 各 14 份 PG 迁移、1 个 active 账号、0 个成员、1 个绑定。备份位于 `/opt/iam-dev/backups/B1-20261130T083758Z/`；保留两库 dump，已在隔离库恢复 iam_verify 并核对。原配置、A2 二进制及新增 MFA 配置副本保存在受限备份目录。
- 新增 `000016_identity_lifecycles`。PG 原本缺 000013，不补造；iam、iam_verify、PG 验证库各 **15** 条迁移，MySQL `iam_b1_migration` 验证库 **16** 条。MySQL 开发库 iam 未接成业务服务 profile。
- 两种 SQL 分别演练旧库升级、数据回填、来源不明授权撤销、重复主组织不任意选择、旧认证器待确认、隔离库恢复、再次执行及空库初始化。弱恢复码不导入新长期凭据，旧 Redis TOTP 不凭标记认定已确认。
- 故意加入跨租户成员关联：PG 整份迁移回滚；MySQL DDL 部分提交但迁移版本不提交，恢复原始夹具库后升级通过。Down 脚本拒绝删除安全代际/生命周期，恢复使用已验证备份。

入口 `bash scripts/verify-b1-migrations.sh postgres $evidence/final-migrations` 与 mysql 对应命令，只操作独立 iam_b1_migration。iam/iam_verify 分别执行 SQL 与迁移版本同事务提交。

## 验证结果

本机 `make test` 通过，受影响 Go 模块 `go vet` 无输出；原有依赖用例未配置环境时的默认跳过不等于真实验收。B1 指定远端用例无跳过。

| 实测项 | 结果 |
|---|---|
| 数据与代际提交、失败回滚、陈旧写拒绝、不可变字段保留 | PG/MySQL 通过 |
| A/B 暂停/恢复/移出/重入、撤销/过期来源过滤、独立租户绑定保留 | PG/MySQL 通过 |
| 绑定写入忽略声明成员 ID、暂停拒绝新授予、撤销后重授予、重入绑定新生命周期 | PG/MySQL 通过 |
| 待确认拒绝、确认失败回滚、同 OTP 时间步重放拒绝 | PG/MySQL 通过 |
| 恢复码并发仅一次成功、旧批次/撤销拒绝、重启/超过旧 90 天边界仍有效、普通代际递增保留未用码 | PG/MySQL 通过 |
| Passkey 可用/撤销记录、独立 MFA 要求、租户冲突拒绝 | PG/MySQL 通过 |
| 缺代际 JWT/SSO/code/refresh、改密后的旧代际、刷新沿用原代际、权威故障拒绝 | 两库及真实 Redis 通过 |
| 真实 HTTP session 下绑定/确认与代际同提交 | 两库及真实 Redis 通过 |
| 同一代码第二次执行指定矩阵 | 两库再次通过 |
| A1 普通角色生产装配/冷加载/TTL/显式/对账/MQ 重载 | 1 个指定真库用例通过，无跳过 |
| A2 生命周期、GormSource、限流、准入和 GetSession | 32 个指定用例通过，无跳过 |
| 虚拟认证器注册/断言/计数器及真实 PG/Redis | 通过，无跳过；模拟认证器范围 |
| 三个正式后端二进制 | 重建退出码 0 |
| 正式 auth HTTP 与 gRPC 健康 | SSO 200、authorize 302、token/userinfo/refresh 200；Access/Refresh cv=1；旧 session 返回 login_required；gRPC SERVING |

模型测试加载受限配置后分别设置 B1_DB_DRIVER/B1_DB_DSN/B1_REDIS_ADDR，执行 `go test` 的 membership、admin repository、auth mfa/oidc/webauthn/handler 六组包，`-run TestB1 -v -count=1`。最终每种数据库 7 个测试均通过。

日志根目录 `/opt/iam-dev/logs/implementation/B1-20261130T083758Z/`：final-migrations/、postgres/mysql-model-tests-{final-1,final-2,delivery}.log、A1/A2/WebAuthn-regression.log、binaries-build-final.log、binaries-sha256-final.txt、auth-production.log、auth-http-smoke.json、清理/容器状态日志。gRPC 健康命令 stdout 为 `gRPC health: SERVING`、退出码 0，保存在本次工具执行记录并在此汇总。

## 失败修正与结束状态

- MySQL 演练首次发现 shell 在 if 调用函数时抑制 errexit，误报 SQL 成功；改为显式检查 SQL/版本写入返回码，复验部分 DDL、版本未提交及恢复路径。
- MFA 夹具原本默认绑定即验证、使用共享 MFAEnabled，已改为独立要求与首码确认。原 SQL 形状测试替身不支持事务，改由真库行为测试证明不可变字段/CAS/代际提交。
- 首次正式烟测脚本遇到远端 Python 3.6 subprocess 参数兼容和 Go workspace cwd 问题，修正后正式流程与健康检查通过。
- auth 由 timeout 正常停止（退出码 124，日志含 warmed/started/stopped）；结束时无业务进程或故障开关。四项基础服务运行。B1 及 u_webauthn_e2e 夹具在开发/验证库剩余 0；独立验证库无残留用户、成员、认证器或恢复码。

下一批 B2：普通角色作用域/目录/来源、独立平台域/账号/授权及资源范围模型。保留 B1 成员 ID、撤销/到期字段与原认证代际，业务 superadmin 种子不能作为平台模型完成证据。
