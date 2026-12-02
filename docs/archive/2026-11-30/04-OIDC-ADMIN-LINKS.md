# 04：OIDC 协议与管理操作端到端契约

范围：P1-01、P1-02、P1-04、P1-05、P1-10；P2-01 的应用接入部分；新增 N09、N10、N20。审查基线证据 E1/E2。C1 已完成指定协议验收（[证据](evidence/C1-verification.md)）；管理操作已完成 E1 指定验收，完整登出已完成 E2 指定验收（[E2 证据](evidence/E2-verification.md)）。下文保留原始审查发现，实际实施状态见 §11～§12 及 §13。

## 1. 标准协议端点与业务端点需要不同的响应契约

证据：apps/auth-service/internal/handler/oidc_handler.go:240、370、426；packages/go/sdk/client.go:54、161；packages/sdk-js/src/index.ts。

Discovery、Token、Userinfo 使用 response.OK 包在 data 下。JS SDK 解包，所以自己页面的正向联调可成功；标准 Go SDK 按 OIDC 顶层字段读取，实际 Discovery 失败。这是生产者/消费者 interface 不一致，不是标准客户端需要专门适配的问题。

建议标准路径按协议返回标准成功与错误对象；业务 /api/v1 可以保留业务 envelope。同步修改 JS/React/Go SDK、联邦 RP 适配器和相关测试。使用至少一个独立标准 RP 验证，不只测自家 SDK 与自家服务之间相互兼容。

## 2. Access Token 目标与 ID Token 登录证明未区分

证据：oidc/flow.go:241；oidc/verify.go:98；apps/admin-apiserver/internal/auth/middleware.go:65。

Access/ID 的主要 claims 相同；验签没有目标 audience 或 token 用途要求。历史复现中 ID Token、另一个 RP 的 Access Token 都能调用管理接口。

建议明确 client_id、资源 audience 和 scope 三个概念。ID Token 由对应 RP 验证 issuer、audience、nonce 和有效期；资源后端只接受 Access Token，并验证自身目标及必要 scope/权限。用户池共享不等于不同凭据用途和接收方可以混用。

不要让前端传一个 audience 就作为“期望目标”。资源服务的期望目标应来自自身受控配置，可信 RPC 可以传受限制的目标描述。认证类型与代际模型同时遵守 03。

## 3. 客户端注册的约束没有完整落到执行链路（N09）

证据：handler/gorm_client_reader.go:20；handler/oidc_handler.go:277、370；oidc/flow.go:155、182。

ClientReader 只拿 redirect_uris 的第一项作为单一 RedirectURI。配置多个合法回调时，其他已注册地址仍被拒绝。读取的 Client 没有将 secret_hash、grant_types、allowed_origins 等约束传给执行流程。

token 兑换未认证 confidential client；refresh 入口只接收 refresh_token，不校验请求 client 身份、状态或已登记 grant。authorize 查 client active，不能保证稍后兑换/刷新时这个 client 仍允许使用。

PKCE 保护授权码兑换的持有证明，不替代 confidential client 认证，也不代表已配置的 grant_types 或停用状态可以忽略。当前若仅支持 public PKCE client，应明确声明并限制注册模型；不能同时展示 secret 配置并声称其已执行。

选定集中一个客户端策略读取/校验 interface：合法回调集合、客户端类型及认证方式、允许 grant/scope、生命周期状态。授权、兑换、refresh、logout 均使用一致规则。停用及取消 grant/scope 阻断后续签发和刷新，资源访问检查当前有效性；secret 轮换不全局下线用户。详细契约见 §9.1。

## 4. 成功授权回调直接拼接 state（N10）

证据：oidc/flow.go:147、149；handler/oidc_handler.go:356。

成功回调直接追加 &state=原字符串；包含 &、#、空格或非 ASCII 字符时，会被解析成其他参数或片段。失败回调却使用 QueryEscape，两个分支行为不一致。

建议用 URL 解析及 query 参数编码构造回调，保留已注册地址中合法的查询参数。远端需要验证特殊字符 state 完整往返和客户端状态比对；这不仅是排版问题，而会直接破坏回调防伪校验。

同时检查 code_challenge_method、verifier 字符范围/长度、response_type、scope、redirect 精确匹配与非法请求的标准错误语义。只支持 S256 时明确拒绝其他 method，不能解析后忽略。

## 5. 用户创建被空标识预检查阻断（P1-04）

证据：apps/admin-apiserver/internal/service/user_service.go:109；migrations/*/000015_unique_exclude_empty_keys.up.sql。

数据库唯一键已经排除空标识，业务层却无条件查询空手机号、空邮箱。已有仅邮箱用户后，新仅邮箱用户返回 phone already exists。仅手机号用户有对称问题。

建议非空标识才做唯一性预检查，并将数据库冲突映射成一致的业务错误。验收连续创建只填一个主标识的用户、大小写邮箱归一化、软删除后重建及并发创建。迁移通过不能替代业务操作验证。

## 6. 管理台状态词汇与后端不一致（P1-05）

证据：apps/console-web/src/write-actions.ts:141；api.ts:117、313；apps/admin-apiserver/internal/service/user_service.go:264。

UI 使用 disabled，后端使用 suspended；发送停用请求得到 400，读取 suspended 又被视为 active。

建议领域状态使用一个明确词汇，adapter 完成双向映射，界面保持用户可理解的文案。测试从真实 UI 操作到持久化、重新加载、再次登录被拒绝，而不是只验证调用参数被原样传递。

## 7. 创建用户与分配组织不是一次提交（P1-10）

证据：service/user_service.go:160、166、555；repository/gorm_user_repository.go:187。

用户先落库，assignOrgs 后校验组织；组织无效时返回 404，但用户已存在。重试会撞唯一键，界面与服务器状态分离。

建议把用户与组织关系写在一个仓储事务内，并在已授权的数据范围中完成校验。Service 只调用一个具有完整提交语义的创建动作；单独让 SetOrgs 有事务，不能回滚它之前的用户创建。

验收不存在组织、越权组织、重复组织、关联写失败以及校验后组织被删除。失败响应后不能留下半成品用户；需要允许的异步创建状态则应显式建模，不返回普通失败。

## 8. 应用管理是新增产品接入的必需链路

当前 apps 表和 client 读取存在，管理台应用操作仍有 localOnly，后端缺完整注册/更新闭环。种子适合引导管理员和固定测试 RP，不能代替运行时新产品接入。

建议最小应用管理支持注册、回调/授权类型配置、客户端状态、凭据处理和查询；其修改权限为租户级能力，参照 02。先明确 public/confidential 模型再实现表单，避免后台保存了实际不执行的配置。

品牌、Webhook、数据范围等尚未实现的界面必须明确能力状态。localOnly 不等于功能完成，刷新后丢失不应被计作成功的管理操作。

## 9. 已选定的协议与管理默认契约

以下按用户授权采用标准协议及常见做法，不再逐项待讨论；状态仍为待实现/待验证。

### 9.1 发行者、客户端与凭据用途

- 每个身份域使用固定、受控且可发现的 issuer，平台管理域与业务租户分别配置；推荐身份域路径形式，issuer、Discovery、JWKS 及实际签发严格一致。身份所属域与管理目标租户分开，前端请求不能修改 verifier 的期望 issuer/audience。
- 初期只实现 authorization_code 与 refresh_token；浏览器/原生 public client 不保管 secret，confidential client 初期支持 client_secret_basic，secret 仅生成/轮换时展示且保存校验值。private_key_jwt/mTLS 等方式未实现前不写入支持元数据。
- 两类客户端均使用 PKCE S256，精确检查 verifier 长度/字符、challenge method、client 归属及单次 code。redirect_uri、post_logout_redirect_uri 使用独立注册集合和精确匹配，拒绝 wildcard/只同源匹配；原生 loopback 端口例外仅用于明确登记的 native client。
- Access Token 使用明确用途（采用 JWT access token profile 时 typ=at+jwt）、资源 audience、client_id 和 scope；ID Token 的 audience 是 RP，nonce/auth_time/amr/acr 来自真实原认证。资源服务拒绝 ID Token，Role/Scope/Authn 保证分别判断。
- 客户端申请的资源和 scope 来自受控允许集合；普通应用注册权限不自动允许索取管理 API audience 或 admin scope，管理客户端配置由相应租户/平台权限维护。用户同意或租户预批准不能被客户端任意声明。
- authorize、code 兑换、refresh、userinfo 和 logout 检查当前 client 生命周期与允许配置。停用 client 或取消 grant/scope 后阻断后续签发和刷新；资源使用继续按当前有效性判断。client secret 轮换不无条件全局下线整个用户。

### 9.2 响应、状态及 SDK

Discovery、Token、JWKS、Userinfo、标准注销按协议输出顶层字段；业务 /api/v1 的 envelope 保留。所有自家 SDK、联邦 RP 适配器及独立标准 RP 使用同一契约，不专门放宽某客户端来掩盖不标准响应。

Token 成功/敏感错误返回 no-store；常规 OAuth 请求错误使用标准错误对象及相应 400/invalid_client 401，权威状态故障保持 503 和协议错误体。刷新冲突/结果过期使用可识别的附加错误码承接 ADR-0007，普通客户端能按标准错误处理，支持扩展的 SDK 可以恢复；不把扩展结果回取声明为所有 RP 的能力。

state/nonce/PKCE 绑定原授权事务，成功及错误回调统一 URL 编码；拒绝非法 response_type、未获准 scope 和无法执行的参数，不解析后忽略。认证新鲜度来自 auth_time，不用 Token iat。prompt=none 无法满足要求时返回需要交互结果，普通交互请求进入托管认证事务。

Userinfo 必须验证 Access 用途、允许目标/scope及当前身份有效性，至少返回正确 sub；profile/email/phone 按获准声明范围返回真实资料，未验证联系方式不返回虚假 verified=true。默认不随 profile 发出租户/组织角色，额外角色声明需要明确授权，也不能替代实际资源的即时授权。现有 userinfo:426 仅 VerifyToken 后返回旧 claims 中 roles/org_id，没有消费这些当前状态及投影规则，需一并改造。

### 9.3 标准登出有接口，但未闭环（N20）

修正历史说明：`apps/auth-service/internal/handler/oidc_handler.go:127` 已注册 `/oauth2/end_session`，Discovery 已声明 end_session_endpoint，`handler/end_session_handler.go:22` 已有实现。缺陷在 `sameOriginRedirect:76` 只比较 scheme/host、没有独立登记登出回调集合，`:29` 使用通用 Token verifier 后未绑定 hint 的 RP audience 与 client_id，且重定向没有回传 state。范围还沿用 UserID 全局撤销，与 ADR-0006 不符。上述为 E2，真实 RP 验收待 V。

选定实现：id_token_hint 只作为经过验证的 ID Token 会话提示，校验 issuer、发行给哪个 client、主体和会话关联，不能当 Access Token 或账号全局作废授权；没有可信当前会话时不扩大范围。post_logout_redirect_uri 精确匹配该 client 的注册集合，state 编码后原样回传；有效期及当前/近期会话关联按 RP-Initiated Logout 规则处理，不套用普通 Access 验证的全部用途。

Back-Channel Logout 尚缺实现。正式会话闭环应登记 logout URI、使用签名 logout token 验证 issuer/audience/事件及 sid/sub、重放标识，并可靠重试。RP 删除相应本地会话；失败投递可观察。该通知不能代替 IAM 权威撤销，只有实际接入该通知或当前权威校验的后端，才能声称本地会话同步失效。

### 9.4 管理提交、状态和引导

- 账号全局状态统一为 active/suspended，删除使用明确删除生命周期；成员状态独立为有效/暂停/结束，界面分别映射文案，不能把 suspended 读为 active。
- 新账号与请求的组织关联、版本及必要事件同事务。单独建号与建号并分配各自明确结果，失败不留下未声明的半成品；范围内成员变更不全量替换范围外关系。
- 写操作使用资源版本及必要 operation_id，已知同次请求不重复创建或再次递增凭据代际。请求参数不一致不能复用旧结果，成功回传持久结果；网络故障不从错误文本猜测是否提交。
- 管理员建号初期采用一次性激活/设密机制；若提供临时密码，首次需更改。状态与激活/需设密阶段分开，管理员不查看用户自选密码。邮箱/手机号校验和验证状态分别管理，仅已验证恢复通道用于找回。
- 业务标识只处理非空唯一性，邮箱按明确规范裸地址及一致大小写策略处理，手机号采用明确国家信息/E.164 规范化，不猜测未配置国家。数据库唯一约束和冲突映射为最终防线。
- 初期邮箱保留用户输入用于展示，唯一性及登录查找使用去除首尾空白、域名规范化并按全地址大小写不敏感的比较键；不按提供方规则删除点或加号后缀。已删除账号的历史 subject/绑定不转给复用标识的新账号，主键不复用。
- 运行时应用 CRUD、回调/grant/auth 方法配置、secret 轮换、状态与实际接入都持久化，符合相应租户/平台权限；localOnly 控件标明未实现，不能记作成功。

参考：RFC 9700、RFC 7636、RFC 9068、OIDC Core 及 RP-Initiated/Back-Channel Logout。规范链接集中列于实施计划，项目选择（如暂不实现 private_key_jwt）不伪称标准强制。

## 10. 远端验收

| 用例 | 预期 |
|---|---|
| O01 | 独立标准 RP/Go SDK 完成 discovery、code、userinfo、refresh、logout |
| O02 | ID Token 和其他 audience 的 Access Token 调管理后端被拒 |
| O03 | 两个登记回调都允许，未登记地址拒绝，不使用同源宽松替代精确匹配 |
| O04 | public/confidential 类型、错误 secret、错误 grant/client、已停用 client 按已选规则拒绝 |
| O05 | 含 &/#/空格/中文的 state 完整往返；错误 state 拒绝回调 |
| O06 | 两个仅邮箱、两个仅手机号用户可以依次创建 |
| O07 | UI 停用用户，刷新后仍显示停用，登录和旧凭据拒绝；启用后可恢复 |
| O08 | 创建用户中组织校验/关联写失败时整体回滚 |
| O09 | 运行时注册新应用，刷新可读取，同一个应用可实际发起登录 |
| O10 | 同源但未登记的登出路径拒绝，不同 client 的 id_token_hint 拒绝，特殊字符 state 完整回传 |
| O11 | 登出只作用于来源会话，另一个设备保留；Back-Channel 正确删除登记 RP 会话，重复通知幂等 |
| O12 | userinfo 按 Access 用途、scope 与当前身份状态返回真实声明，不默认泄漏角色或虚假 verified |
| O13 | 原 grant/client 停用、scope 缩减或回调变化后，后续兑换/刷新按当前策略拒绝 |
| O14 | 已提交管理写请求响应丢失后同次重试，不重复创建或再次递增凭据代际 |

这些改动会同时影响服务和 SDK，建议围绕协议/领域动作拆提交，避免只修改后端 JSON 后留下新的前端断点。

## 11. C1 指定批次结果（2026-12-01）

业务提交 03e2fff，详细命令、迁移及证据见 [C1 验收](evidence/C1-verification.md)，接入规则见 [C1 契约](../../contracts/OIDC-C1-CONTRACT.md)。P1-01、P1-02、N09/N10 的 C1 协议边界已验收。

独立 public/confidential Zitadel RP 在正式 auth/admin 进程上两次完成 Discovery、PKCE code、ID 验证、Userinfo、refresh；错误用途/audience/client/secret/PKCE 拒绝，两个登记回调和特殊字符 state 正常，当前 grant/scope/resource/回调缩减及 client 停用阻断后续使用。JS/React/Go SDK 和联邦 OIDC RP 的原 nonce/主体校验对齐。Userinfo 返回当前真实资料，不默认带角色或虚假 verified。

O01 的 logout、O06～O11、O14 及运行时应用 CRUD/完整认证保证不由 C1 关闭。读取预检不代表 C3 的刷新提交/回取已完成；end_session 只完成 ID 用途/RP verifier 衔接，精确独立登出回调/state/范围和 Back-Channel 仍 E2。完整 UI、真实外部 IdP 与最终部署继续按后续批次验收。

## 12. E1 指定批次结果（2026-12-01）

业务提交与证据见 [E1 验收](evidence/E1-verification.md)，接入规则见 [E1 契约](../../contracts/E1-ADMIN-CLIENT-CONTRACT.md)。
O06、O08、O09 与本批建号/状态/应用登记边界已验收：真库两次通过单标识连续创建、
组织校验失败整体回滚、操作收据回取与冲突；正式 auth 二进制上由新注册 public/confidential
客户端完成独立 RP 的 PKCE/code/userinfo，停用账号重新登录被拒绝。
O07 的浏览器真实操作、O10/O11 的精确登出/Back-Channel、O14 的完整 HTTP token 矩阵、
自助联邦绑定 UI 与真实 IdP 仍不属本批，继续按 E2/G 验收。

## 13. E2 指定批次结果（2026-12-01）

业务提交与证据见 [E2 验收](evidence/E2-verification.md)，接入规则见
[E2 契约](../../contracts/E2-LOGOUT-BACKCHANNEL-CONTRACT.md)。

O10/O11 的指定边界已验收：`end_session` 对 `id_token_hint` 验签并绑定
`client_id`/`client_hint`，回调必须逐字匹配登记集合，特殊字符 `state` 原样回传；同源未登记回调、
冲突 client、无可信目标均拒绝。撤销只作用于来源 `sid` 或单个 `jti`，第二独立会话继续可用。
管理端登记 `back_channel_logout_uri` 与 sid-required；本地撤销后向本次会话实际使用过的 RP
投递 RS256 签名 logout token，首次 503 后重试成功，重复事件使用稳定 `jti`，RP 验签并删除本地会话。
PG/MySQL 登记与真实 Redis 投递各两次 PASS；正式 auth/admin 进程上 `TestE2ProductionLogout`
两次 PASS 无 SKIP，C1/E1 回归 PASS。

真实浏览器、真实外部 IdP、Kafka/审计链与最终部署仍属 F/G；通知不替代 IAM 权威撤销。

