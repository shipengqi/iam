# Full-Project Code Review Report (2026-12-10)

> **Scope**: Read-only full-codebase audit of `/Users/C5406922/code/iam` covering:
> - `apps/auth-service` (`AUTH-*`)
> - `apps/admin-apiserver` (`ADMIN-*`)
> - `apps/worker`, `packages/go/*`, `packages/cli` (`CORE-*`)
> - `apps/console-web`, `apps/pages-web`, `apps/demo-rp`, `packages/sdk-js`, `packages/sdk-react`, `packages/ui` (`FE-*`)
> - `deploy/docker`, `deploy/helm`, `deploy/ecs`, `docker-compose*.yml`, `configs/*`, service `main.go` entrypoints (`INFRA-*`)
>
> Every finding below has been verified against the exact production source lines. Findings are assigned stable IDs so follow-up sessions can reference them directly (e.g. "修复 AUTH-01 到 AUTH-05" or "执行 Batch 1").

---

## Execution Roadmap (Recommended Batches)

### Batch 1 — P0 Security, Tenant Isolation & Broken Core Paths
- **Auth-Service**: `AUTH-01`, `AUTH-02`, `AUTH-03`, `AUTH-04`, `AUTH-05`, `AUTH-07`, `AUTH-08`, `AUTH-09`, `AUTH-10`, `AUTH-11`, `AUTH-12`, `AUTH-13`
- **Admin-APIServer**: `ADMIN-01`, `ADMIN-02`, `ADMIN-03`, `ADMIN-04`, `ADMIN-05`, `ADMIN-06`, `ADMIN-07`, `ADMIN-08`, `ADMIN-09`, `ADMIN-10`, `ADMIN-11`
- **Worker & Go Packages**: `CORE-01`, `CORE-02`, `CORE-03`, `CORE-04`, `CORE-05`, `CORE-06`, `CORE-08`, `CORE-09`, `CORE-10`, `CORE-15`, `CORE-16`
- **Frontend & TS SDKs**: `FE-01`, `FE-02`, `FE-03`, `FE-04`, `FE-05`, `FE-06`, `FE-07`, `FE-08`, `FE-10`, `FE-11`
- **Infra & Deploy**: `INFRA-01`, `INFRA-02`, `INFRA-03`

### Batch 2 — Memory/Resource Leaks, Availability, Concurrency & Performance Bottlenecks
- **Auth-Service**: `AUTH-06`, `AUTH-14`, `AUTH-15`, `AUTH-16`, `AUTH-17`, `AUTH-18`, `AUTH-19`, `AUTH-20`, `AUTH-21`, `AUTH-23`, `AUTH-24`, `AUTH-25`, `AUTH-27`, `AUTH-29`
- **Admin-APIServer**: `ADMIN-12`, `ADMIN-13`, `ADMIN-14`, `ADMIN-19`, `ADMIN-23`
- **Worker & Go Packages**: `CORE-07`, `CORE-11`, `CORE-12`, `CORE-13`, `CORE-14`, `CORE-17`, `CORE-18`, `CORE-19`, `CORE-30`
- **Frontend & TS SDKs**: `FE-09`, `FE-12`, `FE-13`
- **Infra & Deploy**: `INFRA-04`, `INFRA-05`, `INFRA-06`, `INFRA-07`, `INFRA-08`, `INFRA-09`, `INFRA-10`

### Batch 3 — Medium/Low Hardening, Edge Cases & Operational Hygiene
- **Auth-Service**: `AUTH-22`, `AUTH-26`, `AUTH-28`, `AUTH-30`–`AUTH-35`
- **Admin-APIServer**: `ADMIN-15`–`ADMIN-18`, `ADMIN-20`–`ADMIN-22`, `ADMIN-24`–`ADMIN-30`
- **Worker & Go Packages**: `CORE-20`–`CORE-29`, `CORE-31`
- **Frontend & TS SDKs**: `FE-14`–`FE-30`
- **Infra & Deploy**: `INFRA-11`–`INFRA-18`

---

## Summary Index by Severity

| Module | Critical | High | Medium | Low | Total |
|---|---:|---:|---:|---:|---:|
| `apps/auth-service` (`AUTH`) | 5 | 11 | 13 | 6 | 35 |
| `apps/admin-apiserver` (`ADMIN`) | 6 | 8 | 11 | 5 | 30 |
| `apps/worker` & `packages/go/*` (`CORE`) | 6 | 12 | 9 | 4 | 31 |
| Frontend & TS SDKs (`FE`) | 4 | 8 | 12 | 6 | 30 |
| Deploy, Infra & Entrypoints (`INFRA`) | 3 | 8 | 6 | 2 | 19 |

*(Cross-module duplicates such as CORS `*`, Webhook `http.DefaultClient`, `IDP_ENCRYPTION_KEY`, and `db.Open` pool defaults are consolidated under their primary owner and cross-referenced.)*

---

# Part 1: `apps/auth-service` (`AUTH`)

## Critical

### [AUTH-01] Zero-Solve Behavioral Captcha Bypass & Cross-Tenant Captcha Downgrade
- **Files**: `apps/auth-service/internal/captcha/captcha.go:19-33`, `apps/auth-service/internal/captcha/gate.go:130-156`, `apps/auth-service/internal/captcha/slide_generator.go:86-92`, `apps/auth-service/internal/captcha/rotate_generator.go:72-81`
- **Category**: Security
- **Mechanism**:
  1. Captcha records (`captcha.go:19-33`) are keyed globally (`iam:captcha:<id>`) without `tenant_id` and store only `Kind` (`image` / `behavior`), **not** the behavioral subtype (`click` / `slide` / `rotate`).
  2. In `Gate.Check` (`gate.go:143-156`), `KindBehavior` dispatches verification based on the **target tenant's current `p.behavior`** rather than the subtype that generated the challenge.
  3. In `verifySlide` (`slide_generator.go:86-92`), `json.Unmarshal([]byte(raw), &a)` into `slideAnswer{X, Y, Width, Height}` silently ignores unknown fields (`points` or `angle`) and succeeds with zero values `a.X = 0, a.Y = 0`. When a caller omits `captcha_x`/`captcha_y` (or sends `0, 0`), `slide.Validate(0, 0, 0, 0, 12)` returns **`true`**.
  4. The same cross-tenant flaw lets an attacker solve a `low`-difficulty image captcha from Tenant A and redeem its `captcha_id` against a `high`-difficulty Tenant B.
- **Impact**: Zero-effort bypass of `slide` (and potentially `rotate`) behavioral captcha on login, registration, password reset, and email-verification resend whenever another tenant uses `click`/`rotate` (or an admin changes behavior type within the challenge TTL).
- **Fix**: Bind `TenantID` and `BehaviorType` (and image difficulty/policy tag) into the stored `record` (and/or include `tenantID` in `captchaKey`). Reject mismatched `TenantID` or `BehaviorType`, and validate `slideAnswer.Width > 0 && slideAnswer.Height > 0` before calling `slide.Validate`.

### [AUTH-02] Tenant Isolation Bypass in GORM Queries (`Session(&gorm.Session{NewDB: true})` Strips `tenant_id` Scope)
- **Files**: `apps/auth-service/internal/authn/factors.go:31-47`, `apps/auth-service/internal/orgmfapolicy/source.go:52-65` (cf. `packages/go/platform/db/query.go:106-110`)
- **Category**: Security
- **Mechanism**: `db.QueryTenant` enforces tenant isolation by attaching `.Where("tenant_id = ?", spec.tenantID)` to the returned `*gorm.DB` (already cloned via `tx.Session(&gorm.Session{})`). Both `GormFactorReader.Factors` (`factors.go:36,42`) and `GormReader.ForUser` (`source.go:59`) subsequently call `scoped.Session(&gorm.Session{NewDB: true})`, creating a fresh empty GORM `Statement` that **strips the `WHERE tenant_id = ?` clause**:
  - `factors.go:36-38`: queries `users` with only `WHERE id = ?`.
  - `factors.go:42-45`: queries `authenticators` with only `WHERE user_id = ? AND status = 'active' AND revoked_at IS NULL`.
  - `source.go:59-65`: joins `orgs` and `user_orgs` with `user_orgs.tenant_id = orgs.tenant_id`, without constraining `orgs.tenant_id = ?`.
- **Impact**: Cross-tenant data access in MFA factor resolution and organization MFA policy evaluation; violates the repository's core tenant-scoping invariant.
- **Fix**: Remove `.Session(&gorm.Session{NewDB: true})` on `scoped` in `factors.go` (since `db.QueryTenant` already returns a cloneable `clone=2` handle). In `orgmfapolicy/source.go`, use `db.TenantOf(bound, "orgs")` with `r.store.Query(bound, spec)` without `NewDB: true`.

### [AUTH-03] All `client_credentials` (Service Account) Tokens Fail Verification
- **Files**: `apps/auth-service/internal/oidc/verify.go:92, 150-155` vs. `apps/auth-service/internal/oidc/client.go:242-275`, `apps/auth-service/internal/oidc/keys.go:377-387`, `apps/auth-service/internal/credentialgate/gate.go:180-222`
- **Category**: Functional
- **Mechanism**: `Flow.ClientCredentials` signs access tokens with `ActorType: "service"`, `Subject: client.ServiceAccountID`, and `CredentialVersion: 0`. However, `KeyManager.verify` (`verify.go:150-155`) calls `m.gate.Check(ctx, OperationVerify, ...)` while **hardcoding `Grant: "authorization_code"` and omitting `ActorType: claims.ActorType`**:
  - `credentialgate.Guard.Check` (`gate.go:180`) sees `ActorType != ActorService`, so it calls `g.checker.Check(ctx, tenantID, serviceAccountID, 0)` against the `users` table → `ErrAccountNotFound` → `ErrDenied` → `ErrTokenRevoked`.
  - Even if that passed, `gate.go:210` checks `client.Check("authorization_code", ...)` (rejecting `client_credentials`-only clients) and `gate.go:214` checks user OAuth consent grants.
- **Impact**: Every `client_credentials` access token issued by `auth-service` is unconditionally rejected as `TOKEN_REVOKED` / `active: false` by `VerifyToken`, `VerifyAccessToken`, `/oauth2/introspect`, `/oauth2/authorize-check`, and gRPC `ValidateToken`/`Authorize`.
- **Fix**: In `oidc/verify.go:150-155`, derive `grant := "authorization_code"; if claims.ActorType == credentialgate.ActorService { grant = "client_credentials" }` and pass `ActorType: claims.ActorType` to `m.gate.Check` (mirroring `keys.go:377-387`).

### [AUTH-04] Cross-Tenant Token Authorization & Empty-Audience Scope Bypass in `/oauth2/authorize-check`
- **Files**: `apps/auth-service/internal/handler/introspect_handler.go:208-243`
- **Category**: Security
- **Mechanism**: Unlike `rfcIntrospect` (`introspect_handler.go:136,149`), `authorizeCheck` has two flaws:
  1. Line 217: `if len(caller.ResourceAudiences) > 0 && !slices.Contains(...)` — when a confidential client has **no** registered `ResourceAudiences`, the guard is skipped and it can check authorization for **any** `in.Resource`.
  2. Lines 224-243: `caller` is authenticated under `tenantID`, but `authorizeCheck` never checks `claims.TenantID == tenantID` or `resp.GetTenantId() == tenantID`, nor passes `TenantId: tenantID` to `r.introspector.Authorize`.
- **Impact**: A confidential client in Tenant A (especially one with empty `ResourceAudiences`, or sharing `iam-userinfo`/`iam-admin`) can submit a token from Tenant B to `/oauth2/authorize-check` and extract Tenant B's `user_id`, `tenant_id`, `roles`, `policy_version`, and authorization decisions.
- **Fix**: Fail closed when `len(caller.ResourceAudiences) == 0` (matching line 136), verify `claims.TenantID == tenantID`, and pass `TenantId: tenantID` in `&authpb.AuthorizeRequest{...}`.

### [AUTH-05] Plaintext `HttpOnly` SSO Session Cookie Secrets Exposed in `GET /api/v1/sso/sessions` & Redis User Index
- **Files**: `apps/auth-service/internal/sessionmgmt/service.go:26-35, 68-74`, `apps/auth-service/internal/handler/oidc_handler.go:397-410`, `apps/auth-service/internal/sso/session.go:170-179, 217`
- **Category**: Security
- **Mechanism**:
  1. `sso.Session.ID` is the raw `iam_sso` `HttpOnly` session cookie value (`sessionissue/issue.go:253`). `sessionmgmt.Service.List` returns `View{ID: sess.ID, ...}` verbatim in the JSON response of `GET /api/v1/sso/sessions`.
  2. Despite `sso/session.go:170` noting plaintext tokens in keys make Redis snapshots equivalent to hijackable sessions, `Create` (`session.go:217`) inserts the plaintext `id` into Redis Set `iam:sso-user:{tenantID}:{userID}` (and marshals plaintext `ID` in the Redis JSON value).
- **Impact**: Any JS (XSS, browser extension), reverse proxy log, or compromised device calling `GET /api/v1/sso/sessions` obtains raw `iam_sso` bearer cookies for **every active session across all devices**, defeating `HttpOnly`. A Redis snapshot exposes all active session cookies via `iam:sso-user:*`.
- **Fix**: Separate an opaque public `SessionHandle` (UUID or `Digest(token)`) stored in `userIndexKey` and returned in `sessionmgmt.View.ID` / accepted by `DELETE /api/v1/sso/sessions/:sessionID` from the secret cookie token, keeping only the hashed token in Redis.

## High

### [AUTH-06] Back-Channel Logout Retries Infinitely Forever & Leaks Redis Keys
- **Files**: `apps/auth-service/internal/backchannel/backchannel.go:88-94, 113-123, 218-253`
- **Category**: Functional / Memory Leak
- **Mechanism**:
  1. In `deliver` (`backchannel.go:218-253`), `raw` is the original JSON member claimed from `pendingKey` (`Attempts: 0`). Although `deliver` increments `job.Attempts++` and updates `job.Status`/`job.NextAt` on the local struct (lines 236-246), line 251 passes the **unmodified `raw`** to `finishScript`, re-inserting `Attempts: 0` back into `pendingKey`.
  2. On every retry, `job.Attempts` unmarshals as `0`, increments to `1`, never reaches `n.MaxRetry` (5), never advances exponential backoff past `BaseDelay` (1s), and never moves to `deadKey`.
  3. `enqueueScript` (`backchannel.go:89`) sets `statusKey + jti` with `SET ... NX` and **no TTL**, and `deadKey` (`iam:bc:dead`) ZSET is never trimmed or expired.
- **Impact**: A single unreachable RP causes permanent 1-req/sec retry spam forever, consumes worker slots, and leaks immortal Redis keys.
- **Fix**: Marshal the updated `job` (`updatedRaw`) and pass both `raw` (for `ZREM` from `activeKey`) and `updatedRaw` (for `ZADD` to `pendingKey`/`deadKey`) to `finishScript`. Add `EX` retention TTL in `enqueueScript` and trim old entries from `deadKey`.

### [AUTH-07] Self-Service TOTP Re-Enrollment Invalidates Caller's SSO Session, Deadlocking `/api/v1/auth/mfa/confirm`
- **Files**: `apps/auth-service/internal/mfa/gorm_secret_store.go:125-146`, `apps/auth-service/internal/handler/mfa.go:213-246, 314-326`, `apps/auth-service/internal/sso/versioned_store.go:36-47`
- **Category**: Functional
- **Mechanism**: When a user with an active TOTP calls `POST /api/v1/auth/mfa/enroll` via SSO session, `GormSecretStore.Save` (`gorm_secret_store.go:128-145`) immediately revokes their active TOTP & recovery codes, inserts the new `pending` authenticator, and increments `user.credential_version + 1`. `enrollMfa` does not reissue the SSO cookie, so the subsequent `POST /api/v1/auth/mfa/confirm` fails `sso.VersionedStore.Get` with `401 SSO session invalid`. Abandoning enrollment also leaves the user without their old TOTP/recovery codes.
- **Impact**: Self-service TOTP rotation is deadlocked; abandoning enrollment destroys working MFA credentials.
- **Fix**: Do not revoke existing active TOTP or bump `credential_version` during `Save` (`enroll`); perform revocation and `credential_version` bump atomically inside `VerifyTOTP(..., confirm=true)` where `confirmMfa` reissues the SSO session via `ConfirmSession`.

### [AUTH-08] Federation Account Linking (`BeginLink` / `LinkCallback`) Always Fails Due to Wrong Callback URL
- **Files**: `apps/auth-service/internal/federation/resolved.go:58, 66-68, 85`, `apps/auth-service/internal/federation/service.go:200-230`, `apps/auth-service/internal/handler/federation_router.go:65-67`
- **Category**: Functional
- **Mechanism**: `Service.resolve` hardcodes `callbackBase` to `s.issuer + "/api/v1/federation/" + url.PathEscape(key) + "/callback"` (`resolved.go:58`, `PurposeLogin`). When `BeginLink` invokes `resolved.Begin(..., PurposeLink, ...)`, the external IdP redirects to `/callback` instead of `/api/v1/federation/:key/link/callback`, which consumes state and fails `ErrStateInvalid` (`Purpose == "link" != "login"`).
- **Impact**: Self-service external IdP account linking fails for OIDC, GitHub, CAS, WeChat, and Alipay.
- **Fix**: Construct `callbackBase` based on `Purpose` (`/link/callback` for `PurposeLink`, `/callback` for `PurposeLogin`).

### [AUTH-09] gRPC `GetSession` Reports Every Absent/Expired Session as `STATE_UNAVAILABLE`
- **Files**: `apps/auth-service/internal/grpcserver/server.go:268-275`, `apps/auth-service/internal/sso/session.go:253`, `apps/auth-service/internal/sso/versioned_store.go:42-43`
- **Category**: Functional
- **Mechanism**: `Get` returns `(nil, sso.ErrNoSession)` for absent/expired/stale sessions, but `grpcserver.Server.GetSession` checks `if err != nil` without `errors.Is(err, sso.ErrNoSession)`, returning `ErrorCode: CodeStateUnavailable` (making line 273 unreachable).
- **Impact**: Every nonexistent/expired session is misreported over gRPC as an infrastructure outage.
- **Fix**: Check `if errors.Is(err, sso.ErrNoSession)` and return `&authpb.GetSessionResponse{Active: false}, nil` before mapping remaining errors to `CodeStateUnavailable`.

### [AUTH-10] `SubjectResolver` Masks Store Outages as `401` and Allows Bearer Token to Hijack `TrustSession` Logout Scope
- **Files**: `apps/auth-service/internal/handler/requestsubject.go:144-155, 168-175`
- **Category**: Security / Functional
- **Mechanism**:
  1. Line 169 checks `if errors.Is(err, sso.ErrNoSession) || sess == nil` **before** `if err != nil`. Because `sessions.Get` returns `(nil, err)` on Redis/DB outages, every infrastructure error is converted to `401` instead of `503 STATE_UNAVAILABLE`.
  2. Lines 145-155: When both a valid SSO cookie and a valid Bearer token (even belonging to a different session/user/tenant) are sent, `trust` becomes `TrustSession` and line 153 overwrites `target.SessionID = claims.SessionID`. In `ssoLogout`, `logout.Resolve` (`logout.go:59-60`) elevates the Bearer token into a `TargetSession` revocation of `claims.SessionID` while leaving the cookie's session unrevoked.
- **Impact**: Breaks fail-closed 503 semantics across `SubjectSessionOnly` endpoints and lets Bearer tokens hijack/bypass session logout scope.
- **Fix**: Order checks as `if errors.Is(err, sso.ErrNoSession)` → `if err != nil` (`CodeStateUnavailable`) → `if sess == nil`. Never overwrite `target.SessionID` from `claims` when `session != nil` (or reject conflicting cookie + bearer subjects/tenants).

### [AUTH-11] Multi-Instance Signing Key Split-Brain & Unpersisted Key Retained in Memory on `Save` Failure
- **Files**: `apps/auth-service/internal/oidc/keys.go:283-337`, `apps/auth-service/internal/oidc/verify.go:66-68`, `apps/auth-service/internal/oidc/key_store.go:170-173`, `apps/auth-service/internal/handler/oidc_handler.go:520-533`
- **Category**: Functional / Concurrency
- **Mechanism**:
  1. `EnsureTenantKey` calls `m.GenerateKey(tenantID)` (mutating `m.rings[tenantID]` and `r.current`) **before** `m.store.Save`. If `Save` fails (e.g., replica race unique conflict or DB error), the unpersisted key remains active in memory and is permanently used for signing.
  2. `verify()` and `JWKS()` only check in-memory `m.rings` and never reload from `m.store.LoadTenant` on unknown `kid` or newly created tenants.
  3. `key_store.go:170-173` omits `""` from `ids` when `len(knownTenants) > 0`, making root `GET /oauth2/jwks` return 500.
- **Impact**: Multi-replica deployments break on new tenants or concurrent key generation; `/oauth2/jwks` returns 500.
- **Fix**: Generate and persist via `m.store.Save` **before** inserting into `m.rings`; reload via `LoadTenant` on conflict, unknown `kid`, or missing tenant in `JWKS`; ensure `""` ring initialization when root JWKS is enabled.

### [AUTH-12] `/oauth2/revoke` Fails to Revoke Default-Audience, Custom-Audience, or Refresh Tokens and Lacks Client Auth
- **Files**: `apps/auth-service/internal/handler/oidc_handler.go:475, 1054-1074`
- **Category**: Functional / Security
- **Mechanism**: `revokeToken` calls only `r.keys.VerifyToken` (enforcing `audience == iam-admin`). Access tokens with default `iam-userinfo` or custom audiences return `{"revoked": false}`; refresh tokens are never revoked (violating RFC 7009 §2.1); no client auth, client ownership check, or tenant match is performed despite discovery advertising `["none", "client_secret_basic"]`.
- **Impact**: Standard OIDC clients cannot revoke access or refresh tokens via `/oauth2/revoke`.
- **Fix**: Authenticate the calling client, support both `refresh_token` (`refreshStore.Revoke` with client/tenant ownership check) and `access_token` (verified against the client's registered audiences and matching `claims.ClientID`/`tenantID`).

### [AUTH-13] Unauthenticated Service-Account & RBAC Permission Enumeration on `client_credentials`
- **Files**: `apps/auth-service/internal/handler/oidc_handler.go:1024-1042`
- **Category**: Security
- **Mechanism**: Before `client.Authenticate("client_secret_basic", secret)` runs (inside `r.flow.ClientCredentials` at line 1042), `clientCredentials` queries the DB and RBAC permissions and returns distinguishable errors (`400 unauthorized_client` vs `400 invalid_scope` vs `401 invalid_client`).
- **Impact**: Unauthenticated attackers can enumerate all service-account `client_id`s and probe their exact RBAC permission sets scope by scope.
- **Fix**: Call `client.Authenticate("client_secret_basic", secret)` immediately after fetching `client` (returning identical `401 invalid_client` for missing/non-confidential/wrong secret) before inspecting `ServiceAccountID` or RBAC permissions.

### [AUTH-14] PolicySnapshot Reconciler Permanently Halts on Any Soft-Deleted Tenant & Misses Newly Created Tenants
- **Files**: `apps/auth-service/internal/policysnapshot/reconciler.go:55-66, 101-133`
- **Category**: Functional
- **Mechanism**: `ReconcileOnce` returns immediately on the first error. For any soft-deleted tenant, `GormVersionSource.LoadVersion` (`Pluck`) returns `(0, nil)`, triggering `EnsureLoaded` → `gorm.ErrRecordNotFound`, aborting the loop on every 5-minute tick forever. Also, `ReconcileOnce` never unions `r.snapshot.LoadedTenants()`, missing post-startup tenants if an MQ hint is dropped.
- **Impact**: Soft-deleting one tenant breaks periodic RBAC/ABAC reconciliation for all remaining tenants.
- **Fix**: Union `r.snapshot.LoadedTenants()`; distinguish missing/deleted tenants in `LoadVersion` (removing from `r.versions` and invalidating); log per-tenant errors and continue the loop.

### [AUTH-15] Open Redirect via Backslash in Federation `safeReturnURL`
- **Files**: `apps/auth-service/internal/federation/service.go:88-95`
- **Category**: Security
- **Mechanism**: `strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//")` allows `return_to=/\evil.com`, which modern browsers normalize to `https://evil.com` in `http.Redirect`.
- **Impact**: Open redirect on `/api/v1/federation/:key/login` → `/callback`.
- **Fix**: Reject `\` and control characters (`strings.ContainsAny(raw, "\\\r\n\t")`) and verify `url.Parse` yields `u.Scheme == "" && u.Host == ""` for relative paths.

### [AUTH-16] DPoP Protocol, Cryptographic Thumbprint, and Enforcement Bugs
- **Files**: `apps/auth-service/internal/handler/oidc_handler.go:872, 1087-1107`, `apps/auth-service/internal/dpop/dpop.go:85, 186-191, 217-227`, `apps/auth-service/internal/oidc/flow.go:393`, `apps/auth-service/internal/oidc/client.go:273`, `apps/auth-service/internal/handler/introspect_handler.go:162, 181`
- **Category**: Functional / Security
- **Mechanism**:
  1. `oidc_handler.go:872` verifies DPoP against hardcoded `r.issuer + "/oauth2/token"`, breaking all per-tenant `/t/:tenantID/oauth2/token` requests.
  2. `dpop.go:226` encodes P-256 `X`/`Y` without left-padding to 32 bytes (~0.78% of keys produce wrong RFC 7638 `jkt`).
  3. `dpop.go:85, 186-191` does not reject private key fields (`d`, `p`, `q`) in `jwk` header (RFC 9449 §4.3).
  4. `flow.go:393`, `client.go:273`, `introspect_handler.go:181` return `token_type: "Bearer"` instead of `"DPoP"` when `cnf.jkt` is set.
  5. `/oauth2/userinfo` (`oidc_handler.go:1089-1106`) accepts DPoP-bound tokens as plain `Bearer` without validating DPoP proof.
  6. `rfcIntrospect` (`introspect_handler.go:162`) validates DPoP `htu` against `/oauth2/introspect` instead of the resource server's request URI.
- **Fix**: Use `r.issuerFor(c) + "/oauth2/token"`; left-pad P-256 coords via `FillBytes(make([]byte, 32))`; reject private JWKs; set `TokenType: "DPoP"`; enforce DPoP proof on `/oauth2/userinfo` whenever `claims.CNFJKT != ""`.

## Medium

### [AUTH-17] Data Race on Lazy Initialization of `Router.completionModule`
- **Files**: `apps/auth-service/internal/handler/mfa.go:67-72`, `apps/auth-service/internal/handler/router.go:46, 94-103`
- **Category**: Concurrency
- **Mechanism**: `Router.completion()` lazily assigns `r.completionModule = newMFAComplete(...)` without synchronization on the first MFA request.
- **Fix**: Initialize `r.completionModule` eagerly inside `NewRouter`.

### [AUTH-18] Unbounded Redis User-Session Index Growth & N+1 Redis Queries on Login/List
- **Files**: `apps/auth-service/internal/sso/session.go:215-249, 271-295`
- **Category**: Memory Leak / Performance
- **Mechanism**: `iam:sso-user:{tenantID}:{userID}` TTL is continually extended on `Create`/`Touch`, while expired sessions are never `SREM`'d (`ListByUser` skips cleanup at line 282). Every `ListByUser` and `MaxSessions`-capped `Create` executes `SMEMBERS` + N sequential `GET`s. `oldestSessions` + `TxPipeline` also has a TOCTOU race allowing concurrent logins to exceed `MaxSessions`.
- **Fix**: Use a ZSET scored by `ExpiresAt` with `ZREMRANGEBYSCORE -inf now` + `MGET` batch lookups (or prune `redis.Nil` via `SREM`), and enforce `MaxSessions` atomically in Lua.

### [AUTH-19] Memory Bloat & Global Mutex Contention via `base64Captcha.DefaultMemStore`
- **Files**: `apps/auth-service/internal/captcha/image_generator.go:45-52`
- **Category**: Memory Leak / Performance
- **Mechanism**: `imageIssuer.issue` passes `base64Captcha.DefaultMemStore` (10,240-entry global map behind a single mutex) even though answers are stored in Redis and `DefaultMemStore` is never read.
- **Fix**: Pass a lightweight no-op `base64Captcha.Store` implementation.

### [AUTH-20] Missing Request Body Size Limits & Missing Outbound HTTP/LDAP Timeouts
- **Files**: `apps/auth-service/internal/httpsurface/surface.go:159-166`, `apps/auth-service/internal/federation/providers.go:116, 146, 224, 232-271, 331, 382-388`, `apps/auth-service/internal/federation/social_cn.go:224`
- **Category**: Performance / Security
- **Mechanism**: `httpsurface.DecodeJSON` and `LDAPProvider.Authenticate` have no `http.MaxBytesReader` limit. CAS, GitHub, and Alipay providers use untimeouted `http.DefaultClient` (and GitHub decodes unbounded responses without checking `/user/emails` status); LDAP `DialURL` ignores context cancellation; OIDC provider re-fetches discovery via `sdk.New` on every request.
- **Fix**: Enforce global `http.MaxBytesReader` (e.g., 1 MiB); inject a 10s-timeout `*http.Client` and `io.LimitReader` into all external IdP providers; use `ldap.DialWithDialer`; cache OIDC provider discovery per IdP config.

### [AUTH-21] Missing Rate Limiting on MFA Verification, LDAP Password Login, and WebAuthn Login
- **Files**: `apps/auth-service/internal/handler/router.go:135-138`, `apps/auth-service/internal/handler/mfa.go:110-129`, `apps/auth-service/internal/handler/federation_router.go:64`, `apps/auth-service/internal/handler/webauthn_router.go:83-86`, `apps/auth-service/internal/webauthn/service.go:142-153`
- **Category**: Security
- **Mechanism**: `/api/v1/auth/mfa/verify` has no rate-limit middleware and its step-up branch (`mfa.go:110-129`) has no attempt cap (unlimited 6-digit TOTP brute force). LDAP `/api/v1/federation/:key/login` and `/api/v1/webauthn/login/*` also lack rate limiting, and `BeginLogin` leaks user existence via distinct 404/403 responses.
- **Fix**: Attach `limiter.Middleware("login")` to all three routes and add per-user/session attempt throttling on step-up TOTP.

### [AUTH-22] Timing Oracle Leaks Disabled/Suspended Accounts on Password Login
- **Files**: `apps/auth-service/internal/usecase/auth_usecase.go:250-269`
- **Category**: Security
- **Mechanism**: Nonexistent users run dummy bcrypt (~200–300ms), whereas `!user.CanAuthenticate()` returns immediately (~2ms) without running bcrypt.
- **Fix**: Run `_ = passwordhash.Default().Verify(dummyPasswordHash, in.Password)` inside `if !user.CanAuthenticate()`.

### [AUTH-23] `consentDecision` Accepts Unverified `iam_sso` Cookie as Token `sid` & Maps Invalid Transaction to `500`
- **Files**: `apps/auth-service/internal/handler/consent_handler.go:37-41, 83-87`
- **Category**: Security / Functional
- **Mechanism**: Lines 83-87 pass the raw `iam_sso` cookie directly as `sessionID` into `completeAuthorization` without calling `r.sessions.Get` to verify ownership; line 39 passes `authtxn.ErrInvalidTransaction` raw to `response.Fail` (500 instead of 401); route uses `TenantNone` so `consents.Grant` runs before tenant admission/credential check.
- **Fix**: Validate the cookie via `r.sessions.Get` matching `txn.Subject.UserID`/`TenantID`; map `ErrInvalidTransaction` to `CodeUnauthorized` (401); attach tenant/request memos and run `Admit` before `consents.Grant`.

### [AUTH-24] Severe N+1 DB & 4N Redis Queries in gRPC `GetUserLockouts`
- **Files**: `apps/auth-service/internal/grpcserver/lockout_read.go:25-64`
- **Category**: Performance
- **Mechanism**: Loops over up to 200 `user_ids`, executing 1 SQL `GetByID` + up to 4 sequential Redis Lua calls per user (up to 200 SQL + 800 Redis RTTs per RPC).
- **Fix**: Batch-fetch users with `WHERE id IN ?` and pipeline Redis lockout reads (or batch in Lua).

### [AUTH-25] WebAuthn Ignores Cloned Authenticator Warning & Invalidates Caller's Session on Register/Delete
- **Files**: `apps/auth-service/internal/webauthn/service.go:196-203`, `apps/auth-service/internal/webauthn/gorm_store.go:87, 138`, `apps/auth-service/internal/handler/webauthn_router.go:142-166, 257-273`
- **Category**: Security / Functional
- **Mechanism**: `FinishLoginWithEvidence` never checks `cred.Authenticator.CloneWarning`. `Save` and `Delete` both bump `credential_version + 1`, but `registerFinish` and `deleteCredential` never reissue the caller's SSO session, immediately logging the user out.
- **Fix**: Reject/flag login when `CloneWarning` is true; reissue the SSO session after Passkey registration or deletion.

### [AUTH-26] PAR Endpoint Omits `redirect_uri` and `openid` Scope Validation
- **Files**: `apps/auth-service/internal/handler/par_handler.go:67-84`
- **Category**: Functional
- **Mechanism**: Never calls `client.AllowsRedirect(authReq.RedirectURI)`, never validates `openid` scope, and never defaults empty `Resource` to `UserinfoAudience` (violating RFC 9126 §2.1).
- **Fix**: Validate `AllowsRedirect`, `openid` scope, and default `Resource` in `par()`.

### [AUTH-27] Race Condition in `consent.Service.Grant` Causes `500` Errors and Lost Incremental Scopes
- **Files**: `apps/auth-service/internal/consent/grant.go:86-106`, `apps/auth-service/internal/consent/store.go:91-109`
- **Category**: Concurrency
- **Mechanism**: Non-transactional `Active` → `unionScopes` → `Save` with `UnixNano()` IDs; concurrent consent submissions collide on the unique active-grant index (500) or lose incremental scopes.
- **Fix**: Wrap in a DB transaction with `FOR UPDATE` row lock and generate IDs via `crypto/rand`.

### [AUTH-28] Cross-Tenant Rate-Limit Collision on `recovery_identifier`
- **Files**: `apps/auth-service/internal/accountrecovery/throttle.go:50-55`
- **Category**: Security / Functional
- **Mechanism**: Keys `ScopeIdentifier` solely by `identifier` without `tenantID`, allowing Tenant A to exhaust Tenant B's recovery quota for the same email.
- **Fix**: Key as `tenantID + ":" + identifier`.

### [AUTH-29] Backchannel Sequential Dispatch Exceeds Lease & Ignores Context Cancellation on Shutdown
- **Files**: `apps/auth-service/internal/backchannel/backchannel.go:206-235`, `apps/auth-service/internal/authapp/build.go:302-306`
- **Category**: Concurrency / Performance
- **Mechanism**: Claims up to 20 jobs with 30s lease and delivers them sequentially with 5s timeout each (`100s > 30s`), causing duplicate deliveries; uses `PostForm` without `ctx`; `build.go:303` registers `bcCancel` instead of `bcNotifier.Stop()` (and never stops `reconciler`).
- **Fix**: Use `http.NewRequestWithContext(ctx, ...)`, bound concurrency or cap batch size `<= 5`, and register `bcNotifier.Stop` + `reconciler`'s stop func in `app.closers`.

## Low

### [AUTH-30] Email Registration Username Collision Causes `500` DB Error
- **Files**: `apps/auth-service/internal/usecase/auth_usecase.go:561-577`, `packages/go/domain/entity.go:64`
- **Mechanism**: Uses `strings.Split(email, "@")[0]` as `username` without uniqueness check (`alice@a.com` + `alice@b.com` collide on `idx_users_username` → 500).
- **Fix**: Use full normalized email as `username` (or append random suffix on collision).

### [AUTH-31] `accountrecovery.SendVerification` Maps Nonexistent User to `503` Instead of `404`
- **Files**: `apps/auth-service/internal/accountrecovery/management.go:24-30`, `apps/auth-service/internal/usecase/gorm_user_store.go:29-31`
- **Mechanism**: `GormUserStore.GetByID` returns `usecase.ErrUserNotFound`, which `SendVerification` maps to `503 STATE_UNAVAILABLE` (making line 28 unreachable).
- **Fix**: Check `errors.Is(err, usecase.ErrUserNotFound)` and return `CodeNotFound`.

### [AUTH-32] Federation Adapter Edge Cases (SAML Hardcoded Localhost, Alipay Ignored Failure, Unverified GitHub Email)
- **Files**: `apps/auth-service/internal/federation/providers.go:263-268, 510-515, 547-566`, `apps/auth-service/internal/federation/social_cn.go:304-307`
- **Mechanism**: `SAMLProvider` falls back to `"http://localhost:18080"` instead of `s.issuer`; `AlipayProvider` never checks `info.IsFailure()`; `GitHubProvider` accepts primary email without checking `verified == true`.
- **Fix**: Pass `s.issuer` into SAML; check `info.IsFailure()`; require `verified == true` for GitHub emails.

### [AUTH-33] `enrollMfa` Skips `ValidateOriginal` & `Admit` on `mfa_token` Path; `failChallengeConsume` Misses Wrapped Errors
- **Files**: `apps/auth-service/internal/handler/mfa.go:195-207, 249-272`
- **Mechanism**: `mfa_token` branch skips `sessionIss.Admit` and `completion().ValidateOriginal`; line 200 uses direct type assertion `err.(*response.APIError)` instead of `errors.As`.
- **Fix**: Enforce `Admit` + `ValidateOriginal` before enrolling; switch line 200 to `errors.As`.

### [AUTH-34] Minor Hot-Path & Edge-Case Inefficiencies (`refresh_commit.go`, `dpop.go`, `introspect_handler.go`)
- **Files**: `apps/auth-service/internal/oidc/refresh_commit.go:325, 369, 382`, `apps/auth-service/internal/dpop/dpop.go:98-104, 195-200`, `apps/auth-service/internal/handler/introspect_handler.go:142-148`
- **Mechanism**: `rdb.Eval` instead of `redis.NewScript` (`EVALSHA`), plus `PX 0` 503 error if `0 < remaining < 1ms`; `dpop.Verify` parses JWT twice and has duplicate `if err != nil`; `rfcIntrospect` repeats RSA signature verification in a loop per audience.
- **Fix**: Use `redis.NewScript`, guard `remaining < time.Millisecond`, reuse parsed JWT in `dpop.Verify`, verify JWT once in `rfcIntrospect`.

### [AUTH-35] `App.Shutdown()` Nil-Pointer Dereference on Partially Built `App`
- **Files**: `apps/auth-service/internal/authapp/app.go:72-80`
- **Mechanism**: Line 77 calls `a.httpSrv.Shutdown(ctx)` without `if a.httpSrv != nil`.
- **Fix**: Guard with `if a.httpSrv != nil` (see also `INFRA-08`).

---

# Part 2: `apps/admin-apiserver` (`ADMIN`)

## Critical

### [ADMIN-01] Circuit Breaker Permanently Deadlocks in `breakerHalfOpen` on Any Non-Retryable Error or Context Cancellation
- **Files**: `apps/admin-apiserver/internal/auth/resilient.go:93-166` (wired on shared `authConn` in `cmd/admin-apiserver/main.go:93-98`)
- **Category**: Concurrency / Availability
- **Mechanism**: After `Cooldown`, `before()` transitions `breakerOpen` → `breakerHalfOpen` and lets one probe RPC through while rejecting all concurrent RPCs with `codes.Unavailable` (`"auth-service circuit breaker probing"`). In `intercept()`, `onSuccess()` only runs on `err == nil` and `onFailure()` only runs on `retryable(err)` (`Unavailable`/`ResourceExhausted`). If the single probe returns **any non-retryable error** (`DeadlineExceeded`, `Canceled`, `NotFound`, `InvalidArgument`, `FailedPrecondition`, `Internal`) or exits on `ctx.Err() != nil` / `i.sleep()`, neither callback runs.
- **Impact**: `i.state` remains permanently stuck in `breakerHalfOpen`, failing every gRPC call (`Authorize`, `ValidateToken`, `GetUserLockouts`, `RevokeUserTokens`, `ClearLockout`, `SendEmailVerification`) with 503 until process restart.
- **Fix**: Return `probing bool` from `before()` and use a `defer` in `intercept()` guaranteeing the probe settles state (`onFailure()` on transport/timeout/cancel errors, `onSuccess()` on application-level gRPC errors proving reachability). Count `codes.DeadlineExceeded` as a breaker failure.

### [ADMIN-02] `GormUserRepository.Update` Never Persists `email_verified_at` (or `phone_verified_at`)
- **Files**: `apps/admin-apiserver/internal/repository/gorm_user_repository.go:214-237`; callers: `service/user_verification.go:35-53`, `service/user_service.go:516-572`, `service/user_replace.go:80-103`
- **Category**: Functional / Security
- **Mechanism**: `GormUserRepository.Update`'s explicit `Updates(map[string]any{...})` omits `"email_verified_at"` and `"phone_verified_at"`. Additionally, `UserService.Replace` (SCIM `PUT`/`PATCH`) never clears `u.EmailVerifiedAt = nil` on email change.
- **Impact**:
  1. `POST /api/v1/users/:id/email-verification/confirm` (`MarkEmailVerified`) never persists `email_verified_at` (reloaded view returns `null`).
  2. `BindEmail`, `ClearEmail`, and SCIM email updates change `users.email` while leaving the old non-null `email_verified_at` in DB, making unverified new emails appear verified to account recovery.
- **Fix**: Add `"email_verified_at": u.EmailVerifiedAt` and `"phone_verified_at": u.PhoneVerifiedAt` to `Updates`; clear `EmailVerifiedAt`/`PhoneVerifiedAt` on email/phone changes across `Replace`, `BindPhone`, and `ClearPhone`.

### [ADMIN-03] `MemberService` and `memberRead` Pass HTTP Route Templates Instead of Semantic Permission Coordinates to `datascope.Resolver`
- **Files**: `apps/admin-apiserver/internal/handler/router.go:616,636,651,897,912,934`, `handler/user_verification.go:33`, `service/member_read.go:40-55`, `service/member_service.go:122-126`
- **Category**: Functional / Security
- **Mechanism**: `datascope.Resolver` delegates to `rbac.ScopeForPolicy`, which expects semantic permission coordinates (`"user:read"`/`"read"`, `"binding:read"`/`"read"`, `"org-user:read"`/`"read"`, `"membership-statu:update"`/`"update"`). However, these callers pass raw HTTP paths/verbs (`"/api/v1/users"`, `"/api/v1/role-bindings"`, `"get"`, `"patch"`).
- **Impact**: Least-privilege / org-scoped admins get an empty `datascope.Scope` (empty lists, 404s, missing `Roles`), while `console:admin` wildcard users with an explicit `deny` on `user:read` or `binding:read` bypass the `deny`.
- **Fix**: Resolve semantic coordinates via `admincontract` route IDs (mirroring `resolveRouteScope` in `service/delegation_service.go:70-83`).

### [ADMIN-04] Org-Scoped Admins Can Take Over, Modify, or Delete Any User in the Tenant (`DataScope` Bypass)
- **Files**: `apps/admin-apiserver/internal/service/user_service.go:147-156, 332-596, 634-639`, `service/user_verification.go:15-53`, `auth/rbac_middleware.go:128-138`
- **Category**: Security (Privilege Escalation)
- **Mechanism**: For `/api/v1/users/:id/*`, `requestOrgID(c)` reads the client-supplied `X-Org-ID` header. An admin holding user-management permissions on Org A can pass `X-Org-ID: <Org A>` targeting **any user ID in the tenant** (including Org B users or tenant-wide admins); `UserService` calls `repo.GetByID(ctx, id)` with zero `datascope` check.
- **Impact**: Full tenant takeover by any branch org administrator via password reset, email/phone rebind, suspend, logout-all, or delete.
- **Fix**: Enforce `datascope.Scope` in `UserService` (requiring `scope.TenantWide` for shared-account credential/lifecycle writes, or verifying target user membership inside the caller's scope).

### [ADMIN-05] Privilege Escalation via `GroupGrantService`, Unchecked RBAC Permission/Exclusion Mutations, and SCIM Token Minting
- **Files**: `apps/admin-apiserver/internal/service/group_grant_service.go:47-105`, `repository/group_grant_repository.go:44-111`, `service/rbac_admin_service.go:168-243`, `service/delegation_service.go:312-327`, `service/scim_token_service.go:39-78`, `handler/federation_config.go:161-182`, `scim/router.go:81-110`
- **Category**: Security (Privilege Escalation)
- **Mechanism**:
  1. `GroupGrantService.Create`/`Revoke`/`List` perform no `datascope`, no caller-capability check, and no SoD check while binding **tenant-scoped roles** to SCIM groups.
  2. `CreatePermission`, `DeletePermission`, `CreateRoleExclusion`, and `DeleteRoleExclusion` omit `s.authorizeRoleRoute(...)` (tenant-wide guard).
  3. `authorizePermissionGrant` (`delegation_service.go:323`) checks `if scope.Empty() && !scope.TenantWide`, allowing an operator holding an **org-only** permission `P` to attach `P` onto a **tenant-scoped role**.
  4. `SCIMTokenService.Create` performs no `datascope` check: `POST /api/v1/scim-tokens` is authorized only as `(scim-token, create)` in the `X-Org-ID`-selected org, yet the token it mints is a **tenant-wide provisioning credential** (`scim_tokens` has no org column; `scim.Router.authenticate` binds only tenant + optional user, and `Replace`/`DeleteWith`/`Touch`/`ClearPhone`/`ClearEmail`/`SetUsername` intentionally bypass the `accountAuthority` gate because that token is tenant-wide). An operator who holds `scim-token:create` through an **org-scoped** role can therefore mint a token and then use `/scim/v2/Users/*` to modify or delete any account in the tenant — the same outcome ADMIN-04 closed for `/api/v1/users/:id/*`.
- **Impact**: Direct escalation from org-scoped / limited admin to full tenant admin and SoD bypass; item 4 is a complete substitute path for the ADMIN-04 takeover primitive.
- **Fix**: Enforce `scope.TenantWide` + caller permission superset + SoD in `GroupGrantService`; add `authorizeRoleRoute` to permission/exclusion mutations; require `scope.TenantWide` in `authorizePermissionGrant` whenever target role is `ScopeTenant` (and guard removal of `deny` permissions). For item 4, require `scope.TenantWide` (resolved from the `createSCIMToken` route coordinate, mirroring `UserService.accountAuthority`) before minting a token: inject a `ScopeResolver` into `SCIMTokenService` and reject org-scoped callers with 403, 503 when the scope cannot be decided. Note the SCIM data plane stays RBAC-free by design — the token's authority is established at mint time, so the mint endpoint is the only place that needs the gate. Add tests for both the org-scoped 403 and the tenant-wide 201.

### [ADMIN-06] Service Account Role Bindings Broken in `CreateBinding` (500) and Invisible in `ListBindingsPage`
- **Files**: `apps/admin-apiserver/internal/repository/rbac_admin_repository.go:289-292, 354-356`, `service/rbac_admin_service.go:309-328`
- **Category**: Functional
- **Mechanism**: `CreateBinding` unconditionally locks `domain.User` with `WHERE id = b.UserID`, failing with `gorm.ErrRecordNotFound` (HTTP 500) for `svc_*` service accounts stored in `apps`. `ListBindingsPage` uses `INNER JOIN users`, hiding all `svc_*` bindings.
- **Fix**: Lock `domain.App` (`service_account_id = ?`) when `strings.HasPrefix(b.UserID, "svc_")`; switch `ListBindingsPage` to `LEFT JOIN users` (and `LEFT JOIN apps`).

## High

### [ADMIN-07] `GormMemberRepository.memberQuery` Filters on Nonexistent Column `users.account_status`
- **Files**: `apps/admin-apiserver/internal/repository/member_repository.go:62-67` (cf. `packages/go/domain/entity.go:75`)
- **Category**: Functional
- **Mechanism**: Queries `users.account_status` instead of `users.status`.
- **Impact**: Filtering `GET /api/v1/users?status=...` or `GET /api/v1/orgs/:id/users?status=...` fails with HTTP 500.
- **Fix**: Change `users.account_status` to `users.status`.

### [ADMIN-08] `AppService.Update` Regenerates `ServiceAccountID` on Every Update of a `client_credentials` App
- **Files**: `apps/admin-apiserver/internal/service/app_service.go:99-105, 452-453`
- **Category**: Functional
- **Mechanism**: Unconditionally executes `app.ServiceAccountID = serviceAccountSubject(IsServiceAccount(policy.GrantTypes))`, calling `newID("svc")` on every update.
- **Impact**: Editing any unrelated field (`name`, `scopes`, `status`) orphans all RBAC bindings for that service account.
- **Fix**: Preserve existing `app.ServiceAccountID` when `IsServiceAccount` remains true and `app.ServiceAccountID != ""`.

### [ADMIN-09] SCIM Authentication Ignores Tenant Lifecycle and Bound User Status
- **Files**: `apps/admin-apiserver/internal/scim/router.go:81-110`, `repository/scim_token_repository.go:41-56`
- **Category**: Security
- **Mechanism**: `GetByHash` queries `scim_tokens` without verifying `tenants.status = 'active' AND tenants.deleted_at IS NULL` or that bound `UserID` is active/not deleted.
- **Impact**: Suspended/deleted tenants and suspended users retain full SCIM read/write/delete access.
- **Fix**: Join active non-deleted `tenants` in `GetByHash` and verify bound `UserID` status when non-nil.

### [ADMIN-10] Arbitrary Local File Path Acceptance and SSRF in IdP Configuration (`IdPService.validateProvider`)
- **Files**: `apps/admin-apiserver/internal/service/idp_service.go:245-297` (consumed in `apps/auth-service/internal/federation/social_cn.go:238-239`)
- **Category**: Security (Path Traversal / SSRF)
- **Mechanism**: Accepts arbitrary filesystem paths in Alipay cert path fields (passed to `LoadAliPayPublicCertFromFile` in `auth-service`) and performs no scheme/host/private-IP validation on OIDC, GitHub, CAS, LDAP, WeChat, or Alipay URLs.
- **Fix**: Reject tenant-supplied filesystem paths (require inline PEM/cert content); validate all IdP URLs against `https`/`ldaps` and public-network rules (plus dial-time validation in `auth-service`).

### [ADMIN-11] Plaintext Webhook Signing Secret Written Into Outbox DB & MQ on `POST /api/v1/webhooks/:id/test`
- **Files**: `apps/admin-apiserver/internal/service/webhook_service.go:281-309`
- **Category**: Security
- **Mechanism**: Decrypts `hook.Secret` and embeds plaintext `signingSecret` into the JSON outbox payload published to `outbox_events` and MQ.
- **Fix**: Reference `webhook_id` (or pass ciphertext) and decrypt at delivery time inside the worker.

### [ADMIN-12] Missing HTTP Request Body Size Limits Across Admin, SCIM, Configwire & Self-Service Routers
- **Files**: `apps/admin-apiserver/internal/handler/router.go:297-304`, `configwire/contract.go:32-41`, `scim/errors.go:54-60`, `apppermission/router.go:131-135`
- **Category**: Security / Performance
- **Mechanism**: No `http.MaxBytesReader` anywhere (`configwire.ReadBody` calls unbounded `io.ReadAll(r)`).
- **Fix**: Add global `http.MaxBytesReader` middleware (e.g., 1–2 MiB) in `adminapp.Build` / `CombinedRouter`.

### [ADMIN-13] Severe N+1 and Full-Tenant-Table Scans in `datascope.Resolve`, SCIM List, and `RoleDelegationRepository.ForUser`
- **Files**: `apps/admin-apiserver/internal/datascope/scope.go:40-130`, `packages/go/platform/groupgrant/reader.go:48-113`, `apps/admin-apiserver/internal/scim/users.go:94-118`, `scim/groups.go:15-40, 99-119`, `scim/query.go:79-101`, `scim/filter.go:372-383`, `repository/role_delegation_repository.go:97-124`
- **Category**: Performance
- **Mechanism**:
  1. `datascope.Resolve` runs 6+ full-tenant queries on every scoped request (twice in `memberRead.scopes()`), including loading all `scim_group_members` and every active user ID in the tenant just to discard everyone except `subject`.
  2. SCIM `GET /Users` scans every user + 2 queries per user (20,050 queries for 10k users); `GET /Groups` does N+1 `GetByID` per member; `queryLister.List` projects all rows before slicing; `sortResources` recomputes `filterValues()` inside `sort.SliceStable`.
  3. `ForUser` loads all tenant delegations and executes 3 queries per delegation (including all active orgs every iteration).
- **Fix**: Filter group-grant expansion to `subject` and memoize policy view per request/version; batch-load SCIM extensions/members with `IN`, slice before projecting, pre-extract sort keys; join `role_bindings` filtered by `user_id` and load `orgs` once in `ForUser`.

### [ADMIN-14] Unbounded Background Goroutines & Idle TLS Connection Leak in Domain Verification
- **Files**: `apps/admin-apiserver/internal/appdomain/router.go:134-141`, `internal/domainverify/fetcher.go:96-132`, `cmd/admin-apiserver/main.go:155-161`
- **Category**: Memory Leak / Concurrency
- **Mechanism**: Every `/verify` spawns an untracked `go func()` with `context.WithoutCancel(ctx)` (no concurrency cap, dedup, or shutdown tracking). Singleton `http.Transport` leaves `MaxIdleConns: 0` and `IdleConnTimeout: 0`, leaking idle TLS connections to arbitrary domains forever.
- **Fix**: Bound concurrent verifications with a semaphore/worker pool tied to shutdown context; set `DisableKeepAlives: true` (or strict `MaxIdleConns`/`IdleConnTimeout`/`TLSHandshakeTimeout`) on `http.Transport`.

## Medium

### [ADMIN-15] SCIM `PATCH /scim/v2/Groups/:id` Lowercases Member IDs Inside Bracket Filters
- **Files**: `apps/admin-apiserver/internal/scim/groups.go:257, 292-305, 342-350`
- **Category**: Functional / Security
- **Mechanism**: Lowercases `op.Path` before extracting `members[value eq "..."]`, breaking removals/replacements for any member ID containing uppercase letters.
- **Fix**: Extract filter value from original-case `op.Path` using case-insensitive `value eq` matching.

### [ADMIN-16] `OrgService.Move` Omits Subtree Depth Check, Destination Parent Authorization & `LIKE` Wildcard Escaping
- **Files**: `apps/admin-apiserver/internal/service/org_service.go:114-159`, `repository/gorm_org_repository.go:91-95, 114-116, 176`
- **Category**: Functional / Security
- **Mechanism**: Only checks moved root depth against `MaxOrgDepth` (ignoring subtree height); only authorizes source org (not `newParentID` / root); `LIKE path + "/%"` does not escape `_` (present in all `org_*` IDs).
- **Fix**: Check `Depth(newPath) + subtreeHeight <= MaxOrgDepth`; authorize `newParentID` (or `TenantWide` for root); escape `\`, `%`, `_` with `ESCAPE '\'`.

### [ADMIN-17] SSRF Gaps in `domainverify.HTTPFetcher` and `WebhookService` URL Validation
- **Files**: `apps/admin-apiserver/internal/domainverify/fetcher.go:73-79`, `service/webhook_service.go:58-75`
- **Category**: Security
- **Mechanism**: `domainverify.publicIP` misses CGNAT `100.64.0.0/10`, `0.0.0.0/8`, `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, NAT64 `64:ff9b::/96`. `validateWebhookURL` also misses `0.0.0.0`/`::`, multicast, CGNAT, and DNS resolution.
- **Fix**: Use `netip.Addr` with a complete non-global-unicast CIDR deny list in both places (and dial-time checks in `CORE-06`).

### [ADMIN-18] App Existence Oracle Before Authorization in `apppermission` & `appdomain`
- **Files**: `apps/admin-apiserver/internal/apppermission/router.go:98-129`, `appdomain/router.go:88-115`
- **Category**: Security
- **Mechanism**: Queries `apps.GetByID` (returning 404) before checking `auth.Authorize` (`app:update`), and maps `STATE_UNAVAILABLE` to 403 instead of 503.
- **Fix**: Authorize non-service callers before `GetByID`; map `STATE_UNAVAILABLE` to 503.

### [ADMIN-19] Non-Transactional / TOCTOU Races Across SCIM, AppPermissions, Branding, Webhooks & Org Delete
- **Files**: `scim/users.go:144-185, 522-538`, `scim/groups.go:376-390`, `service/app_permission_service.go:93-139`, `service/branding_service.go:93-124`, `service/app_branding_service.go:188-226`, `service/webhook_service.go:227-240`, `service/org_service.go:162-189`
- **Category**: Concurrency / Functional
- **Mechanism**: Separate transactions/calls between read-check and write (SCIM `createUser` + `userExts.Save`; `AppPermissionService.Apply` version/diff race; `Branding`/`AppBranding.Publish` version race; `WebhookService.Update` + `UpdateSecret`; `OrgService.Delete` child/user counts outside TX; SCIM `delete*` `If-Match` TOCTOU).
- **Fix**: Move read-check-write inside single transactions with `FOR UPDATE` or `WHERE version = ?` CAS.

### [ADMIN-20] `GormRBACRepository.DeleteRole` Leaves Dangling References
- **Files**: `apps/admin-apiserver/internal/repository/rbac_admin_repository.go:159-179`
- **Category**: Functional
- **Mechanism**: Does not revoke `group_role_bindings` / `role_delegations`, delete `role_exclusions`, or reject/clear child `roles.parent_id` (causing 500 when later updating child roles).
- **Fix**: Clean up or reject all four reference types inside `DeleteRole`'s transaction.

### [ADMIN-21] Unmapped `ErrNotFound` / `gorm.ErrRecordNotFound` Returned as HTTP 500 & Ignored DB Errors in `BindPhone`/`BindEmail`
- **Files**: `service/app_service.go:412,484,496`, `service/rbac_admin_service.go:121,155,209,242,317,329,338,347,361`, `service/delegation_service.go:121,128,154`, `service/abac_service.go:82,104,125`, `service/idp_service.go:207`, `service/tenant_service.go:191`, `service/app_domain_service.go:151`, `service/user_service.go:507,529`
- **Category**: Functional
- **Mechanism**: Raw repository errors become HTTP 500 via `response.Fail`; `BindPhone`/`BindEmail` discard `ExistsByPhone`/`ExistsByEmail` errors.
- **Fix**: Map `ErrNotFound`/`gorm.ErrRecordNotFound` to `CodeNotFound` (404) and handle `ExistsBy*` errors.

### [ADMIN-22] `AppService.Create` Returns `503` Instead of `400` on Custom `resource_audiences`
- **Files**: `apps/admin-apiserver/internal/service/app_service.go:153-156, 277, 299`
- **Category**: Functional
- **Mechanism**: Passes `context.Background()` and `appID=""` into `validateAppResourceAudiences`, causing `db.QueryTenant` → `ErrTenantContextMissing` → 503.
- **Fix**: Reject non-builtin audiences in `Create` with `400 VALIDATION_ERROR`.

### [ADMIN-23] Unbounded `SELECT` Queries & Memory-Heavy Analytics Query
- **Files**: `repository/analytics_repository.go:91-95`, `gorm_app_repository.go:97-107`, `webhook_repository.go:78-88`, `idp_repository.go:88-103`, `scim_token_repository.go:58-66`, `group_grant_repository.go:113-127`, `rbac_admin_repository.go:452-462`, `service/rbac_admin_reads.go:27,82`
- **Category**: Performance
- **Mechanism**: `Overview` uses `Pluck("user_id", &passkeyUsers)` into Go memory just to compute `len(...)` instead of `COUNT(DISTINCT user_id)`; list endpoints and org-scoped `ListRoles`/`ListBindingsPage` (`limit = -1`) lack SQL `LIMIT` caps.
- **Fix**: Use `COUNT(DISTINCT user_id)`, add pagination/caps, and push org-scope filtering into SQL.

### [ADMIN-24] CSV Formula Injection in `GET /api/v1/audit-logs/export`
- **Files**: `apps/admin-apiserver/internal/repository/audit_repository.go:113-130`
- **Category**: Security
- **Mechanism**: `csvCell` does not neutralize leading `=`, `+`, `-`, `@`, `\t`, `\r` in attacker-controlled fields (`UserAgent`, `Target`).
- **Fix**: Prefix leading formula characters with `'` before CSV quoting.

### [ADMIN-25] Unbounded Recursion in SCIM Filter Parser & `ApplyMemberChanges` Cycle-Check Order/Performance
- **Files**: `apps/admin-apiserver/internal/scim/filter.go:80-205`, `repository/scim_repository.go:307-341`, `repository/scim_group_graph.go:13-63`
- **Category**: Performance / Functional
- **Mechanism**: No max length or nesting depth in SCIM filter parser; `ApplyMemberChanges` runs `validateNoCycle` before applying removals/replacements (false cycle rejections) while running an N+1 scan of all groups/members inside the write transaction.
- **Fix**: Cap filter length (4 KiB) and recursion depth (32); apply removals/replacements before cycle check using a single `WHERE member_type = 'Group'` query.

## Low

### [ADMIN-26] Missing Per-Call gRPC Timeouts in `GRPCClearer.Clear` and `GRPCSink.RevokeUser`
- **Files**: `apps/admin-apiserver/internal/lockout/grpc.go:25-39`, `internal/credentialrevocation/grpc_sink.go:34-48`
- **Fix**: Wrap `ctx` with a 5s `context.WithTimeout`.

### [ADMIN-27] `SCIMToken.TokenHash` Exposed in JSON & Synchronous `Touch` Write on Every SCIM Request
- **Files**: `packages/go/domain/entity.go:306`, `apps/admin-apiserver/internal/handler/federation_config.go:195`, `scim/router.go:107`
- **Fix**: Change `TokenHash` tag to `json:"-"` and throttle `Touch` updates (e.g., only if older than 1–5 min).

### [ADMIN-28] `AuditService` Silently Ignores Malformed `AUDIT_CHECKPOINT_KEY`; `audit_handler` Ignores Malformed Query Params
- **Files**: `apps/admin-apiserver/internal/service/audit_service.go:39-46`, `handler/audit_handler.go:13-36`
- **Fix**: Validate `AUDIT_CHECKPOINT_KEY` in `cmd/admin-apiserver/config.go`; return 400 on invalid `from`/`to`/`limit`/`cursor`.

### [ADMIN-29] `likePattern` Missing `ESCAPE '\'` in GORM `LIKE` Clauses
- **Files**: `repository/member_repository.go:70`, `gorm_org_repository.go:79`, `rbac_admin_repository.go:119,223,365`, `abac_repository.go:83,97`
- **Fix**: Append `ESCAPE '\'` to match `audit_repository.go:49`.

### [ADMIN-30] Unchecked `gdb.DB()` Error in `platform-bootstrap` & `If-None-Match` on SCIM `PUT`/`PATCH` Responses
- **Files**: `apps/admin-apiserver/cmd/platform-bootstrap/main.go:56-57`, `scim/users.go:329,379`, `scim/groups.go:233,339`
- **Fix**: Check `gdb.DB()` error; render `PUT`/`PATCH` responses directly without calling `getUser`/`getGroup` (`checkIfNoneMatch`).

---

# Part 3: `apps/worker`, `packages/go/*`, `packages/cli` (`CORE`)

## Critical

### [CORE-01] RabbitMQ Publisher Confirms & Unroutable Detection Are Dead Code (and `publishConfirmed` Would Leak/Deadlock)
- **Files**: `packages/go/platform/mq/rabbitmq.go:41-45, 121-125, 188-229`
- **Category**: Functional / Concurrency / Memory Leak
- **Mechanism**:
  1. `confirmChannel` declares 2-arg `NotifyPublish(confirm, noWait)` / `NotifyReturn(r, noWait)`, while `amqp091-go` `*amqp.Channel` has 1-arg methods. The type assertion at line 121 **always fails** in production, silently disabling confirms and `mandatory=true`.
  2. `publishConfirmed` registers brand-new `NotifyPublish`/`NotifyReturn` channels on every `Publish`, which permanently accumulate in `amqp091-go` and deadlock its dispatcher once unread.
  3. One `*amqp.Channel` is shared concurrently across `Publish` and multiple `Subscribe` goroutines without synchronization.
- **Fix**: Match `amqp091-go`'s 1-arg signatures (or use `PublishWithDeferredConfirmWithContext`), separate publisher and consumer channels, synchronize publishing, and register `NotifyPublish`/`NotifyReturn` once per channel lifecycle.

### [CORE-02] Aliyun SMS Omits Mandatory `AccessKeyId` and Sends Invalid `SignatureVersion: "1.1"`
- **Files**: `packages/go/platform/sms/aliyun.go:44, 83-96`
- **Category**: Functional
- **Mechanism**: Never sets `params["AccessKeyId"] = s.cfg.AccessKeyID` and sets `SignatureVersion = "1.1"` instead of `"1.0"` (also sends phone/OTP in GET URL query string).
- **Fix**: Set `AccessKeyId`, change `SignatureVersion` to `"1.0"`, and switch to signed `POST` form body.

### [CORE-03] GDPR `GormStore.Export` Queries Nonexistent Table & Nonexistent Column
- **Files**: `packages/go/platform/gdpr/store.go:63-66` (cf. `gdpr/service.go:79-83`, `domain/scim.go:39-47`)
- **Category**: Functional
- **Mechanism**: `GroupMembershipView` has no `TableName()` (targets nonexistent `group_membership_views`) and filters on `user_id` instead of `scim_group_members.member_id`.
- **Fix**: Query `q.Table("scim_group_members").Select("group_id, member_type, created_at").Where("member_id = ? AND member_type = ?", userID, "User")`.

### [CORE-04] HIBP Password Leak Checker Calls Wrong Path (`/v3/range/`) and Treats 404 as "Not Leaked"
- **Files**: `packages/go/platform/passwordleak/passwordleak.go:31, 129, 143-144, 155`
- **Category**: Security / Functional
- **Mechanism**: `api.pwnedpasswords.com` uses `/range/{5-hex}`, not `/v3/range/{5-hex}`. Every remote request returns 404, which lines 143-144 return as `false, nil`. Line 155 also drains `resp.Body` without `io.LimitReader`.
- **Fix**: Change path to `"/range/" + full[:5]`, treat 404 as `ErrUnavailable`, and bound line 155 with `io.LimitReader`.

### [CORE-05] CORS Middleware Reflects Arbitrary `Origin` With `Access-Control-Allow-Credentials: true` on `*`
- **Files**: `packages/go/platform/httpmiddleware/cors.go:12, 33-41, 51-58` (wired in `authapp/build.go:362`, `adminapp/build.go:155`)
- **Category**: Security
- **Mechanism**: When `AllowedOrigins` contains `"*"`, lines 37-39 echo the request `Origin` together with `Access-Control-Allow-Credentials: true`, letting any malicious site make credentialed cross-origin calls. Also overwrites `Vary` instead of `Add("Vary", "Origin")`.
- **Fix**: On wildcard match, set `Access-Control-Allow-Origin: *` and omit `Access-Control-Allow-Credentials` (or reject `*` on credentialed services); unconditionally call `w.Header().Add("Vary", "Origin")` when CORS is enabled.

### [CORE-06] Webhook Delivery Vulnerable to SSRF and Indefinite Worker Hang
- **Files**: `apps/worker/cmd/worker/main.go:97`, `apps/worker/internal/consumer/webhook.go:96-99, 146-172`
- **Category**: Security / Performance
- **Mechanism**: `main.go:97` passes `nil` → `http.DefaultClient` (no timeout, follows 10 redirects, no dial-time IP validation), and line 167 drains `resp.Body` with unbounded `io.Copy(io.Discard, resp.Body)`.
- **Fix**: Construct a dedicated `*http.Client` with 10s `Timeout`, custom `DialContext`/`Control` rejecting private/loopback/link-local/CGNAT/reserved IPs, disabled/validated redirects, and `io.LimitReader(resp.Body, 64<<10)`.

## High

### [CORE-07] `rbac.Enforcer` Serializes All Concurrent Checks Per Tenant Across DB I/O & Leaks Memory Unboundedly
- **Files**: `packages/go/rbac/enforcer.go:171, 182-183, 286-344, 364-414, 437-441`
- **Category**: Performance / Concurrency / Memory Leak
- **Mechanism**:
  1. `getSnapshot` holds per-tenant exclusive `loadLock` across `authority.LoadVersion` (DB RTT) even on cache hits, capping tenant throughput to `1 / DB_RTT`.
  2. `enforcerForSnapshot` copies and caches a full `*casbin.Enforcer` in `snap.enforcers[orgID]` for **any** arbitrary `orgID` string without validating existence or bounding map size.
  3. `e.loadLocks` and `e.snapshots` are never pruned/evicted.
- **Fix**: Run fast-path `LoadVersion` + `RLock` cache hit outside `loadLock` (use `singleflight` on miss); normalize unknown `orgID`s to `""`; add bounded LRU/TTL eviction.

### [CORE-08] `rbac.Enforcer.PermissionsForSubject` Ignores `deny` Policies and SoD Exclusions
- **Files**: `packages/go/rbac/enforcer.go:500-533` (caller: `apps/auth-service/internal/policysnapshot/snapshot.go:116`)
- **Category**: Security / Functional
- **Mechanism**: Skips all non-allow policies without subtracting matching `deny` rules and never checks `sodDenied`.
- **Fix**: Return empty on `sodDenied`; subtract all matching `deny` policies from the returned permission set.

### [CORE-09] `rbac.ScopeForPolicy` Ignores SoD Exclusions and Applies Org-Scoped `deny` Globally
- **Files**: `packages/go/rbac/policy_scope.go:87-166`
- **Category**: Security / Functional
- **Mechanism**: Never checks `view.Exclusions`, and unions roles across all orgs so a `deny` role bound only to Org B wipes out legitimate access in Org A.
- **Fix**: Evaluate effective roles, `deny` rules, and `view.Exclusions` per scope (tenant-wide vs each org/subtree) matching `Enforcer.CheckInOrg`.

### [CORE-10] UoW `Policy: true` Mutations (`uow.Change`) Are Never Written to `audit_logs`
- **Files**: `packages/go/platform/uow/uow.go:189-230`, `apps/worker/internal/consumer/dispatcher.go:31, 40-114`
- **Category**: Functional / Security
- **Mechanism**: When `policy == true` (37+ callers including superadmin grants/revokes, RBAC/ABAC/membership changes), `uow.Execute` overwrites `topic = "policy"` and writes only a `policy.changed` outbox row. Worker only consumes `{"audit", "notification", "webhook"}`.
- **Fix**: When `policy == true`, write **both** the `"policy"` hint (`EventPolicyChanged`) and an `"audit"` row (`EventDomainChanged`, distinct ID) in the same transaction.

### [CORE-11] `Dispatcher.deliver` Mutates `event.ID` Before `DeliveryStore.Plan`, Triggering `ErrReceiptConflict` and Dropping Webhooks
- **Files**: `apps/worker/internal/consumer/dispatcher.go:41-79, 209-220`, `consumer/audit.go:54-67`, `consumer/delivery.go:47-57`
- **Category**: Functional
- **Mechanism**: For ID-less audited events, `SaveAudit` stores receipt with `EventFingerprint(event)` (`ID: ""`), then `deliver` sets `event.ID = eventID` before `Deliveries.Plan`, causing `Plan` → `ClaimEvent` to compute a different fingerprint, mark the receipt `"conflict"`, and drop all webhooks.
- **Fix**: Do not mutate `event.ID` prior to `Deliveries.Plan` (or keep fingerprinting invariant to auto-assigned IDs).

### [CORE-12] Worker `DeliveryStore` Turns Deactivated/Updated Webhooks Into Permanent Poison Pills (No Attempt Cap)
- **Files**: `apps/worker/internal/consumer/dispatcher.go:160-179, 221-256`, `consumer/delivery.go:75-113`, `consumer/webhook.go:65-68`
- **Category**: Functional / Reliability
- **Mechanism**: `DeliverOnce` ignores `cfg.WebhookAttempts` and `DeliveryStore` enforces no max attempts; when a subscription is disabled, deleted, fails secret decrypt, or changes URL while pending, `Plan` returns the orphan record and `dispatcher.go:232` aborts the whole batch without marking it terminal. Also `delivery.go:75` omits `tenant_id = ?`.
- **Fix**: Add `tenant_id = ?` in `delivery.go:75`, enforce `MaxAttempts`, and mark orphaned targets as terminal (`cancelled`/`abandoned`) so sibling webhooks proceed.

### [CORE-13] MQ Message Loss on RabbitMQ DLQ Failure and Kafka Offset Advancement After DLQ Failure
- **Files**: `packages/go/platform/mq/rabbitmq.go:318-336, 362-385`, `packages/go/platform/mq/kafka.go:157-170`
- **Category**: Functional / Reliability
- **Mechanism**: RabbitMQ discards `toDeadLetter` error and unconditionally `Ack`s (also lacks `Qos` prefetch and reconnect). Kafka ignores invalid-envelope DLQ errors and `continue`s on handler DLQ errors, letting the next successful message commit past the failed offset.
- **Fix**: Propagate DLQ errors in RabbitMQ (only `Ack` on success; set `Qos`; reconnect on channel close); retry DLQ writes with backoff in Kafka before advancing `FetchMessage`.

### [CORE-14] Unbounded Memory Leaks (& Plaintext Secret/OTP Retention) in `NoopMailer`, `NoopSender`, `Notifier`, `Auditor`, and `memoryL1`
- **Files**: `packages/go/platform/mail/mailer.go:76-86` (wired `worker/main.go:47`), `packages/go/platform/sms/noop.go:9-22` (wired `worker/main.go:61`), `packages/go/notify/notifier.go:32, 45-47, 85-87`, `packages/go/notify/audit.go:30, 63-68, 74-109`, `packages/go/platform/cache/cache.go:88-121`
- **Category**: Memory Leak / Security / Concurrency
- **Mechanism**: Production fallback `NoopMailer`/`NoopSender` append all emails/OTPs to unbounded slices forever; `Notifier.sendDirect` appends to unbounded `n.sent` (and `SetSMSSender` is unsynchronized); `Auditor.buf` appends forever with zero production callers of `Flush()`; `memoryL1` has no size cap/sweeper and `Get` has a TOCTOU race deleting newly written keys.
- **Fix**: Separate test recorders from non-retaining production no-op implementations; remove/opt-in `n.sent` and lock `SetSMSSender`; remove/cap `Auditor.buf`; bound `memoryL1` with LRU/eviction and re-check `expiresAt` under write lock.

### [CORE-15] ABAC Authorization Bypasses via Missing `${attr}` Defaulting to `""` & Float64 Coercion of Numeric Strings
- **Files**: `packages/go/rbac/abac.go:247-257, 336-346, 369-388`
- **Category**: Security / Functional
- **Mechanism**: `resolveValue` converts missing `${path}` to `""` (making `"" == ""` evaluate `true` on missing resource attributes); `valuesEqual` parses arbitrary strings via `strconv.ParseFloat`, equating distinct >$2^{53}$ numeric string IDs and `"00123"` vs `"123"`.
- **Fix**: Make `resolveValue` return `(any, bool)` and fail closed when missing; compare two strings strictly as strings without float64 coercion.

### [CORE-16] `oidcpolicy.ValidRedirect` Allows Loopback HTTP for Server-to-Server `BackChannel` Logout URIs
- **Files**: `packages/go/domain/oidcpolicy/policy.go:27-41`
- **Category**: Security
- **Mechanism**: Applies the browser loopback HTTP exception to `BackChannel` (server-side HTTP POST from `auth-service`), enabling localhost SSRF; `u.Fragment == ""` also allows trailing empty `#`.
- **Fix**: Require `https` and disallow loopback/private/link-local hosts for `BackChannel`; reject any URI containing `"#"`.

### [CORE-17] `terms.GormStore.Active` Returns All Historical Versions Per Kind
- **Files**: `packages/go/platform/terms/store.go:30-44`, `terms/service.go:54-96, 128-148`
- **Category**: Functional
- **Mechanism**: Returns every version with `effective_at <= now` without selecting only the latest effective version per `kind`, forcing users to accept superseded versions after v2 is published.
- **Fix**: Return only the latest effective version per `kind` (`ORDER BY effective_at DESC, created_at DESC`).

### [CORE-18] `sdk.Client.verifiedIDToken` Creates a Fresh `RemoteKeySet` on Every Call, Disabling JWKS Caching
- **Files**: `packages/go/sdk/client.go:290-300`
- **Category**: Performance
- **Mechanism**: Instantiates `rp.NewRemoteKeySet(...)` on every `Exchange`/`Refresh`/`VerifyIDToken`.
- **Fix**: Initialize and reuse a single `RemoteKeySet` on `sdk.Client` in `sdk.New`.

## Medium

### [CORE-19] Worker Graceful Shutdown Does Not Drain MQ Consumers, Outbox Relay, or GDPR Purger Before Closing DB/MQ
- **Files**: `apps/worker/cmd/worker/main.go:43-44, 106, 115-140, 157-181`, `mq/kafka.go:138, 209-232`, `mq/rabbitmq.go:254, 402-423`
- **Category**: Concurrency / Reliability
- **Mechanism**: Untracked goroutines for `relay.Run`, `purger.Run`, and MQ consumers; `main` runs `chain.ExportAll` (5s timeout, full-history scan) and closes `queue`/`sqlDB` while goroutines are still active; `os.Exit(1)` skips defers.
- **Fix**: Track all worker goroutines with `sync.WaitGroup`, drain consumers/relay/purger before `ExportAll`, and close `sqlDB` last.

### [CORE-20] `auditchain.Verify` / `ExportCheckpoint` Lack Repeatable-Read Isolation / Locking & Omit IP/UA From Hash
- **Files**: `packages/go/platform/auditchain/chain.go:114-145, 169-184, 218-271`, `auditchain/audit.go:126-136`
- **Category**: Concurrency / Security
- **Mechanism**: Runs under READ COMMITTED without `FOR UPDATE`/`FOR SHARE`, causing false chain mismatches under concurrent writes (`ExportCheckpoint` also reads `head` before scanning); `hashNode` excludes `IP`/`UserAgent` and joins with unescaped `"|"`.
- **Fix**: Use `LevelRepeatableRead` (or lock head row and return verified head from `verifyChainInTx`); use structured/length-prefixed hashing for new chain versions.

### [CORE-21] `passwordhash` Unsafe Integer Casts in `FromEnv` & Missing Upper Bounds in `parseArgon2Hash`
- **Files**: `packages/go/platform/passwordhash/hash.go:102-117, 168-180, 359-388`
- **Category**: Security / Functional
- **Mechanism**: Negative `int` env vars wrap to huge `uint32`; `threads=256` truncates `uint8(256)` to `0` (silent fallback); `parseArgon2Hash` has no upper bounds on `m`/`t`/`p` (OOM/CPU DoS on crafted hash).
- **Fix**: Validate signed ranges before casting in `FromEnv` and enforce upper bounds in `parseArgon2Hash`.

### [CORE-22] `SecureCookiePolicy.Secure` Breaks on IPv4-Mapped IPv6 `RemoteAddr` & Trusts First `X-Forwarded-Proto`
- **Files**: `packages/go/platform/httpmiddleware/transport.go:127-145`
- **Category**: Security / Functional
- **Mechanism**: Dual-stack `[::ffff:10.0.0.1]` fails IPv4 CIDR `Contains` without `ip.Unmap()`; `r.Header.Get("X-Forwarded-Proto")` reads the first (client-spoofable) header line instead of the last entry in `Values(...)`.
- **Fix**: Call `ip = ip.Unmap()` and inspect the last non-empty value in `r.Header.Values("X-Forwarded-Proto")`.

### [CORE-23] `packages/go/sdk` Protocol, TLS, Middleware & HTTP Body Bugs
- **Files**: `packages/go/sdk/introspect.go:116-120`, `sdk/authorizer.go:186-195, 204-215`, `sdk/middleware.go:41-92, 97-112`, `sdk/client.go:90-100, 136-143, 227-235, 273-281`
- **Category**: Functional / Performance
- **Mechanism**: `introspect.go` omits `url.QueryEscape` in BasicAuth (mismatching `auth-service`); `authorizer.go` assigns empty non-nil `x509.NewCertPool()` when `CACertFile == ""` (rejecting all TLS certs); `Require` panics on `decider == nil` and omits DPoP forwarding; `PatternResource` fails on host-qualified Go 1.22 patterns; `client.go` decodes unbounded bodies and leaves error bodies undrained.
- **Fix**: Apply `url.QueryEscape`; keep `RootCAs: nil` when `CACertFile == ""`; guard `decider == nil`; parse host-qualified paths; add `io.LimitReader` and body draining.

### [CORE-24] `cache.Layered.Get` Hardcodes 30s L1 TTL & `Layered.Set` Populates L1 Before Redis
- **Files**: `packages/go/platform/cache/cache.go:32-51`
- **Category**: Functional / Consistency
- **Fix**: Cap L1 backfill TTL by Redis `PTTL`; write Redis before updating L1.

### [CORE-25] `groupgrant` Does Not Filter Soft-Deleted Nested Sub-Groups & Has Order-Dependent Diamond DAG Depth Checks
- **Files**: `packages/go/platform/groupgrant/reader.go:73, 91-95`, `groupgrant/expand.go:88-128`
- **Category**: Security / Functional
- **Fix**: Join `scim_groups` (`deleted_at IS NULL`) for nested group members; switch `Expander.Expand` to deterministic BFS.

### [CORE-26] `gdpr.redactIP` Leaves Compressed IPv6 Unredacted & `GormStore.Purge` Lacks `FOR UPDATE` Locking
- **Files**: `packages/go/platform/gdpr/service.go:211-224`, `gdpr/store.go:217-224`
- **Category**: Security / Concurrency
- **Fix**: Mask IPv6 with `/64` (`ip.Mask(net.CIDRMask(64, 128))`); lock `DeletionRequest` `FOR UPDATE` (`SKIP LOCKED`) in `Purge`.

### [CORE-27] `rbac` ABAC Re-Marshals Conditions Per Check, Casbin Action Is Case-Sensitive & `contains`/`in` Reject `[]string`
- **Files**: `packages/go/rbac/enforcer.go:34, 241`, `rbac/abac.go:55-72, 165-177, 298-327`
- **Category**: Performance / Functional
- **Fix**: Pre-decode/validate ABAC condition trees at snapshot load; normalize `action` lowercase in `CheckInOrg`; support `[]string` in `compare`/`isEmpty`.

## Low

### [CORE-28] `secret.Encrypt` Mishandles Inputs Starting With `"enc:v1:"` & Fails Open Without Key
- **Files**: `packages/go/platform/secret/secret.go:39-42, 82-88` (see also `INFRA-01`)
- **Fix**: Fail closed when encryption is required; separate `Encrypt` from idempotent `EncryptIfNeeded`.

### [CORE-29] `federation.BindingStore.scoped` Bypasses `db.BindTenant` & `Resolve` Checks Email Outside TX
- **Files**: `packages/go/platform/federation/binding.go:262-264, 298-342, 382-386`
- **Fix**: Use `db.BindTenant`, move email check inside `Within`, explicitly set `CredentialVersion: 1`.

### [CORE-30] `db.Open` Leaves `sql.DB` Pool Parameters at Go Defaults (Unlimited Open, Only 2 Idle)
- **Files**: `packages/go/platform/db/store.go:53-64` (affects `auth-service`, `admin-apiserver`, `worker`)
- **Category**: Performance / Reliability
- **Fix**: Configure env-overridable defaults (`SetMaxOpenConns`, `SetMaxIdleConns`, `SetConnMaxLifetime`, `SetConnMaxIdleTime`) inside `db.Open`.

### [CORE-31] CLI Issues in `iamctl` & `migcontract`
- **Files**: `packages/cli/cmd/iamctl/commands.go:35,43,51,81,99,120,129,147,155`, `packages/cli/cmd/migcontract/main.go:96-102`
- **Mechanism**: `iamctl` omits `url.PathEscape` on IDs and accepts `--password` CLI flag; `migcontract plan --applied` fails on blank lines.
- **Fix**: Use `url.PathEscape`, support `--password-stdin`/env/prompt, skip blank lines in `migcontract`.

---

# Part 4: Frontend Apps & TypeScript SDKs (`FE`)

## Critical

### [FE-01] Validation & MFA Verification Errors Are Silently Dropped (`state.error` Is Never Set)
- **Files**: `packages/sdk-react/src/auth-transaction.ts:171, 173-179, 232-238, 255-258, 261-267, 273-279` (consumed across `apps/pages-web/src/pages/{Login,Mfa,Register,ForgotPassword,ResetPassword,VerifyEmail,Passkey}.tsx`)
- **Category**: Functional
- **Mechanism**: `submit()` resets `state.error = null` (line 171) and returns `failed(...)` without assigning `state.error` on `validate(intent)` failures, missing MFA challenge, or `!result.ok` in `verifyMfa`. Every page in `pages-web` renders errors exclusively from `state.error`.
- **Impact**: Submitting invalid forms or wrong MFA codes shows **no error message** in UI.
- **Fix**: Assign `state.error = error` inside `failed(error)` (or before returning in every failure branch).

### [FE-02] `useConsolePage` Freezes a Stale `load` Closure, Breaking Role Members and Role Metadata
- **Files**: `apps/console-web/src/store.tsx:194-205`, `apps/console-web/src/pages/roles-page.tsx:32-36, 61-64`
- **Category**: Functional
- **Mechanism**: `useConsolePage` keys `useMemo` solely on `query` (`q|roleId|status|offset|limit`) and excludes `load`. `memberPage` closes over `selected?.id`, `data.users`, and `data.orgs` without passing `roleId` in `query`; `rolePage` closes over `data.permissions` and `roleBindings`.
- **Impact**: Clicking between roles never reloads `memberPage` (stays pinned to `roleId: ""` with raw UUIDs); `rolePage` maps against initial empty arrays.
- **Fix**: Pass `roleId: selected?.id || ""` in `memberPage`'s `query`, read latest `load` via `useRef` inside `useConsolePage`, and re-project or include dependency keys when reference data arrives.

### [FE-03] XSS via Unescaped `innerHTML` in `demo-rp`
- **Files**: `apps/demo-rp/src/main.ts:44-60, 73-87`
- **Category**: Security
- **Mechanism**: `renderError` and `renderSignedIn` interpolate `message` (`error_description`), `subject` (`sub`/`email`), `tenantID`, and `clientID` directly into `root.innerHTML`.
- **Impact**: Arbitrary JS execution in `demo-rp` origin, exfiltrating `demo_rp_access_token` from `sessionStorage`.
- **Fix**: Build DOM nodes using `textContent` or strictly HTML-escape all interpolated values.

### [FE-04] `console-web`'s `tokenStore()` Drops `refreshRequestID`, Breaking Idempotent Refresh Recovery
- **Files**: `apps/console-web/src/oidc.ts:188-211, 285-290` vs `packages/sdk-js/src/session.ts:107-113, 123-124`
- **Category**: Functional / Concurrency
- **Mechanism**: `TokenSession.doRefresh()` writes `refreshRequestID` to `this.store` before calling `/oauth2/token` to reuse the same `request_id` on lost-response retry. `console-web`'s `tokenStore()` ignores `refreshRequestID` in `read()` and `write()`.
- **Impact**: Any network hiccup after server-side refresh commit triggers a retry with a new `request_id` on the already-consumed refresh token → replay detection revokes the token family and logs the admin out.
- **Fix**: Persist `snapshot.refreshRequestID` under a dedicated storage key in `tokenStore().write()`, restore in `read()`, and clear in `clearLocalSession()`.

## High

### [FE-05] `useAuth().submit` Never Re-Renders While `state.busy` Is `true` & Lacks Re-Entrancy Guard
- **Files**: `packages/sdk-react/src/react.tsx:63-67`, `packages/sdk-react/src/auth-transaction.ts:169-171, 336-338`
- **Category**: Functional / Concurrency
- **Mechanism**: `bump()` runs only after `await tx.submit(intent)` resolves (when `finally` has already set `busy = false`), and `submit()` does not guard against re-entry when `state.busy === true`.
- **Fix**: Notify React synchronously when `state.busy` changes (`useSyncExternalStore` / listener) and ignore/reject re-entrant calls while busy.

### [FE-06] Creating a `confidential` OIDC App in `console-web` Always Fails Server Validation
- **Files**: `apps/console-web/src/pages/apps-page.tsx:100-104`, `apps/console-web/src/http-write-port.ts:144-145`
- **Category**: Functional
- **Mechanism**: `http-write-port.ts:145` defaults `tokenEndpointAuthMethod` to `"none"` even when `clientType === "confidential"`, which backend `ValidateAppPolicy` rejects.
- **Fix**: Default to `input.clientType === "confidential" ? "client_secret_basic" : "none"`.

### [FE-07] Cross-Org State Corruption in `useDraftCollection` / `useOrgMfaPolicy` When Switching Orgs
- **Files**: `apps/console-web/src/draft-collection.ts:123-155`, `use-org-mfa-policy.ts:37-63`, `pages/orgs-page.tsx:46, 144`
- **Category**: Functional
- **Mechanism**: `<OrgMfaPanel>` has no `key={selected.id}` and `draft-collection` preserves prior `draft`/`server` on load failure, allowing Save to overwrite Org B with Org A's MFA policy.
- **Fix**: Pass `key={selected.id}`, reset draft/server on `reloadKey` change, and disable Save when `origin !== "live"`.

### [FE-08] Pagination Desync Breaks User Disable & Permission Deletion Beyond Item 200
- **Files**: `apps/console-web/src/write-actions.ts:164-168`, `pages/users-page.tsx:52, 202, 269`, `pages/permissions-page.tsx:21, 53-60`
- **Category**: Functional
- **Mechanism**: `toggleUserStatus`, `confirming` permission modal, and `editedUser` look up items in global `data.users`/`data.permissions` (capped at first 200 rows) instead of paginated page items.
- **Fix**: Pass current status explicitly from `usersPage.items` and resolve modals from paginated page items.

### [FE-09] Long-Lived OAuth Tokens Stored in `localStorage`
- **Files**: `apps/console-web/src/oidc.ts:19-22, 188-211`
- **Category**: Security
- **Mechanism**: Privileged `iam-admin` `access_token`, `refresh_token`, and `id_token` persist in `localStorage`.
- **Fix**: Prefer BFF `HttpOnly; Secure; SameSite=Strict` cookies (or in-memory / `sessionStorage` at minimum).

### [FE-10] OAuth Callback `?error=...` Causes Infinite Redirect Loop in `console-web` & Loses Error Semantics in `sdk-js`
- **Files**: `apps/console-web/src/oidc.ts:148-151`, `console-session.ts:35-43`, `packages/sdk-js/src/client.ts:339-354`
- **Category**: Functional
- **Mechanism**: `isCallback()` only checks `code && state`; `?error=access_denied` loops back to `redirectToLogin()`. `completeHostedLogin()` ignores `params.get("error")` and leaves stale PKCE keys.
- **Fix**: Handle `params.get("error")` as a terminal callback outcome, clear query/PKCE keys, and surface the error.

### [FE-11] `VerifyEmailPage` Double-Submits One-Time Tokens Under `StrictMode` & Fires Before `/config.json` Loads
- **Files**: `apps/pages-web/src/pages/VerifyEmail.tsx:30-36`, `apps/pages-web/src/App.tsx:65-78, 101-120`, `apps/pages-web/src/main.tsx:8`
- **Category**: Functional / Concurrency
- **Mechanism**: Mounts `<App />` before `loadPagesRuntimeConfig()` resolves (firing requests to empty `baseURL` / fallback tenant) and has no `useRef` guard against `StrictMode` double-invocation of `verifyEmail(token)`.
- **Fix**: Await `loadPagesRuntimeConfig()` before mounting `<App />` and guard auto-submit with a `useRef`.

### [FE-12] N+1 API Fan-Out in `rolesFromWire` Amplified by Full-Console Invalidation on Every Write
- **Files**: `apps/console-web/src/api.ts:269-275`, `console-read.ts:281-284`, `write-transaction.ts:52`
- **Category**: Performance
- **Mechanism**: Fires 1 `GET /roles/:id/permissions` per role (up to 200+ concurrent requests), re-triggered alongside all 12 collections on every single server write.
- **Fix**: Embed/batch role permission IDs in `listRoles` and scope `invalidate()` to affected collections per write intent.

## Medium

### [FE-13] `TokenSession` Races on Staggered 401s & Can Resurrect Logged-Out Session
- **Files**: `packages/sdk-js/src/session.ts:94-99, 101-133, 149-158, 175-182`
- **Fix**: Compare current store token before triggering refresh on 401; track session generation in `expire()` and abort write-back if invalidated mid-flight.

### [FE-14] `LoginPage` Tenant Discovery Submits Login With Previous Tenant's `sso_enabled` Config
- **Files**: `apps/pages-web/src/pages/Login.tsx:35, 45-74`
- **Fix**: Await discovered tenant's `getTenantConfig()` before calling `flow.submit()`.

### [FE-15] Captcha Race Conditions, Image-Load Race, Responsive Misalignment & Stale State on Refresh
- **Files**: `apps/pages-web/src/components/Captcha.tsx:40-67, 131-136`, `SlideCaptcha.tsx:21-26, 50-54, 85-103, 114`, `RotateCaptcha.tsx:20-23, 80-84`
- **Fix**: Add request generation guard in `Captcha.load()`, pass `key={challenge.id}`, recalculate dimensions on either image load, use percentage positioning, and cancel drag on `onPointerCancel` without submitting.

### [FE-16] Uncancelled `loadMore()` Race in `AuditPage` Corrupts Filtered Event Lists & Cursors
- **Files**: `apps/console-web/src/pages/audit-page.tsx:45-82`
- **Fix**: Track a `generationRef` invalidated on filter/reload/unmount and ignore stale `loadMore()` responses.

### [FE-17] `useABACPolicies` Breaks on `|` in Search, Races `total`, and Blocks Creation After Load Failure
- **Files**: `apps/console-web/src/use-abac-policies.ts:31, 36-40, 62`, `draft-collection.ts:165`
- **Fix**: Pass `{ q, offset }` separately, store `total` inside `DraftCollection` snapshot, allow create when `server === null`.

### [FE-18] Monolithic `ConsoleContext` Recreates 40+ Closures & Re-Renders Entire Tree on Every Toast/UI Change
- **Files**: `apps/console-web/src/store.tsx:145-156`
- **Fix**: Split stable actions, data/origins, and ephemeral UI state (`notice`, `credential`, `theme`) into separate contexts.

### [FE-19] `MfaPage` Regenerates QR SVG on Every Keystroke & Retains Stale `code` Across Mode Switches
- **Files**: `apps/pages-web/src/pages/Mfa.tsx:15, 58, 94`, `mfa-enrollment-view.ts:29-58`
- **Fix**: Wrap `enrollmentViewOf(state.enrollment)` in `useMemo` and reset `code` on `recovery`/`enrollmentRequired` change.

### [FE-20] `console-web` Module-Level `currentLocale` Desyncs From `I18nProvider` on Initial Render
- **Files**: `apps/console-web/src/i18n/index.ts:14, 26-33`, `packages/ui/src/i18n.ts:62, 76-78`, `apps/console-web/src/App.tsx:218-272`
- **Fix**: Initialize `currentLocale` synchronously before first render and use `useI18n().t`.

### [FE-21] Unthrottled User Search in `RolesPage` + Client-Side Org Scope Filtering Desyncs Pagination Totals
- **Files**: `apps/console-web/src/pages/roles-page.tsx:37, 65-73, 176`, `pages/users-page.tsx:49-50, 166`
- **Fix**: Debounce `userSearch` (250–300ms) and push org scope filtering to the backend pagination API.

### [FE-22] `IdentityPage` Sends Localized Display Labels as Wire `type` for WeChat/Alipay IdPs
- **Files**: `apps/console-web/src/pages/identity-page.tsx:125-127`
- **Fix**: Use explicit canonical `value` attributes (`wechat`, `alipay`, etc.) on `<option>`.

### [FE-23] Emptying `features` or `custom_claims` in `PoliciesPage` Silently Preserves Old Server Values
- **Files**: `apps/console-web/src/tenant-policy.ts:241-254`
- **Fix**: Explicitly set `features: features ?? {}` / `custom_claims: claims ?? {}` (or delete keys) when cleared.

### [FE-24] One-Time Reset/Verification Tokens Remain in URL History & Leak Across `pages-web` Navigation
- **Files**: `apps/pages-web/src/pages/ResetPassword.tsx:10`, `VerifyEmail.tsx:15`, `App.tsx:143-148`
- **Fix**: Strip `token` via `history.replaceState` on mount and strip page-specific params in `navigate()`.

## Low

### [FE-25] `verifyIDToken` Fetches Discovery + JWKS Uncached Every Call & Throws Non-`IAMError` on Malformed Inputs
- **Files**: `packages/sdk-js/src/oauth.ts:38-55`, `client.ts:373`
- **Fix**: Cache discovery/JWKS per issuer with TTL (refresh on unknown `kid`); validate types/base64 and verify `sub` continuity on refresh.

### [FE-26] Minor Session/Error Gaps in `console-web` (`connect`, `onExpired`, `logout`)
- **Files**: `apps/console-web/src/store.tsx:130-137`, `api.ts:108-114`, `oidc.ts:265-282`
- **Fix**: Check `result.ok` in `connect()`, deduplicate concurrent `onExpired` redirects, wrap `localStorage.getItem` in `try/catch`, and call `resetTokenSession()` in `logout()`/`completeLogin()`.

### [FE-27] Nested `Modal` Closes Both Modals on `Escape`; `OneTimeCredentialModal` Ignores Clipboard Rejection
- **Files**: `apps/console-web/src/components.tsx:211-215, 314-319`, `app-branding-modal.tsx:87, 153-156`
- **Fix**: Use a modal stack for `Escape` handling and await/catch `navigator.clipboard.writeText`.

### [FE-28] Uncaught `localStorage` Access in `@iam/ui` `I18nProvider`
- **Files**: `packages/ui/src/i18n.ts:44, 71, 90`
- **Fix**: Wrap `localStorage` calls in `try/catch`.

### [FE-29] `PasskeyPage` Does Not Call `reset()` on Mount
- **Files**: `apps/pages-web/src/pages/Passkey.tsx:7-16`
- **Fix**: Add `useEffect(() => { reset(); }, [reset]);`.

### [FE-30] $O(B \times (U + O))$ Joins in `loadBindings*` & Weak Entropy Reuse in `generateResetPassword`
- **Files**: `apps/console-web/src/api.ts:421-440`, `write-actions.ts:103-118`
- **Fix**: Index `users`/`orgs` into `Map`s; pick required character classes randomly with fresh crypto bytes and rejection sampling.

---

# Part 5: Deploy, Infrastructure, Config & Server Entrypoints (`INFRA`)

## Critical

### [INFRA-01] `IDP_ENCRYPTION_KEY` Silently Accepts Public Placeholders or Falls Back to Plaintext Storage
- **Files**: `packages/go/platform/secret/secret.go:21-42, 65-72`, `apps/auth-service/internal/oidc/key_store.go:146-151`, `deploy/helm/iam/values.yaml:100-101`, `deploy/helm/iam/templates/secret.yaml:12-13`, `configs/saas.env.example:9,29`, `configs/private.env.example:12,32`
- **Category**: Security & Secret Hygiene
- **Mechanism**: None of `auth-service`, `admin-apiserver`, or `worker` validates `IDP_ENCRYPTION_KEY` at startup; unset key silently persists OIDC RSA signing keys and IdP/webhook secrets in plaintext. Meanwhile `values.yaml:100-101` sets non-empty placeholder `"REPLACE_WITH_BASE64_32_BYTES"` bypassing Helm's `required` guard, and `secret.go:29` hashes arbitrary strings via SHA-256 as a valid static key.
- **Fix**: Enforce strict 32-byte base64 `IDP_ENCRYPTION_KEY` validation at startup (rejecting placeholders and removing plaintext fallback outside dev/test); set default secret values in `values.yaml` to `""`.

### [INFRA-02] Helm `pages` and `console` Deployments Crash-Loop Under `runAsNonRoot` / UID `10001`
- **Files**: `deploy/helm/iam/templates/_helpers.tpl:66-71`, `pages-deployment.yaml:25,43`, `console-deployment.yaml:25,49`, `deploy/docker/Dockerfile.pages:2,21-26`, `Dockerfile.console:2,24-29`, `nginx-pages.conf:3`, `nginx-console.conf:3`
- **Category**: Operational / Functional Bug
- **Mechanism**: Both deployments apply `runAsNonRoot: true / runAsUser: 10001`, but Dockerfiles use root-oriented `nginx:alpine`, bind port `80`, and write into root-owned `/etc/nginx/conf.d/` and `/usr/share/nginx/config/config.json`.
- **Fix**: Switch to `nginxinc/nginx-unprivileged:<pinned>-alpine` on port `8080`, add `containerSecurityContext` + `emptyDir` mounts for writable runtime dirs, and update `containerPort`/`targetPort` to `8080`.

### [INFRA-03] Helm `pre-install` Migration Hook Depends on Non-Hook Secret and ServiceAccount
- **Files**: `deploy/helm/iam/templates/migration-job.yaml:10-13, 22, 34-38, 47-51`, `secret.yaml:1-10`, `serviceaccount.yaml:1-13`
- **Category**: Operational / Functional Bug
- **Mechanism**: `pre-install,pre-upgrade` Job runs before normal release resources are created, yet references non-hook `ServiceAccount` and `Secret`, failing fresh `helm install --set migration.enabled=true`.
- **Fix**: Switch to `post-install,post-upgrade` Job or backend initContainer (or require pre-created SA/`existingSecret` / lower `hook-weight`).

## High

### [INFRA-04] `X-Forwarded-For` Spoofing in Nginx + Empty `TRUSTED_PROXIES` Causes Global Rate-Limit DoS
- **Files**: `deploy/ecs/nginx.conf.template:34,41,48,57,90,97,104,112`, `deploy/docker/nginx-console.conf:23,28,33,39`, `nginx-pages.conf:25,30,35,41`, `deploy/ecs/deploy.sh:233`, `deploy/helm/iam/values*.yaml`
- **Category**: Security & Reliability
- **Mechanism**: Empty `TRUSTED_PROXIES` makes Gin resolve every request to the proxy IP (one user triggers global rate-limit DoS; audit/ABAC IPs all show proxy IP). Edge nginx uses `$proxy_add_x_forwarded_for` instead of `$remote_addr`, enabling XFF spoofing once `TRUSTED_PROXIES` is set.
- **Fix**: Use `proxy_set_header X-Forwarded-For $remote_addr;` at the edge and configure `TRUSTED_PROXIES` with the proxy CIDR.

### [INFRA-05] Plaintext `.env` Synced to ECS & Included in Docker Build Context; Personal Path/IP Hardcoded in Repo
- **Files**: `.env:1-2`, `deploy/ecs/deploy.sh:87, 94-95, 126-135`, `.dockerignore:1-10`, `deploy/ecs/test-env.env.example:7, 18-19`, `.gitignore:41-42`
- **Category**: Security & Secret Hygiene
- **Mechanism**: Neither `deploy.sh`'s `tar` nor `.dockerignore` excludes `.env` (or `deploy/ecs/test-env.env`, also missing from `.gitignore`). Hardcoded `/Users/C5406922/.ssh/iam_ecs_dev.conf` and `47.114.47.216` appear in git.
- **Fix**: Add `.env`, `.env.*`, and `deploy/ecs/test-env.env` to `.gitignore`, `.dockerignore`, and `deploy.sh` exclusions; scrub personal path/IP and rotate `.env` password.

### [INFRA-06] Containers Running as Root (`user: "0:0"` in ECS Compose, Missing `USER` in Dockerfiles & Helm Migration Job)
- **Files**: `deploy/ecs/docker-compose.yml:18-25, 35-42`, `Dockerfile.migrate:17-26`, `Dockerfile.console:13-29`, `Dockerfile.pages:13-26`, `helm/iam/templates/migration-job.yaml:20-31`, `pages-deployment.yaml`, `console-deployment.yaml`
- **Category**: Security
- **Mechanism**: ECS compose overrides `USER iam` with `user: "0:0"` on `auth-service` (which never reads `IAM_SEED_FILE`) and `admin-apiserver` (already initialized by `--initialize-only`); `Dockerfile.migrate`/`console`/`pages` lack `USER`; Helm `migration-job` lacks security contexts.
- **Fix**: Remove `user: "0:0"` and `seed.dev.json` bind mounts from runtime services; add non-root `USER` and Helm pod/container security contexts everywhere.

### [INFRA-07] Sensitive Broker/Redis URLs in Kubernetes ConfigMap + Plaintext DB/gRPC Defaults + Empty Ingress TLS in Prod Profiles
- **Files**: `deploy/helm/iam/templates/configmap.yaml:54,58`, `values.yaml:28,38-44,93,172-182`, `values-saas.yaml:16,23-29`, `values-private.yaml:15,17-26`, `templates/ingress.yaml:17-69`
- **Category**: Security
- **Mechanism**: `RABBITMQ_URL`/`REDIS_URL` (containing passwords) are stored in `ConfigMap`; DB DSN defaults to `sslmode=disable`; gRPC defaults to plaintext; `values-saas.yaml`/`values-private.yaml` enable Ingress with `tls: []` and expose `admin-apiserver` publicly without restrictions.
- **Fix**: Move broker/Redis URLs to `Secret`; default prod DB to `sslmode=require` and enable gRPC TLS; fail Helm rendering when `appEnv == "prod"` and `ingress.enabled` with empty `tls`; restrict admin Ingress.

### [INFRA-08] `auth-service` Shutdown Hangs on Unbounded `grpcSrv.GracefulStop()` & Breaks `admin-apiserver` gRPC Health Checks
- **Files**: `apps/auth-service/internal/authapp/app.go:72-90`, `authapp/build.go:384-386`, `apps/admin-apiserver/cmd/admin-apiserver/main.go:104-110`, `apps/admin-apiserver/internal/auth/health.go:12-23`
- **Category**: Reliability & Operational Bug
- **Mechanism**:
  1. `grpcSrv.GracefulStop()` has no timeout/fallback to `Stop()` (can hang until `SIGKILL`, skipping `Close()`).
  2. `httpSrv.Shutdown` lacks nil-check and runs sequentially before marking gRPC `NOT_SERVING`.
  3. `auth-service` only registers health status for `""`, while `admin-apiserver` checks `"iam.auth.v1.AuthService"` → `AUTH_GRPC_HEALTH_CHECK=true` always fails with `codes.NotFound`.
- **Fix**: Register `"iam.auth.v1.AuthService"` alongside `""`; mark both `NOT_SERVING` immediately on shutdown; drain HTTP and gRPC concurrently with bounded timeout falling back to `grpcSrv.Stop()`.

### [INFRA-09] Missing Nginx Security Headers, TLS Hardening & Default Catch-All Server
- **Files**: `deploy/ecs/nginx.conf.template:1-121`, `deploy/docker/nginx-console.conf:1-45`, `nginx-pages.conf:1-47`
- **Category**: Security
- **Mechanism**: Missing `server_tokens off`, HSTS, CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `client_max_body_size`, proxy timeouts, TLS cipher/ticket hardening, and `default_server` (`return 444`) block; `nginx-console`/`nginx-pages` omit `proxy_set_header Host $host;`.
- **Fix**: Harden all three nginx configs with standard security headers, limits, TLS settings, `Host` forwarding, and a `default_server` catch-all block.

### [INFRA-10] Database Migration Race Condition (No Advisory Lock + Stale Pre-Cached `Applied` State)
- **Files**: `packages/cli/cmd/migcontract/main.go:215-227`, `packages/go/platform/migrate/migrate.go:88-113`, `migrate/dialect.go:36-46`, `deploy/docker/migrate.sh:11-31`
- **Category**: Reliability
- **Mechanism**: Pre-caches `schema_migrations` up front and runs each step in a separate CLI invocation without a DB advisory lock (`pg_advisory_lock` / `GET_LOCK`).
- **Fix**: Acquire a session-held DB advisory lock for the duration of `migrate.Run` and check `Applied()` inside the lock before each step.

*(Note: `CORE-05` CORS `*`, `CORE-06` Worker `http.DefaultClient`, `CORE-19` Worker Shutdown, `CORE-30` Unbounded DB Pool, and `AUTH-20`/`ADMIN-12` Missing Body Limits also apply here.)*

## Medium

### [INFRA-11] Mismatched Ports, Env Vars & Client IDs Across Dockerfiles, Helm Values/Templates & Go Loaders
- **Files**: `Dockerfile.auth:25`, `Dockerfile.admin:25`, `authapp/config.go:82`, `admin-apiserver/config.go:36`, `helm/iam/templates/{auth,admin,pages,console}-deployment.yaml`, `values.yaml:37,73,87`, `values-saas.yaml:6-7`, `templates/configmap.yaml:25,60`, `worker/cmd/worker/main.go:52`
- **Mechanism**: `Dockerfile.auth`/`admin` expose `18080/18081` while Go binaries/frontend Dockerfiles default to `8080/8081`; Helm hardcodes `containerPort`; `values-saas.yaml` leaves `pagesBaseURL: "http://localhost:5173"`; `pages` and `console` share `pagesClientID` (`console`); `console-deployment` sets cross-origin `CONSOLE_ADMIN_BASE` despite empty CORS; `consoleOrigin`, `authGRPCTarget`, and `SMTP_FROM_NAME` (worker) are ignored.
- **Fix**: Align port defaults/dynamic port parsing, fix SaaS `pagesBaseURL`, split `consoleClientID`, set `CONSOLE_ADMIN_BASE: ""` for nginx proxy, wire `SMTP_FROM_NAME` in worker, clean up unused keys.

### [INFRA-12] Kubernetes Reliability Gaps (Broken CPU HPA, No PDB/Anti-Affinity, Shallow Probes, No `preStop`, Mounted SA Tokens)
- **Files**: `deploy/helm/iam/values.yaml:112-188`, `templates/hpa.yaml`, `templates/*-deployment.yaml`, `templates/serviceaccount.yaml`
- **Mechanism**: `resources: {}` breaks CPU HPA; fixed `spec.replicas` overrides HPA on upgrade; no PDB or anti-affinity; `tcpSocket` probes only (none on `worker`); no `preStop` hook; `automountServiceAccountToken` not set to `false`.
- **Fix**: Add default resource requests/limits, omit `replicas` when HPA enabled, add PDB/anti-affinity/`preStop`, add HTTP `/healthz` + `/readyz` endpoints, and set `automountServiceAccountToken: false`.

### [INFRA-13] `MAIL_REQUIRED=true` Silently Degrades to `NoopMailer` When `mail.NewSMTPMailer` Fails
- **Files**: `apps/auth-service/internal/authapp/config.go:120-124`, `authapp/build.go:184-196`
- **Fix**: Return an error from `Build` when `mail.NewSMTPMailer` fails.

### [INFRA-14] Fragile & Risky Operational Logic in `deploy/ecs/deploy.sh` & `deploy/ecs/docker-compose.yml`
- **Files**: `deploy/ecs/deploy.sh:135,142-164,171,202-203,259-264,271-286,293-295,303-318,331,339,350-356`, `deploy/ecs/docker-compose.yml:11-102`
- **Mechanism**: Runs host-wide `docker system prune -f` on every deploy; unescaped shell/SQL/JSON interpolation; unguarded `grep -v` under `set -euo pipefail`; hardcoded `psql -U iam -d iam` and unmanaged `/opt/iam-dev/bin/iam-dev`; no cert `-checkend` expiry check; no backend healthchecks so `--wait` & `/healthz` smoke test give false positives.
- **Fix**: Remove global prune; escape/parameterize shell/SQL/JSON; guard `grep -v`; check cert expiry; add service healthchecks and test `/.well-known/openid-configuration`.

### [INFRA-15] Local Dev Compose Healthcheck Failure, Credential Drift & Wildcard Port Binding
- **Files**: `docker-compose.yml:6-48`, `docker-compose.dev.yml:4-25`, `Makefile:11,30-31`
- **Mechanism**: `pg_isready -U iam` fails against `docker-compose.dev.yml`'s `POSTGRES_USER: admin`; binds 5432/3306/6379/5672/15672 to `0.0.0.0`; uses `:latest` tags; missing mysql/rabbitmq healthchecks.
- **Fix**: Use `$${POSTGRES_USER:-iam}`, bind ports to `127.0.0.1`, align credentials, pin tags.

### [INFRA-16] Docker Build Cache Invalidation, Unpinned Base Images, Missing `HEALTHCHECK` & Duplicate Nginx `envsubst`
- **Files**: `deploy/docker/Dockerfile.{auth,admin,worker,migrate,console,pages}`, `deploy/ecs/docker-compose.yml:80`
- **Mechanism**: Copies entire repo before dependency download; floating `nginx:alpine`/`node:22-alpine`; no `HEALTHCHECK`; templates placed in `/etc/nginx/templates/` trigger nginx's built-in `envsubst` in addition to `CMD` (and without JSON escaping).
- **Fix**: Copy manifest/lockfiles first; pin image digests/versions; add `HEALTHCHECK`; move templates out of `/etc/nginx/templates/` and render `config.json` with JSON-safe tooling (`jq`).

## Low

### [INFRA-17] Go Entrypoint Lifecycle Nitpicks
- **Files**: `apps/auth-service/cmd/auth-service/main.go:32,52-54`, `apps/admin-apiserver/cmd/admin-apiserver/main.go:147,159`, `apps/worker/cmd/worker/main.go:43,152`, `authapp/build.go:269,273,337-342`, `authapp/app.go:57-58`, `admin-apiserver/internal/handler/router.go:88`
- **Mechanism**: Direct `os.Exit(1)` skips `defer` cleanup; ignored `gdb.DB()` errors; `gin.New()` runs before `gin.SetMode(gin.ReleaseMode)`; partial SAML cert/key silently ignored; `signal.Notify` without `defer signal.Stop`.
- **Fix**: Move `main` logic into `run() error`; check `gdb.DB()`; call `gin.SetMode(gin.ReleaseMode)` before router creation; fail fast on partial SAML config; call `defer signal.Stop`.

### [INFRA-18] Minor Packaging & Chart Gaps
- **Files**: `deploy/docker/Dockerfile.{auth,admin,worker}:15`, `deploy/helm/iam/templates/worker-deployment.yaml:31`, `templates/NOTES.txt:3-15`, `values.schema.json:14-29`
- **Mechanism**: Binary `version` never injected via `-ldflags`; `worker` `readOnlyRootFilesystem: true` lacks volume mount for `AUDIT_CHECKPOINT_FILE`; `NOTES.txt` omits `console`; `values.schema.json` doesn't validate secret placeholders / TLS / resources.
- **Fix**: Inject `VERSION` via `-ldflags`, support optional checkpoint volume mount, update `NOTES.txt` and `values.schema.json`.
