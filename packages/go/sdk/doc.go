// Package sdk 提供业务系统接入 IAM 的 Go 端能力：
//
//   - OIDC 客户端（Client）：Discovery / AuthCodeURL / Exchange / Refresh / Userinfo，
//     供业务 app 作为 OIDC Relying Party 跳通用登录页完成认证。
//   - 集中鉴权客户端（Authorizer）：经 gRPC 调 auth-service 的 Authorize /
//     ValidateToken，业务请求带 token + resource + action 即可完成认证鉴权。
//     身份由 auth-service 从 token 解析，本 SDK 不做本地 Enforce 或策略缓存。
//
// 当前能力边界：OIDC 客户端流程与 Authorizer gRPC 客户端已实现；
// 本地 JWKS 验签中间件、introspection HTTP 端点尚未实现（见 AUDIT-GAPS P0-2）。
//
// 模块 9 实现。
package sdk
