import assert from "node:assert/strict";
import { test } from "node:test";
import { draftOf, toPatch, validateDraft } from "./app-policy.ts";
import type { AppItem } from "./data.ts";

const app: AppItem = {
  id: "app1", name: "Portal", protocol: "OIDC", clientId: "portal", status: "active",
  callback: "https://portal.example.com/cb",
  clientType: "confidential", tokenEndpointAuthMethod: "client_secret_basic",
  redirectURIs: ["https://portal.example.com/cb"],
  postLogoutRedirectURIs: ["https://portal.example.com/logout"],
  backChannelLogoutURI: "https://portal.example.com/backchannel",
  backChannelLogoutSessionRequired: true,
  grantTypes: ["authorization_code", "refresh_token"],
  scopes: ["openid", "profile", "email"],
  resourceAudiences: ["iam-userinfo"],
  allowedOrigins: ["https://portal.example.com"],
};

test("draft 保留完整策略，toPatch 只输出后端白名单字段", () => {
  const draft = draftOf(app);
  assert.equal(draft.redirectURIs, "https://portal.example.com/cb");
  assert.equal(draft.scopes, "openid\nprofile\nemail");
  const patch = toPatch(draft);
  assert.deepEqual(patch, {
    name: "Portal",
    redirect_uris: ["https://portal.example.com/cb"],
    post_logout_redirect_uris: ["https://portal.example.com/logout"],
    back_channel_logout_uri: "https://portal.example.com/backchannel",
    back_channel_logout_session_required: true,
    grant_types: ["authorization_code", "refresh_token"],
    scopes: ["openid", "profile", "email"],
    resource_audiences: ["iam-userinfo"],
    allowed_origins: ["https://portal.example.com"],
  });
  assert.equal(JSON.stringify(patch).includes("client_type"), false);
  assert.equal(JSON.stringify(patch).includes("client_secret"), false);
});

test("已验证域名下的 https audience 可以登记", () => {
  const draft = { ...draftOf(app), resourceAudiences: "https://api.example.com/v1" };
  assert.equal(validateDraft(draft), null);
  assert.deepEqual(toPatch(draft).resource_audiences, ["https://api.example.com/v1"]);
});

test("服务端允许的字段集合在客户端提前校验", () => {
  const base = draftOf(app);
  assert.equal(validateDraft(base), null);

  const cases: Array<[Partial<typeof base>, RegExp]> = [
    [{ name: "  " }, /应用名称/],
    [{ redirectURIs: "" }, /重定向/],
    [{ redirectURIs: "https://*.example.com/cb" }, /重定向/],
    [{ redirectURIs: "ftp://portal.example.com/cb" }, /重定向/],
    [{ postLogoutRedirectURIs: "https://portal.example.com/#frag" }, /登出回调/],
    [{ backChannelLogoutURI: "https://a.example.com\nhttps://b.example.com" }, /反向通道/],
    [{ grantTypes: "refresh_token" }, /授权类型/],
    [{ grantTypes: "authorization_code\npassword" }, /授权类型/],
    [{ scopes: "openid\nadmin" }, /scope/],
    [{ resourceAudiences: "iam-admin" }, /资源受众/],
    [{ resourceAudiences: "https://api.example.com/v1?x=1" }, /资源受众/],
  ];
  for (const [patch, expected] of cases) {
    const message = validateDraft({ ...base, ...patch });
    assert.ok(message && expected.test(message), `${JSON.stringify(patch)} -> ${message}`);
  }
});

test("本地回环 http 回调作为显式开发值被接受", () => {
  const draft = { ...draftOf(app), redirectURIs: "http://localhost:5173/cb\nhttp://127.0.0.1:8080/cb" };
  assert.equal(validateDraft(draft), null);
  assert.deepEqual(toPatch(draft).redirect_uris, [
    "http://localhost:5173/cb", "http://127.0.0.1:8080/cb",
  ]);
});

test("支持 client_credentials 应用与内置 console 应用保留 iam-admin 受众", () => {
  const m2m = {
    ...draftOf(app),
    grantTypes: "client_credentials",
    redirectURIs: "",
    scopes: "orders:read",
    resourceAudiences: "https://orders.example.com",
  };
  assert.equal(validateDraft(m2m), null);

  const builtinConsole = { ...draftOf(app), resourceAudiences: "iam-admin" };
  assert.notEqual(validateDraft(builtinConsole), null);
  assert.equal(validateDraft(builtinConsole, { allowAdminAudience: true }), null);
});
