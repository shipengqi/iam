import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { createElement as h, StrictMode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { IAMClient, IAMError } from "@iam/sdk-js";
import { IamProvider, useAuth } from "@iam/sdk-react";
import { DEFAULT_BRAND } from "@iam/ui";
import QRCode from "qrcode";
import { I18nProvider } from "../../i18n/index.tsx";
import { LoginPage } from "../Login.tsx";
import { MfaPage } from "../Mfa.tsx";
import { PasskeyPage } from "../Passkey.tsx";
import { ResetPasswordPage } from "../ResetPassword.tsx";
import { VerifyEmailPage } from "../VerifyEmail.tsx";
import { Captcha } from "../../components/Captcha.tsx";
import { SlideCaptcha } from "../../components/SlideCaptcha.tsx";
import { RotateCaptcha } from "../../components/RotateCaptcha.tsx";
import { pageNavigationURL } from "../../page-navigation.ts";

const g = globalThis as any;
g.IS_REACT_ACT_ENVIRONMENT = true;
let mounted: ReactTestRenderer[] = [];
function browser(ctx: TestContext, href = "https://pages.example/login") {
  mounted = [];
  const previous = g.window;
  const location = new URL(href);
  g.window = { location, history: { state: null, replaceState(_state: unknown, _title: string, url: URL) { location.href = String(url); } } };
  ctx.after(async () => { for (const renderer of mounted) await act(async () => renderer.unmount()); g.window = previous; });
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(yes => { resolve = yes; });
  return { promise, resolve };
}
const client = () => new IAMClient({ baseURL: "https://auth.example", tenantID: "old", redirectURI: "https://rp.example/" });
const props = (value: IAMClient) => ({ client: value, config: { auth: { sso_enabled: true } } as any, brand: DEFAULT_BRAND, navigate() {} });
function tree(value: IAMClient, child: ReturnType<typeof h>, extra: { screen?: string; onTenantResolved?: (id: string) => void } = {}) {
  return h(I18nProvider, null, h(IamProvider, { client: value, navigate() {}, children: child, ...extra }));
}
async function mount(node: ReturnType<typeof h>, options?: Parameters<typeof create>[1]) {
  let view!: ReactTestRenderer;
  await act(async () => { view = create(node, options); });
  mounted.push(view); return view;
}

test("FE-14: discovery awaits the new tenant config and uses its SSO policy", async ctx => {
  browser(ctx);
  const value = client(), config = deferred<any>();
  const calls: string[] = [];
  ctx.mock.method(value, "discoverTenant", async () => "new");
  ctx.mock.method(value, "forTenant", () => value);
  ctx.mock.method(value, "getTenantConfig", () => config.promise);
  ctx.mock.method(value, "login", async () => { calls.push("login"); throw new IAMError("stop", "FORBIDDEN"); });
  ctx.mock.method(value, "ssoLogin", async () => { calls.push("ssoLogin"); throw new IAMError("stop", "FORBIDDEN"); });
  const view = await mount(tree(value, h(LoginPage, props(value)), { screen: "login", onTenantResolved: () => calls.push("resolved") }));
  await act(async () => view.root.findByProps({ autoComplete: "username" }).props.onChange({ target: { value: "a@example.com" } }));
  await act(async () => view.root.findByProps({ autoComplete: "current-password" }).props.onChange({ target: { value: "Password123!" } }));
  await act(async () => { void view.root.findByType("form").props.onSubmit({ preventDefault() {} }); });
  assert.deepEqual(calls, []);
  await act(async () => config.resolve({ auth: { sso_enabled: false } }));
  assert.deepEqual(calls, ["resolved", "login"]);
});

test("FE-15: refresh ignores an older captcha request and clears prior answers", async ctx => {
  browser(ctx);
  const value = client(), old = deferred<any>(), fresh = deferred<any>();
  let requests = 0;
  const answers: unknown[] = [];
  ctx.mock.method(value, "getCaptcha", () => ++requests === 1 ? old.promise : fresh.promise);
  const captcha = (refreshKey: number) => h(I18nProvider, null, h(Captcha, { client: value, kind: "image", refreshKey, onChange: answer => answers.push(answer) }));
  const view = await mount(captcha(0));
  await act(async () => view.update(captcha(1)));
  await act(async () => fresh.resolve({ id: "fresh", kind: "image", data: "fresh" }));
  await act(async () => old.resolve({ id: "old", kind: "image", data: "old" }));
  await act(async () => view.root.findByType("input").props.onChange({ target: { value: "answer" } }));
  assert.deepEqual(answers.at(-1), { id: "fresh", text: "answer" });
  assert.deepEqual(answers.slice(0, 2), [null, null]);
});

test("FE-15: either image load updates relative tile dimensions; pointer cancel never submits", async ctx => {
  browser(ctx);
  for (const Component of [SlideCaptcha, RotateCaptcha]) {
    for (const thumbFirst of [false, true]) {
    const emitted: unknown[] = [];
    const master = { naturalWidth: thumbFirst ? 0 : 300 }, thumb = { naturalWidth: thumbFirst ? 60 : 0 };
    const view = await mount(h(I18nProvider, null, h(Component, { challenge: { id: "id", kind: "behavior", image: "image", thumb: "thumb", width: 300, height: 160, tile_y: 40 } as any, emit: answer => emitted.push(answer), onRefresh() {} })), {
      createNodeMock: element => element.type === "img" ? (element.props as any).alt ? master : thumb : { getBoundingClientRect: () => ({ left: 0, width: 150 }) },
    });
    const images = view.root.findAllByType("img");
    await act(async () => images[thumbFirst ? 1 : 0].props.onLoad());
    if (thumbFirst) master.naturalWidth = 300; else thumb.naturalWidth = 60;
    await act(async () => images[thumbFirst ? 0 : 1].props.onLoad());
    assert.equal(images[1].props.style.width, "20%");
    if (Component === SlideCaptcha) assert.equal(images[1].props.style.top, "25%");
    const track = view.root.findByProps({ className: "captcha-slider" });
    await act(async () => {
      track.props.onPointerDown({ pointerId: 1, clientX: 75, currentTarget: { setPointerCapture() {} } });
      track.props.onPointerCancel(); track.props.onPointerUp();
    });
    assert.deepEqual(emitted, []);
    }
  }
});

test("FE-19: MFA mode changes clear input and enrollment QR is not regenerated per keystroke", async ctx => {
  browser(ctx);
  const value = client();
  let auth!: ReturnType<typeof useAuth>;
  function Probe() { auth = useAuth(); return h(MfaPage, props(value)); }
  const view = await mount(tree(value, h(Probe)));
  await act(async () => view.root.findByType("input").props.onChange({ target: { value: "123456" } }));
  await act(async () => view.root.findAllByType("button").find(b => b.props.type === "button" && b.props.onClick)!.props.onClick());
  assert.equal(view.root.findByType("input").props.value, "");
  ctx.mock.method(value, "login", async () => { throw new IAMError("enroll", "MFA_ENROLLMENT_REQUIRED", { mfa_token: "token", purpose: "enroll", available_factors: ["totp"] }); });
  ctx.mock.method(value, "enrollMfa", async () => ({ secret: "ABC", provision_uri: "otpauth://totp/test?secret=ABC" }));
  const qr = ctx.mock.method(QRCode, "create");
  await act(async () => { await auth.submit({ kind: "login", identifier: "a", password: "password", sso: false }); });
  await act(async () => { await auth.submit({ kind: "mfaEnroll" }); });
  const count = qr.mock.callCount();
  assert.equal(count, 1);
  for (const code of ["1", "12", "123"]) await act(async () => view.root.findByType("input").props.onChange({ target: { value: code } }));
  assert.equal(qr.mock.callCount(), count);
});

test("FE-24: one-time tokens leave history but remain available to the mounted page", async ctx => {
  browser(ctx);
  for (const Component of [ResetPasswordPage, VerifyEmailPage]) {
    g.window.location.href = `https://pages.example/${Component === ResetPasswordPage ? "reset-password" : "verify-email"}?token=secret&tenant_id=t1&state=keep`;
    const value = client(), tokens: string[] = [];
    ctx.mock.method(value, "verifyEmail", async (token: string) => { tokens.push(token); });
    ctx.mock.method(value, "resetPassword", async (token: string) => { tokens.push(token); });
    const view = await mount(h(StrictMode, null, tree(value, h(Component, props(value)))));
    assert.equal(new URL(g.window.location.href).searchParams.get("token"), null);
    if (Component === ResetPasswordPage) {
      for (const input of view.root.findAllByType("input")) await act(async () => input.props.onChange({ target: { value: "Password123!" } }));
      await act(async () => view.root.findByType("form").props.onSubmit({ preventDefault() {} }));
    }
    assert.deepEqual(tokens, ["secret"]);
    const next = pageNavigationURL("https://pages.example/verify-email?token=secret&page=verify-email&tenant_id=t1&state=keep&session_expired=1", "login");
    assert.equal(next.searchParams.get("token"), null); assert.equal(next.searchParams.get("page"), null);
    assert.equal(next.searchParams.get("state"), "keep"); assert.equal(next.searchParams.get("tenant_id"), "t1");
    await act(async () => view.unmount()); mounted = [];
  }
});

test("FE-29: mounting Passkey clears the previous page's success/error state", async ctx => {
  browser(ctx);
  const value = client();
  ctx.mock.method(value, "forgotPassword", async () => {});
  let auth!: ReturnType<typeof useAuth>;
  function Probe({ passkey }: { passkey: boolean }) { auth = useAuth(); return passkey ? h(PasskeyPage, props(value)) : null; }
  const view = await mount(tree(value, h(Probe, { passkey: false }), { screen: "forgot-password" }));
  await act(async () => { await auth.submit({ kind: "forgotPassword", identifier: "a@example.com" }); });
  assert.equal(auth.state.screen, "sent");
  await act(async () => view.update(tree(value, h(Probe, { passkey: true }), { screen: "passkey" })));
  assert.equal(auth.state.screen, null); assert.equal(auth.state.error, null);
});

function stubLocationAssign(location: URL): string[] {
  const assigned: string[] = [];
  (location as unknown as { assign: (url: string) => void }).assign = (url: string) => { assigned.push(url); };
  return assigned;
}

test("R08: federation callback marker resumes authorization once and leaves URL clean", async ctx => {
  const href = "https://pages.example/login?tenant_id=t1&client_id=console&redirect_uri=https%3A%2F%2Frp.example%2Fcb" +
    "&state=rp-state&nonce=rp-nonce&code_challenge=ch-1&code_challenge_method=S256&federation_callback=1";
  browser(ctx, href);
  const value = client();
  let calls = 0;
  ctx.mock.method(value, "authorizeURL", async () => {
    calls += 1;
    return "https://auth.example/t/old/oauth2/authorize?client_id=console&request_uri=urn%3Atest";
  });
  const assigned = stubLocationAssign(g.window.location);
  const view = await mount(h(StrictMode, null, tree(value, h(LoginPage, props(value)))));
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  assert.equal(calls, 1);
  assert.deepEqual(assigned, ["https://auth.example/t/old/oauth2/authorize?client_id=console&request_uri=urn%3Atest"]);
  const after = new URL(g.window.location.href);
  assert.equal(after.searchParams.get("federation_callback"), null);
  assert.equal(after.searchParams.get("state"), "rp-state");
  assert.equal(after.searchParams.get("nonce"), "rp-nonce");
  assert.equal(after.searchParams.get("code_challenge"), "ch-1");
  await act(async () => view.unmount()); mounted = [];
});

test("R08: login page without callback marker does not auto-authorize", async ctx => {
  browser(ctx, "https://pages.example/login?tenant_id=t1&state=rp-state&nonce=rp-nonce&code_challenge=ch-1");
  const value = client();
  let calls = 0;
  ctx.mock.method(value, "authorizeURL", async () => {
    calls += 1;
    return "https://auth.example/oauth2/authorize";
  });
  const assigned = stubLocationAssign(g.window.location);
  const view = await mount(tree(value, h(LoginPage, props(value))));
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  assert.equal(calls, 0);
  assert.deepEqual(assigned, []);
  await act(async () => view.unmount()); mounted = [];
});

test("R08: provider click passes absolute pages return_to", async ctx => {
  browser(ctx, "https://pages.example/login?tenant_id=t1&client_id=console&state=rp-state#section");
  const value = client();
  ctx.mock.method(value, "listFederationProviders", async () => ({
    providers: [{ key: "corp", name: "Corp", type: "oidc" }],
  }));
  const assigned = stubLocationAssign(g.window.location);
  const view = await mount(tree(value, h(LoginPage, props(value))));
  await act(async () => { await Promise.resolve(); await Promise.resolve(); });
  const button = view.root.findAllByType("button").find((item) => item.props.children === "Corp");
  assert.ok(button, "provider button should render");
  await act(async () => { button!.props.onClick(); });
  assert.equal(assigned.length, 1);
  const target = new URL(assigned[0]);
  assert.equal(target.origin, "https://auth.example");
  assert.equal(target.pathname, "/t/old/api/v1/federation/corp/login");
  assert.equal(
    target.searchParams.get("return_to"),
    "https://pages.example/login?tenant_id=t1&client_id=console&state=rp-state",
  );
  await act(async () => view.unmount()); mounted = [];
});

test("candidate 11: StrictMode verifies an email token once without a page gate", async ctx => {
  browser(ctx, "https://pages.example/verify-email?token=one-use&tenant_id=t1");
  const value = client();
  const response = deferred<any>();
  const tokens: string[] = [];
  ctx.mock.method(value, "verifyEmail", (token: string) => { tokens.push(token); return response.promise; });
  let auth!: ReturnType<typeof useAuth>;
  function Probe() { auth = useAuth(); return h(VerifyEmailPage, props(value)); }
  await mount(h(StrictMode, null, tree(value, h(Probe), { screen: "verify-email" })));
  assert.deepEqual(tokens, ["one-use"]);
  assert.equal(auth.state.busy, true);
  await act(async () => response.resolve({}));
  assert.equal(auth.state.screen, "done");
  assert.equal(auth.state.busy, false);
  assert.deepEqual(tokens, ["one-use"]);
});

test("candidate 11: a page transition retains busy and discards the old submission result", async ctx => {
  browser(ctx);
  const value = client(), response = deferred<any>();
  ctx.mock.method(value, "forgotPassword", () => response.promise);
  let auth!: ReturnType<typeof useAuth>;
  function Probe() { auth = useAuth(); return null; }
  const view = await mount(tree(value, h(Probe), { screen: "forgot-password" }));
  let pending!: Promise<unknown>;
  await act(async () => { pending = auth.submit({ kind: "forgotPassword", identifier: "a@example.com" }); });
  await act(async () => view.update(tree(value, h(Probe), { screen: "register" })));
  assert.equal(auth.state.busy, true);
  await act(async () => response.resolve({}));
  assert.deepEqual(await pending, { status: "ignored" });
  assert.equal(auth.state.busy, false);
  assert.equal(auth.state.screen, null);
  assert.equal(auth.state.error, null);
});
