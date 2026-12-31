import { resetTokenSession } from "./oidc.ts";
import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { createElement as h } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { ConsoleProvider, useConsole, useConsoleActions, useConsoleUI, useConsolePage } from "./store.tsx";
import { api } from "./api.ts";
import { tokenStore } from "./oidc.ts";
import { AuditPage } from "./pages/audit-page.tsx";
import { IdentityPage } from "./pages/identity-page.tsx";
import { RolesPage } from "./pages/roles-page.tsx";
import { createModalStack } from "./modal-stack.ts";
import { generateResetPassword } from "./write-registry.ts";
import { I18nProvider, t as translate, useI18n } from "./i18n/index.ts";
import { OneTimeCredentialModal, PendingRegion } from "./components.tsx";
import { detectLocale } from "@iam/ui/i18n";
import { useBranding } from "./use-branding.ts";
import { useAppBranding } from "./use-app-branding.ts";
import { fixtureData } from "./test-fixtures/data.ts";
import { loadConsoleRuntimeConfig } from "./runtime-config.ts";

const g = globalThis as any;
g.IS_REACT_ACT_ENVIRONMENT = true;
let mounted: ReactTestRenderer[] = [];
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
function browser(ctx: TestContext) {
  mounted = [];
  const storage = () => {
    const values = new Map<string, string>();
    return { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => { values.set(key, value); }, removeItem: (key: string) => { values.delete(key); } };
  };
  const previous = { window: g.window, localStorage: g.localStorage, sessionStorage: g.sessionStorage, fetch: g.fetch };
  g.localStorage = storage(); g.sessionStorage = storage();
  g.window = Object.assign(new EventTarget(), { location: { origin: "https://console.example", search: "", hash: "", href: "https://console.example/", assign() {} }, history: { replaceState() {} }, setTimeout, clearTimeout });
  g.fetch = async () => new Response(JSON.stringify({ success: true, data: {} }));
  resetTokenSession();
  ctx.after(async () => { for (const renderer of mounted) await act(async () => renderer.unmount()); resetTokenSession(); Object.assign(g, previous); });
}
async function mount(child: ReturnType<typeof h>, _ctx: any) {
  let renderer!: ReactTestRenderer;
  await act(async () => { renderer = create(h(ConsoleProvider, null, child)); });
  mounted.push(renderer);
  return renderer;
}
const event = (id: string) => ({ id, event: "login" as const, action: id, actor: "actor", occurredAt: "2026-12-10T00:00:00Z", ip: "", result: "success" as const });

test("FE-16: stale loadMore cannot append rows or replace the new filter cursor", async (ctx) => {
  browser(ctx);
  const first = deferred<any>(), more = deferred<any>(), filtered = deferred<any>();
  let calls = 0;
  ctx.mock.method(api, "loadAuditEvents", () => [first.promise, more.promise, filtered.promise][calls++]);
  const view = await mount(h(AuditPage), ctx);
  await act(async () => first.resolve({ items: [event("first")], nextCursor: 1 }));
  await act(async () => { void view.root.findAllByType("button").find(b => b.props.onClick?.name === "loadMore")!.props.onClick(); });
  await act(async () => view.root.findAllByType("button").find(b => b.children.includes(translate("audit.filter")))!.props.onClick());
  await act(async () => filtered.resolve({ items: [event("filtered")], nextCursor: 9 }));
  await act(async () => more.resolve({ items: [event("stale")], nextCursor: null }));
  assert.ok(JSON.stringify(view.toJSON()).includes("filtered"));
  assert.ok(!JSON.stringify(view.toJSON()).includes("stale"));
  assert.ok(view.root.findAllByType("button").some(b => b.props.onClick?.name === "loadMore"));
});

test("FE-17: query containing | is intact and total shares the guarded page snapshot", async (ctx) => {
  browser(ctx);
  const old = deferred<any>(), current = deferred<any>();
  const queries: any[] = [];
  ctx.mock.method(api, "loadABACPoliciesPage", (query: any) => { queries.push(query); return queries.length === 1 ? old.promise : current.promise; });
  let result!: { total: number };
  function Probe({ q }: { q: string }) { result = useConsolePage(api.loadABACPoliciesPage, { q, offset: 50 }, [], "abac"); return null; }
  let view!: ReactTestRenderer;
  await act(async () => { view = create(h(ConsoleProvider, null, h(Probe, { q: "old|term" }))); });
  mounted.push(view);
  await act(async () => view.update(h(ConsoleProvider, null, h(Probe, { q: "new|term" }))));
  await act(async () => current.resolve({ items: [], total: 7, offset: 50, limit: 50 }));
  await act(async () => old.resolve({ items: [], total: 99, offset: 50, limit: 50 }));
  assert.equal(queries[0].q, "old|term"); assert.equal(queries[1].q, "new|term");
  assert.equal(result.total, 7);
});

test("FE-18: notice and theme updates do not rerender data/action subscribers", async (ctx) => {
  browser(ctx);
  let dataRenders = 0, actionRenders = 0;
  let actions!: ReturnType<typeof useConsoleActions>;
  let ui!: ReturnType<typeof useConsoleUI>;
  function Data() { useConsole(); dataRenders++; return null; }
  function Actions() { actions = useConsoleActions(); actionRenders++; return null; }
  function UI() { ui = useConsoleUI(); return null; }
  await mount(h("div", null, h(Data), h(Actions), h(UI)), ctx);
  const counts = [dataRenders, actionRenders], original = actions.write;
  await act(async () => actions.notify("notice"));
  await act(async () => ui.setThemeMode("dark"));
  assert.deepEqual([dataRenders, actionRenders], counts);
  assert.equal(actions.write, original);
});

test("FE-20/28: first render translations agree and denied locale storage does not break switching", async (ctx) => {
  browser(ctx);
  g.window.location.search = "?lang=en-US";
  Object.defineProperty(g.window, "localStorage", { get() { throw new Error("denied"); } });
  g.window.location.search = "";
  assert.equal(detectLocale("denied", ["zh-CN"]), "zh-CN");
  g.window.location.search = "?lang=en-US";
  let locale!: ReturnType<typeof useI18n>;
  const pairs: string[][] = [];
  function Probe() { locale = useI18n(); pairs.push([locale.t("nav.users"), translate("nav.users")]); return null; }
  let view!: ReactTestRenderer;
  await act(async () => { view = create(h(I18nProvider, null, h(Probe))); });
  mounted.push(view);
  assert.deepEqual(pairs[0], ["Users", "Users"]);
  await act(async () => locale.setLocale("zh-CN"));
  assert.deepEqual(pairs.at(-1), ["用户", "用户"]);
});

test("FE-26: connect reports a refused redirect rather than claiming success", async (ctx) => {
  browser(ctx);
  await loadConsoleRuntimeConfig(async () => new Response(JSON.stringify({ loginBase: "ftp://invalid", tenant: "t1" })));
  ctx.after(async () => { await loadConsoleRuntimeConfig(async () => new Response("{}")); });
  let actions!: ReturnType<typeof useConsoleActions>, ui!: ReturnType<typeof useConsoleUI>;
  function Probe() { actions = useConsoleActions(); ui = useConsoleUI(); return null; }
  await mount(h(Probe), ctx);
  await act(async () => { await actions.connect(); });
  assert.equal(ui.notice?.tone, "error");
});

test("FE-21: role member search is debounced and cancels superseded input", async (ctx) => {
  browser(ctx);
  ctx.mock.timers.enable({ apis: ["setTimeout"] });
  const role = { id: "r1", code: "r1", name: "Role", scope: { kind: "tenant" }, permissions: [], permissionIds: [], bindings: [], members: 0 };
  ctx.mock.method(api, "loadRolesPage", async () => ({ items: [role], total: 1, offset: 0, limit: 50 }));
  const queries: any[] = [];
  ctx.mock.method(api, "loadUsersPage", async (query: any) => { queries.push(query); return { items: [], total: 0, offset: 0, limit: 50 }; });
  const view = await mount(h(RolesPage), ctx);
  const add = view.root.findAllByType("button").find(b => b.children.includes(translate("roles.addMember")));
  assert.ok(add);
  await act(async () => add.props.onClick());
  const input = view.root.findAllByType("input").find(i => i.props["aria-label"] === translate("nav.users"));
  assert.ok(input);
  await act(async () => input.props.onChange({ target: { value: "a" } }));
  await act(async () => input.props.onChange({ target: { value: "alice" } }));
  assert.equal(queries.length, 0);
  await act(async () => ctx.mock.timers.tick(275));
  assert.equal(queries.length, 1); assert.equal(queries[0].q, "alice");
});

test("FE-22: translated IdP options retain canonical wire values", async (ctx) => {
  browser(ctx);
  const view = await mount(h(IdentityPage), ctx);
  await act(async () => view.root.findAllByType("button").find(b => b.children.includes(translate("identity.add")))!.props.onClick());
  const options = view.root.findAllByType("option");
  assert.ok(options.some(o => o.props.value === "wechat_mp" && o.children.join("").includes(translate("identity.wechat"))));
  assert.ok(options.some(o => o.props.value === "wechat_web" && o.children.join("").includes(translate("identity.wechat"))));
  assert.ok(options.some(o => o.props.value === "alipay" && o.children.join("").includes(translate("identity.alipay"))));
});

test("FE-27: nested Escape closes only the deepest modal, independent of effect order", () => {
  const stack = createModalStack(), calls: string[] = [];
  const remove = stack.add(1, () => calls.push("child"));
  stack.add(0, () => calls.push("parent"));
  const escape = () => ({ key: "Escape", defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } });
  const event = escape(); stack.escape(event); stack.escape(event);
  assert.deepEqual(calls, ["child"]);
  remove(); stack.escape(escape()); assert.deepEqual(calls, ["child", "parent"]);
});

test("FE-27: clipboard rejection never reports copied", async (ctx) => {
  browser(ctx);
  const navigator = Object.getOwnPropertyDescriptor(g, "navigator");
  Object.defineProperty(g, "navigator", { configurable: true, value: { clipboard: { writeText: async () => { throw new Error("denied"); } } } });
  ctx.after(() => { if (navigator) Object.defineProperty(g, "navigator", navigator); });
  tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3600_000 });
  g.fetch = async (url: string | URL, init?: RequestInit) => {
    if (String(url).endsWith("/api/v1/scim-tokens") && init?.method === "POST") {
      return new Response(JSON.stringify({ success: true, data: { token: "secret" } }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response(JSON.stringify({ success: true, data: { items: [], providers: [], tokens: [] } }), { status: 200, headers: { "Content-Type": "application/json" } });
  };
  let actions!: ReturnType<typeof useConsoleActions>;
  function Probe() { actions = useConsoleActions(); return h(OneTimeCredentialModal); }
  const view = await mount(h(Probe), ctx);
  await act(async () => { await actions.write("SCIM_TOKEN_CREATE", { name: "test" }); });
  const copy = view.root.findAllByType("button").find(b => b.children.includes(translate("common.copy")));
  assert.ok(copy);
  await act(async () => { await copy.props.onClick(); });
  assert.ok(!JSON.stringify(view.toJSON()).includes(translate("common.copied")));
});

test("FE-30: password classes and shuffle use independent unbiased draws", (ctx) => {
  const descriptor = Object.getOwnPropertyDescriptor(g, "crypto");
  let calls = 0;
  Object.defineProperty(g, "crypto", { configurable: true, value: { getRandomValues(bytes: Uint8Array) { bytes.fill(calls++ === 0 ? 255 : 1); return bytes; } } });
  ctx.after(() => { if (descriptor) Object.defineProperty(g, "crypto", descriptor); });
  const password = generateResetPassword();
  assert.equal(password.length, 16);
  for (const pattern of [/[A-Z]/, /[a-z]/, /[2-9]/, /[!@#$%^&*]/]) assert.match(password, pattern);
  assert.equal(calls, 32, "one rejected draw + 16 character draws + 15 shuffle draws");
});


test("C9: tenant branding shares the initial GET and applies save/publish echoes", async (ctx) => {
  browser(ctx);
  tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3600_000 });
  let reads = 0;
  const brand = { ...fixtureData().branding, logoUrl: "/assets/logo.svg" };
  ctx.mock.method(api, "loadBranding", async () => { reads++; return brand; });
  g.fetch = async (_url: unknown, init?: RequestInit) => new Response(JSON.stringify({ success: true, data:
    init?.method === "PUT" ? { ...brand, productName: "server normalized", draftVersion: 3 } :
    init?.method === "POST" ? { ...brand, productName: "server normalized", draftVersion: 3, publishedAt: "2026-12-31T00:00:00Z" } :
    { items: [], providers: [], tokens: [] },
  }), { headers: { "Content-Type": "application/json" } });
  let editor!: ReturnType<typeof useBranding>;
  let console!: ReturnType<typeof useConsole>;
  function Probe() { editor = useBranding(); console = useConsole(); return null; }
  await mount(h(Probe), ctx);
  assert.equal(reads, 1);
  await act(async () => editor.update({ productName: "input" }));
  await act(async () => { assert.equal(await editor.save(), true); });
  assert.equal(editor.draft?.productName, "server normalized");
  assert.equal(console.data.branding.productName, "server normalized");
  assert.equal(editor.dirty, false);
  await act(async () => { assert.equal(await editor.publish(), true); });
  assert.equal(editor.draft?.publishedAt, "2026-12-31T00:00:00Z");
  assert.equal(reads, 1);
  await act(async () => editor.reload());
  assert.equal(reads, 2);
});

test("C9: app branding switches identity without retaining the prior overlay", async (ctx) => {
  browser(ctx);
  const later = deferred<any>();
  ctx.mock.method(api, "loadAppBranding", (id: string) => id === "a" ? Promise.resolve({ overlay: { productName: "App A" }, resolved: fixtureData().branding, draftVersion: 1, verifiedDomains: [] }) : later.promise);
  let editor!: ReturnType<typeof useAppBranding>;
  function Probe({ id }: { id: string }) { editor = useAppBranding(id); return null; }
  const view = await mount(h(Probe, { id: "a" }), ctx);
  assert.equal(editor.draft?.productName, "App A");
  await act(async () => view.update(h(ConsoleProvider, null, h(Probe, { id: "b" }))));
  assert.equal(editor.draft, null);
  assert.equal(editor.view, null);
  await act(async () => later.reject(new Error("offline")));
  assert.equal(editor.loading, false);
  assert.equal(editor.draft, null);
  assert.equal(await editor.save(), false);
});

test("C9: an ABAC create does not require a successful list baseline and invalidates the list", async (ctx) => {
  browser(ctx);
  tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3600_000 });
  let created = false;
  ctx.mock.method(api, "loadABACPoliciesPage", async () => {
    if (!created) throw new Error("offline");
    return { items: [], total: 1, offset: 0, limit: 50 };
  });
  g.fetch = async (_url: unknown, init?: RequestInit) => {
    if (init?.method === "POST") created = true;
    return new Response(JSON.stringify({ success: true, data: { items: [], providers: [], tokens: [] } }), { headers: { "Content-Type": "application/json" } });
  };
  let page!: ReturnType<typeof useConsolePage>;
  let actions!: ReturnType<typeof useConsoleActions>;
  function Probe() { page = useConsolePage(api.loadABACPoliciesPage, {}, [], "abac"); actions = useConsoleActions(); return null; }
  await mount(h(Probe), ctx);
  assert.ok(page.error);
  await act(async () => {
    const result = await actions.write("ABAC_CREATE", { input: { name: "policy", effect: "allow", resource: "*", action: "*", conditions: {}, priority: 1, enabled: true } });
    assert.equal(result.ok, true);
  });
  assert.equal(page.error, null);
  assert.equal(page.total, 1);
});

test("write pending regions follow their provider and binding target", async (ctx) => {
  browser(ctx);
  tokenStore().write({ accessToken: "at", refreshToken: "rt", expiresAt: Date.now() + 3600_000 });
  const response = deferred<Response>();
  g.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    if (String(input).includes("/role-bindings/binding") && init?.method === "DELETE") return response.promise;
    return new Response(JSON.stringify({ success: true, data: {} }), { headers: { "Content-Type": "application/json" } });
  };
  let actions!: ReturnType<typeof useConsoleActions>;
  function Probe() { actions = useConsoleActions(); return h(PendingRegion, { target: "binding" }, "row"); }
  const view = await mount(h(Probe), ctx);
  const other = await mount(h(PendingRegion, { target: "binding" }, "other"), ctx);
  let write!: Promise<unknown>;
  await act(async () => { write = actions.write("ROLE_BINDING_REMOVE", { roleId: "role", bindingId: "binding" }); });
  assert.equal(view.root.findByType("span").props["aria-busy"], true);
  assert.equal(other.root.findByType("span").props["aria-busy"], undefined);
  await act(async () => { response.resolve(new Response(JSON.stringify({ success: true, data: {} }), { headers: { "Content-Type": "application/json" } })); await write; });
  assert.equal(view.root.findByType("span").props["aria-busy"], undefined);
});
