import assert from "node:assert/strict";
import { test } from "node:test";
import { enterConsole, LoginRedirectError, type ConsoleSessionPort } from "./console-session.ts";
function session(callback = false, authenticated = false) {
  const calls: string[] = [];
  const port: ConsoleSessionPort = {
    isCallback: () => callback,
    isAuthenticated: () => authenticated,
    async completeLogin() { calls.push("callback"); authenticated = true; },
    async login() {
      calls.push("login");
      return { ok: true as const, url: "https://pages.acme.com/login", host: "pages.acme.com" };
    },
  };
  return { calls, port };
}
test("anonymous visitors are redirected and cannot mount the console", async () => {
  const { calls, port } = session();
  assert.equal(await enterConsole(port), false);
  assert.deepEqual(calls, ["login"]);
});
test("authenticated visitors enter without starting another login", async () => {
  const { calls, port } = session(false, true);
  assert.equal(await enterConsole(port), true);
  assert.deepEqual(calls, []);
});
test("a callback is exchanged before entering, including when an old token exists", async () => {
  for (const authenticated of [false, true]) {
    const { calls, port } = session(true, authenticated);
    assert.equal(await enterConsole(port), true);
    assert.deepEqual(calls, ["callback"]);
  }
});
test("a failed callback cannot fall back to an old session or mount the console", async () => {
  const { calls, port } = session(true, true);
  port.completeLogin = async () => { throw new Error("state mismatch"); };
  let error: unknown;
  try { await enterConsole(port); } catch (reason) { error = reason; }
  assert.ok(error instanceof Error);
  assert.deepEqual(calls, []);
});

test("a refused login redirect carries the code instead of mounting the console", async () => {
  const { calls, port } = session();
  port.login = async () => { calls.push("login"); return { ok: false as const, code: "placeholder" }; };
  let error: unknown;
  try { await enterConsole(port); } catch (reason) { error = reason; }
  assert.ok(error instanceof LoginRedirectError);
  assert.equal((error as LoginRedirectError).code, "placeholder");
  assert.deepEqual(calls, ["login"]);
});
