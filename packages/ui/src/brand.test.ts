// 品牌/主题模块的唯一测试面：wire 归一化、模式解析与存储适配。
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  brandingFromWire, createThemeStorage, DEFAULT_BRAND, presentationTheme, resolveTheme,
  type Branding, type KeyValueStorage,
} from "./index.ts";

function memoryStorage(seed: Record<string, string> = {}): KeyValueStorage {
  const values = new Map(Object.entries(seed));
  return {
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => { values.set(key, value); },
  };
}

const wire: Branding = {
  ...DEFAULT_BRAND,
  tenantId: "t1",
  productName: "Acme",
  primaryColor: "#4F46E5",
  login: { showRegister: false },
};

test("brandingFromWire 一次补齐缺省字段，调用方不再逐字段复制", () => {
  const brand = brandingFromWire(wire);
  assert.equal(brand.productName, "Acme");
  assert.equal(brand.organizationName, wire.organizationName);
  assert.equal(brand.login?.showRegister, false);
  assert.equal(brandingFromWire(wire, "t2").tenantId, "t2", "租户 ID 可由宿主覆盖");
});

test("presentationTheme 从 wire 与模式推导展示主题", () => {
  assert.deepEqual(presentationTheme("dark", wire), {
    resolved: "dark", primaryColor: "#4F46E5",
  });
  assert.equal(presentationTheme("light", { ...wire, primaryColor: "" }).primaryColor, DEFAULT_BRAND.primaryColor);
});

test("resolveTheme 只让 system 走系统偏好", () => {
  assert.equal(resolveTheme("light"), "light");
  assert.equal(resolveTheme("dark"), "dark");
  assert.equal(resolveTheme("system"), "light", "无 window 时默认浅色");
});

test("createThemeStorage 按 key 隔离持久化 light/dark/system", () => {
  const storage = memoryStorage({ "app-a": "dark", "app-b": "broken" });
  const a = createThemeStorage("app-a", storage);
  const b = createThemeStorage("app-b", storage);
  assert.equal(a.read(), "dark");
  assert.equal(b.read(), "system");
  b.write("light");
  assert.equal(a.read(), "dark");
  assert.equal(createThemeStorage("app-b", storage).read(), "light");
});
