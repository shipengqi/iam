// 品牌/主题模块的唯一测试面：wire 归一化、模式解析与存储适配。
import assert from "node:assert/strict";
import { test } from "node:test";
// 从 brand.ts 而非 index.ts 导入：index 还导出 JSX 视图，Node 的 test runner 不解析 JSX。
import {
  brandingFromWire, brandingLocale, createThemeStorage, DEFAULT_BRAND, loginCopy, presentationTheme, resolveTheme, themeVars,
  type Branding, type KeyValueStorage,
} from "./brand.ts";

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

test("brandingLocale 由租户语言列表决定，缺省回落中文", () => {
  assert.equal(brandingLocale(wire), "zh-CN");
  assert.equal(brandingLocale({ ...wire, locale: ["en-US", "zh-CN"] }), "en-US");
  assert.equal(brandingLocale({ ...wire, locale: ["fr-FR"] }), "zh-CN");
});

test("loginCopy 按 locale 选标语：精确优先、同主语言兜底、未配置返回 undefined", () => {
  const brand: Branding = {
    ...wire,
    login: {
      copy: {
        "zh-CN": { headline: "欢迎回到\n你的工作空间", desc: "一次登录。" },
        "en-US": { headline: "Welcome back\nto your workspace" },
      },
    },
  };
  assert.deepEqual(loginCopy(brand, "zh-CN"), { headline: "欢迎回到\n你的工作空间", desc: "一次登录。" });
  assert.deepEqual(loginCopy(brand, "en-US"), { headline: "Welcome back\nto your workspace" });
  assert.deepEqual(loginCopy(brand, "en"), { headline: "Welcome back\nto your workspace" }, "同主语言命中");
  assert.equal(loginCopy(brand, "ja-JP"), undefined, "未配置的语言不猜文案");
  assert.equal(loginCopy({ ...wire, login: { showRegister: false } }, "zh-CN"), undefined);
  assert.equal(loginCopy({ ...wire, login: { copy: { "": { headline: "orphan" } } } }, "zh-CN"), undefined);
});

test("themeVars 是纯函数，产出品牌变量而不触碰宿主根节点", () => {
  assert.deepEqual(themeVars(wire), { "--brand-primary": "#4F46E5" });
  assert.deepEqual(
    themeVars({ ...wire, primaryColor: "" }),
    { "--brand-primary": DEFAULT_BRAND.primaryColor },
  );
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
