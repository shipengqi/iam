// Node 22 内置 runner 的最小类型声明：零新依赖，不引入 @types/node。
// 只声明本包测试用到的 API，避免与未来真实 @types/node 冲突。

declare module "node:test" {
  export interface TestContext {
    after(fn: () => void | Promise<void>): void;
  }
  export function test(name: string, fn: (t: TestContext) => void | Promise<void>): void;
}

declare module "node:assert/strict" {
  interface AssertStrict {
    equal(actual: unknown, expected: unknown, message?: string): void;
    deepEqual(actual: unknown, expected: unknown, message?: string): void;
    ok(value: unknown, message?: string): void;
  }
  const assert: AssertStrict;
  export default assert;
}
