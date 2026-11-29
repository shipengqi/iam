// 编译期 seam 断言：AuthOperations / AuthEffects 各有 2 个真实 adapter。
// 本文件只被 tsc 读取（export type 被擦除），不参与 node --test。

import type { AuthEffects, AuthOperations } from "./ports.ts";
import type { createSdkOperations } from "./sdk-operations";
import type { createBrowserEffects } from "./browser-effects";
import type { createMemoryOperations } from "./memory-operations";
import type { createMemoryEffects } from "./memory-effects";

type Assert<T extends true> = T;
type Extends<A, B> = A extends B ? true : false;

export type SdkOperationsIsPort = Assert<Extends<ReturnType<typeof createSdkOperations>, AuthOperations>>;
export type MemoryOperationsIsPort = Assert<Extends<ReturnType<typeof createMemoryOperations>, AuthOperations>>;
export type BrowserEffectsIsPort = Assert<Extends<ReturnType<typeof createBrowserEffects>, AuthEffects>>;
export type MemoryEffectsIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, AuthEffects>>;

/** 导出一个具体值，确保本模块被 tsc 纳入检查且不会被优化掉。 */
export const ADAPTER_PORT_COUNT = 4 as const;
