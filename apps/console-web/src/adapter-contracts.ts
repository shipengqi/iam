// 编译期 seam 断言：WriteModeSource / WriteEffects 各有 2 个真实 adapter。
// 本文件只被 tsc 读取，不参与 node --test。

import type { WriteEffects, WriteModeSource } from "./write-ports.ts";
import { consoleMode, createConsoleEffects } from "./console-effects.ts";
import { createMemoryEffects } from "./memory-effects.ts";

type Assert<T extends true> = T;
type Extends<A, B> = A extends B ? true : false;

export type ConsoleModeIsPort = Assert<Extends<typeof consoleMode, WriteModeSource>>;
export type ConsoleEffectsIsPort = Assert<Extends<ReturnType<typeof createConsoleEffects>, WriteEffects>>;
export type MemoryEffectsIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, WriteEffects>>;
export type MemoryModeIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, WriteModeSource>>;

export const ADAPTER_PORT_COUNT = 4 as const;
