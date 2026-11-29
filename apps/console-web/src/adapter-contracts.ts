// 编译期 seam 断言：每个 port 都有 2 个真实 adapter（生产 + 内存）。
// 本文件只被 tsc 读取，不参与 node --test。

import type { HttpWritePort, LocalWritePort, WriteEffects, WriteModeSource } from "./write-ports.ts";
import { consoleMode, createConsoleEffects } from "./console-effects.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import { createLocalWritePort } from "./local-write-port.ts";
import { createRecordingHttpPort, createRecordingLocalPort } from "./memory-write-ports.ts";

type Assert<T extends true> = T;
type Extends<A, B> = A extends B ? true : false;

export type ConsoleModeIsPort = Assert<Extends<typeof consoleMode, WriteModeSource>>;
export type ConsoleEffectsIsPort = Assert<Extends<ReturnType<typeof createConsoleEffects>, WriteEffects>>;
export type MemoryEffectsIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, WriteEffects>>;
export type MemoryModeIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, WriteModeSource>>;

export type HttpPortIsPort = Assert<Extends<ReturnType<typeof createHttpWritePort>, HttpWritePort>>;
export type MemoryHttpPortIsPort = Assert<Extends<ReturnType<typeof createRecordingHttpPort>, HttpWritePort>>;
export type LocalPortIsPort = Assert<Extends<ReturnType<typeof createLocalWritePort>, LocalWritePort>>;
export type MemoryLocalPortIsPort = Assert<Extends<ReturnType<typeof createRecordingLocalPort>, LocalWritePort>>;

/** mode 2 + effects 2 + http 2 + local 2 */
export const ADAPTER_PORT_COUNT = 8 as const;
