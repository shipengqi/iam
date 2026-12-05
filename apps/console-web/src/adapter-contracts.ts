// 编译期 seam 断言：每个 port 都有生产 + 内存两个 adapter。
// 本文件只被 tsc 读取，不参与 node --test。

import type { HttpWritePort, WriteEffects } from "./write-ports.ts";
import { createConsoleEffects } from "./console-effects.ts";
import { createMemoryEffects } from "./memory-effects.ts";
import { createHttpWritePort } from "./http-write-port.ts";
import { createRecordingHttpPort } from "./memory-write-ports.ts";

type Assert<T extends true> = T;
type Extends<A, B> = A extends B ? true : false;

export type ConsoleEffectsIsPort = Assert<Extends<ReturnType<typeof createConsoleEffects>, WriteEffects>>;
export type MemoryEffectsIsPort = Assert<Extends<ReturnType<typeof createMemoryEffects>, WriteEffects>>;

export type HttpPortIsPort = Assert<Extends<ReturnType<typeof createHttpWritePort>, HttpWritePort>>;
export type MemoryHttpPortIsPort = Assert<Extends<ReturnType<typeof createRecordingHttpPort>, HttpWritePort>>;
