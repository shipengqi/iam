// 测试 adapter：两个 WritePort 的内存实现，记录实际被调用的意图。
// 用于证明 module 在 demo 模式选 local、live 模式选 http，而不是只看源码形状。

import type { HttpWritePort, LocalWritePort, WriteSpec } from "./write-ports.ts";

export interface RecordingHttpPort extends HttpWritePort {
  readonly intents: string[];
  respondWith(responder: (spec: WriteSpec) => unknown): void;
}

export function createRecordingHttpPort(responder: (spec: WriteSpec) => unknown = () => undefined): RecordingHttpPort {
  const intents: string[] = [];
  let current = responder;
  return {
    transport: "http",
    intents,
    respondWith(next: (spec: WriteSpec) => unknown): void {
      current = next;
    },
    async perform(spec: WriteSpec): Promise<unknown> {
      intents.push(spec.intent);
      return current(spec);
    },
  };
}

export interface RecordingLocalPort extends LocalWritePort {
  readonly intents: string[];
}

export function createRecordingLocalPort(): RecordingLocalPort {
  const intents: string[] = [];
  return {
    transport: "local",
    intents,
    perform(spec: WriteSpec): unknown {
      intents.push(spec.intent);
      return { intent: spec.intent };
    },
  };
}
