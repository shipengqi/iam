// 测试 adapter：记录实际调用的 HTTP 写意图。
// 用于验证认证与功能检查先于服务端写入。

import type { HttpWritePort, WriteSpec } from "./write-ports.ts";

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
