// 测试 adapter：WriteModeSource + WriteEffects 的内存实现，记录全部可观测副作用。
// 一个 adapter 同时实现两个 port，构成可与生产 ConsoleEffects 对照的真 seam。

import type { Notice, OneTimeCredential, WriteEffects, WriteModeSource } from "./write-ports.ts";

export interface MemoryWriteEffects extends WriteEffects, WriteModeSource {
  notices: Notice[];
  invalidations: number;
  revealed: OneTimeCredential[];
  setConnected(value: boolean): void;
}

export function createMemoryEffects(initialConnected: boolean): MemoryWriteEffects {
  const notices: Notice[] = [];
  const revealed: OneTimeCredential[] = [];
  let connected = initialConnected;
  let invalidations = 0;
  return {
    notices,
    revealed,
    get invalidations(): number {
      return invalidations;
    },
    setConnected(value: boolean): void {
      connected = value;
    },
    connected(): boolean {
      return connected;
    },
    notify(notice: Notice): void {
      notices.push(notice);
    },
    invalidate(): void {
      invalidations += 1;
    },
    revealCredential(credential: OneTimeCredential): void {
      revealed.push(credential);
    },
  };
}

const _effectsAdapter: (initialConnected: boolean) => WriteEffects = createMemoryEffects;
const _modeAdapter: (initialConnected: boolean) => WriteModeSource = createMemoryEffects;
void _effectsAdapter;
void _modeAdapter;
