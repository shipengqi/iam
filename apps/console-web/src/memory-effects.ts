// 测试 adapter：WriteEffects 的内存实现，记录全部可观测副作用。
// 与生产 ConsoleEffects 跨同一个 port。

import type { Notice, OneTimeCredential, WriteEffects } from "./write-ports.ts";

export interface MemoryWriteEffects extends WriteEffects {
  notices: Notice[];
  invalidations: number;
  revealed: OneTimeCredential[];
}

export function createMemoryEffects(): MemoryWriteEffects {
  const notices: Notice[] = [];
  const revealed: OneTimeCredential[] = [];
  let invalidations = 0;
  return {
    notices,
    revealed,
    get invalidations(): number {
      return invalidations;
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

const _effectsAdapter: () => WriteEffects = createMemoryEffects;
void _effectsAdapter;
