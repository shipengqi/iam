// 测试 adapter：WriteEffects 的内存实现，记录全部可观测副作用。
// 与生产 ConsoleEffects 跨同一个 port。

import type { Notice, OneTimeCredential, WriteEffects } from "./write-ports.ts";
import type { LoadedCollection } from "./origins.ts";

export interface MemoryWriteEffects extends WriteEffects {
  notices: Notice[];
  invalidations: number;
  invalidatedCollections: (readonly LoadedCollection[] | undefined)[];
  revealed: OneTimeCredential[];
}

export function createMemoryEffects(): MemoryWriteEffects {
  const notices: Notice[] = [];
  const revealed: OneTimeCredential[] = [];
  const invalidatedCollections: (readonly LoadedCollection[] | undefined)[] = [];
  let invalidations = 0;
  return {
    notices,
    revealed,
    invalidatedCollections,
    get invalidations(): number {
      return invalidations;
    },
    notify(notice: Notice): void {
      notices.push(notice);
    },
    invalidate(collections?: readonly LoadedCollection[]): void {
      invalidations += 1;
      invalidatedCollections.push(collections ? [...collections] : undefined);
    },
    revealCredential(credential: OneTimeCredential): void {
      revealed.push(credential);
    },
  };
}

const _effectsAdapter: () => WriteEffects = createMemoryEffects;
void _effectsAdapter;
