// 生产 adapter：WriteEffects 的 console-web 绑定。
// 写事务核心不感知 React 与 localStorage。

import type { Notice, OneTimeCredential, WriteEffects } from "./write-ports.ts";
import type { LoadedCollection } from "./origins.ts";

export type SetNotice = (value: Notice | null) => void;
export type SetCredential = (value: OneTimeCredential | null) => void;

export function createConsoleEffects(
  invalidate: (collections?: readonly LoadedCollection[]) => void,
  setNotice: SetNotice,
  setCredential: SetCredential,
): WriteEffects {
  return {
    notify: (notice) => setNotice(notice),
    invalidate: (collections) => invalidate(collections),
    revealCredential: (credential) => setCredential(credential),
  };
}

const _effectsAdapter: (i: (collections?: readonly LoadedCollection[]) => void, n: SetNotice, c: SetCredential) => WriteEffects = createConsoleEffects;
void _effectsAdapter;
