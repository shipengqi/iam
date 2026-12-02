// 生产 adapter：WriteModeSource / WriteEffects 的 console-web 绑定。
// 唯一读取 localStorage 连接状态的地方；写事务核心不感知 React 与 localStorage。

import { isConnected } from "./api.ts";
import type { Notice, OneTimeCredential, WriteEffects, WriteModeSource } from "./write-ports.ts";

export type SetNotice = (value: Notice | null) => void;
export type SetCredential = (value: OneTimeCredential | null) => void;

export const consoleMode: WriteModeSource = {
  connected: () => isConnected(),
};

export function createConsoleEffects(
  invalidate: () => void,
  setNotice: SetNotice,
  setCredential: SetCredential,
): WriteEffects {
  return {
    notify: (notice) => setNotice(notice),
    invalidate,
    revealCredential: (credential) => setCredential(credential),
  };
}

const _effectsAdapter: (i: () => void, n: SetNotice, c: SetCredential) => WriteEffects = createConsoleEffects;
const _modeAdapter: WriteModeSource = consoleMode;
void _effectsAdapter;
void _modeAdapter;
