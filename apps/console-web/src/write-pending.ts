import { useSyncExternalStore } from "react";
import { useConsoleActions } from "./store.tsx";
import type { WriteIntent } from "./write-ports.ts";

/** 按意图、目标或整个控制台实例订阅写入状态。 */
export function useWritePending(intent?: WriteIntent, target?: string): boolean {
  const { writeState } = useConsoleActions();
  return useSyncExternalStore(writeState.subscribe, () => writeState.isPending(intent, target), () => false);
}
export function useAnyWritePending(): boolean { return useWritePending(); }
