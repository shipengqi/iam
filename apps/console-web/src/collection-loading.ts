import { useSyncExternalStore } from "react";
import type { LoadedCollection } from "./origins.ts";

// 集合级读取状态：同一个集合的多次并发读取用计数合并，避免早到的结束把后到的加载清掉。
// 与写请求 pending 注册表分开：读取用骨架屏，写请求用按钮 / 行级 busy 态。

type Listener = () => void;

const leases = new Map<symbol, readonly LoadedCollection[]>();
const listeners = new Set<Listener>();

function notify(): void {
  for (const listener of listeners) listener();
}

// Each lifetime releases only its own lease, once. An old cancelled completion
// cannot clear a replacement read or another draft's loading state.
export function acquireCollectionLoading(collections: readonly LoadedCollection[]): () => void {
  const token = Symbol();
  leases.set(token, [...new Set(collections)]);
  notify();
  return () => { if (leases.delete(token)) notify(); };
}

export function isCollectionLoading(collection: LoadedCollection): boolean {
  return [...leases.values()].some((collections) => collections.includes(collection));
}

export function subscribeCollectionLoading(listener: Listener): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** 页面只声明自己依赖的集合；其它集合加载不再让本页闪骨架屏。 */
export function useCollectionLoading(collections: readonly LoadedCollection[]): boolean {
  const key = collections.join("|");
  return useSyncExternalStore(
    subscribeCollectionLoading,
    () => key.split("|").some((collection) => isCollectionLoading(collection as LoadedCollection)),
    () => false,
  );
}

export function useAnyCollectionLoading(): boolean {
  return useSyncExternalStore(
    subscribeCollectionLoading,
    () => leases.size > 0,
    () => false,
  );
}
