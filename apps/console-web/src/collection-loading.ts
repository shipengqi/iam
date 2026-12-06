import { useSyncExternalStore } from "react";
import type { LoadedCollection } from "./origins.ts";

// 集合级读取状态：同一个集合的多次并发读取用计数合并，避免早到的结束把后到的加载清掉。
// 与写请求 pending 注册表分开：读取用骨架屏，写请求用按钮 / 行级 busy 态。

type Listener = () => void;

const counts = new Map<LoadedCollection, number>();
const listeners = new Set<Listener>();

function notify(): void {
  for (const listener of listeners) listener();
}

export function beginCollectionLoading(collections: readonly LoadedCollection[]): void {
  let changed = false;
  for (const collection of collections) {
    counts.set(collection, (counts.get(collection) ?? 0) + 1);
    changed = true;
  }
  if (changed) notify();
}

export function endCollectionLoading(collections: readonly LoadedCollection[]): void {
  let changed = false;
  for (const collection of collections) {
    const next = (counts.get(collection) ?? 0) - 1;
    if (next > 0) counts.set(collection, next);
    else {
      counts.delete(collection);
      changed = true;
    }
  }
  if (changed) notify();
}

/** 断开会话 / 卸载时清空，避免任何在途读取留下永久 busy 态。 */
export function clearCollectionLoading(): void {
  if (!counts.size) return;
  counts.clear();
  notify();
}

export function isCollectionLoading(collection: LoadedCollection): boolean {
  return (counts.get(collection) ?? 0) > 0;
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
    () => counts.size > 0,
    () => false,
  );
}
