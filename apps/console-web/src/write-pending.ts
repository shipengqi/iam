import { useSyncExternalStore } from "react";
import type { WriteIntent, WriteSpec } from "./write-ports.ts";

// 所有写请求都经过 write module 的 execute；在这里登记 pending，页面就不必各自
// useState + try/finally。键分三层：意图、目标、意图+目标，分别服务于全局、行级与单按钮。

type Listener = () => void;

const counts = new Map<string, number>();
const listeners = new Set<Listener>();
let total = 0;

function notify(): void {
  for (const listener of listeners) listener();
}

function change(key: string, delta: number): void {
  const next = (counts.get(key) ?? 0) + delta;
  if (next > 0) counts.set(key, next);
  else counts.delete(key);
  total = Math.max(0, total + delta);
}

/** 写目标优先取业务 id；创建类操作没有 id 时退回到 name。 */
export function writeTarget(spec: WriteSpec): string | null {
  const params = spec.params as Record<string, unknown>;
  for (const field of ["id", "membershipId", "key", "roleId", "bindingId", "delegateBindingId", "userId", "name"] as const) {
    const value = params[field];
    if (typeof value === "string" && value) return value;
  }
  return null;
}

export function beginWrite(spec: WriteSpec): void {
  change(`intent:${spec.intent}`, 1);
  const target = writeTarget(spec);
  if (target) {
    change(`target:${target}`, 1);
    change(`intent-target:${spec.intent}:${target}`, 1);
  }
  notify();
}

export function endWrite(spec: WriteSpec): void {
  change(`intent:${spec.intent}`, -1);
  const target = writeTarget(spec);
  if (target) {
    change(`target:${target}`, -1);
    change(`intent-target:${spec.intent}:${target}`, -1);
  }
  notify();
}

function pendingKey(intent?: WriteIntent, target?: string): string | null {
  if (intent && target) return `intent-target:${intent}:${target}`;
  if (intent) return `intent:${intent}`;
  if (target) return `target:${target}`;
  return null;
}

/** 测试隔离用；生产路径不需要清空在途写请求。 */
export function clearWritePending(): void {
  if (!counts.size) return;
  counts.clear();
  total = 0;
  notify();
}

export function isWritePending(intent?: WriteIntent, target?: string): boolean {
  const key = pendingKey(intent, target);
  return key ? (counts.get(key) ?? 0) > 0 : total > 0;
}

function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

/** 传 intent 看某个写意图，传 target 看某一行，都不传看全局是否有写请求在飞。 */
export function useWritePending(intent?: WriteIntent, target?: string): boolean {
  return useSyncExternalStore(
    subscribe,
    () => isWritePending(intent, target),
    () => false,
  );
}

export function useAnyWritePending(): boolean {
  return useWritePending();
}
