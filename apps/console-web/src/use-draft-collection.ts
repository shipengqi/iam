import { useCallback, useEffect, useMemo, useRef, useSyncExternalStore } from "react";
// React adapter：把 draft-collection module 接到组件。
// spec 的函数身份每次渲染都变，用 ref 固定到 module 上；module 本身只构造一次，
// 因此任意 notice / 全量重载都不会冲掉用户正在编辑的草稿；
// 只有 reloadKey 换对象时才由 module 丢弃上一对象的基准与草稿（见 spec.identity）。

import {
  createDraftCollection, type DraftCollection, type DraftSnapshot, type DraftSpec,
} from "./draft-collection.ts";
import { acquireCollectionLoading } from "./collection-loading.ts";

export interface DraftView<TDraft> extends DraftSnapshot<TDraft> {
  update(change: unknown): void;
  save(operation?: unknown): Promise<boolean>;
  publish(): Promise<boolean>;
  reload(): Promise<void>;
  retry(): void;
}

/**
 * @param spec 领域 adapter；函数体每次渲染都可以是新的，内部只取最新值。
 * @param reloadKey 集合所属对象（如组织 MFA 策略的 orgID）；变化时重新装载，
 *   且 module 会把上一对象的基准与草稿当作不属于当前对象而丢弃。
 */
export function useDraftCollection<TDraft, TServer>(
  spec: DraftSpec<TDraft, TServer>,
  reloadKey?: string | null,
): DraftView<TDraft> {
  const releaseLoading = useRef<(() => void) | null>(null);
  const specRef = useRef(spec);
  specRef.current = spec;
  // 身份同步到 module：装载时判定对象是否已换，写意图按同一身份校验。
  const identityRef = useRef<string | null>(reloadKey ?? null);
  identityRef.current = reloadKey ?? null;

  const module = useMemo<DraftCollection<TDraft>>(() => createDraftCollection<TDraft, TServer>({
    collection: specRef.current.collection,
    identity: () => identityRef.current,
    load: () => specRef.current.load(),
    project: (server) => specRef.current.project(server),
    patch: (draft, change) => specRef.current.patch(draft, change),
    validate: (draft) => specRef.current.validate?.(draft) ?? null,
    write: (draft, server, operation) => specRef.current.write(draft, server, operation),
    initialForSave: (operation) => specRef.current.initialForSave?.(operation) ?? null,
    publish: specRef.current.publish
      ? (draft, server) => specRef.current.publish!(draft, server)
      : undefined,
    publishGuard: specRef.current.publishGuard
      ? (draft, baseline) => specRef.current.publishGuard!(draft, baseline)
      : undefined,
    dirty: specRef.current.dirty
      ? (draft, baseline) => specRef.current.dirty!(draft, baseline)
      : undefined,
    onLoadingChange: (loading) => {
      const collection = specRef.current.collection;
      releaseLoading.current?.();
      releaseLoading.current = loading ? acquireCollectionLoading([collection]) : null;
    },
  }), []);

  const snapshot = useSyncExternalStore(module.subscribe, module.snapshot, module.snapshot);

  useEffect(() => {
    void module.load();
    return () => { releaseLoading.current?.(); releaseLoading.current = null; };
  }, [module, reloadKey]);

  const update = useCallback((change: unknown) => module.update(change), [module]);
  const save = useCallback((operation?: unknown) => module.save(operation), [module]);
  const publish = useCallback(() => module.publish(), [module]);
  const reload = useCallback(() => module.load(), [module]);
  const retry = useCallback(() => module.retry(), [module]);

  return { ...snapshot, update, save, publish, reload, retry };
}
