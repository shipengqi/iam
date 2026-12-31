// 草稿集合的深 module：一个实例拥有「服务端基准 + 本地草稿 + 一个写意图」的完整生命周期。
// 集合身份声明进 LoadedCollection，来源 / 错误 / 重试全部复用 origins.ts 与 collections.ts 的 seam，
// 调用方只提供四个领域 adapter（读取、投影、编辑、写），不再各自重抄 loading / error / save 样板。
// 写失败由 write-transaction 统一 toast，本 module 不把它再写进内联 error（只报一次）。
// 集合还可能换对象（如切换组织）：spec.identity 声明当前对象，换对象即丢弃旧基准与草稿，
// 写意图只对装载时的对象生效，避免把 A 的草稿写进 B。

import { emptyOrigins, type DataOrigin } from "./data.ts";
import { describeConsoleError, type ConsoleError } from "./console-error.ts";
import { declaredErrors, type CollectionErrors } from "./collections.ts";
import {
  resolveLoadErrors, resolveOrigins,
  type LoadedCollection, type OriginLoadResults,
} from "./origins.ts";
import type { WriteResult } from "./write-ports.ts";

/** 四个领域 adapter + 集合身份；服务端校验始终是权威，validate 只做即时反馈。 */
export interface DraftSpec<TDraft, TServer, TChange = Partial<TDraft>> {
  readonly collection: LoadedCollection;
  /** 当前集合所属对象（如组织 ID）；缺省表示整个会话只有一个对象。
   * 对象变了，旧基准与旧草稿都不再属于当前集合，写意图也不得沿用到新对象。 */
  identity?(): string | null;
  /** 读取服务端基准；null = 当前没有基准（如未选组织）。 */
  load(): Promise<TServer | null>;
  /** 服务端基准 → 可编辑草稿；归一与默认值在此完成。 */
  project(server: TServer): TDraft;
  /** 把一次局部编辑应用到草稿；未编辑字段原样保留。 */
  patch(draft: TDraft, change: TChange): TDraft;
  /** 客户端即时校验；返回文案时只内联、不发起写。 */
  validate?(draft: TDraft): string | null;
  /** Successful writes echo the authoritative server baseline. */
  write(draft: TDraft, server: TServer): Promise<WriteResult<TServer>>;
  /** 可选的发布写意图（品牌草稿）；只有声明了才暴露 publish。 */
  publish?(draft: TDraft, server: TServer): Promise<WriteResult<TServer>>;
  /** 发布前置条件；返回文案时只内联，不发写意图。 */
  publishGuard?(draft: TDraft, baseline: TDraft): string | null;
  /** dirty 判定；缺省按草稿与基准的 JSON 比较。 */
  dirty?(draft: TDraft, baseline: TDraft): boolean;
}

export interface DraftSnapshot<TDraft, TServer = unknown> {
  server: TServer | null;
  draft: TDraft | null;
  baseline: TDraft | null;
  /** 集合来源：只有真正读到服务端数据才是 live。 */
  origin: DataOrigin;
  /** 本集合自己的错误（已按集合归属），供页面统一展示。 */
  errors: CollectionErrors;
  /** 内联文案：客户端即时校验或本集合读取错误（已分流）；写失败不在此处。 */
  error: string | null;
  loading: boolean;
  saving: boolean;
  publishing: boolean;
  dirty: boolean;
}

export interface DraftCollection<TDraft, TChange = Partial<TDraft>, TServer = unknown> {
  /** 稳定引用：useSyncExternalStore 的 getSnapshot。 */
  snapshot(): DraftSnapshot<TDraft, TServer>;
  subscribe(listener: () => void): () => void;
  load(): Promise<void>;
  update(change: TChange): void;
  save(): Promise<boolean>;
  publish(): Promise<boolean>;
  retry(): void;
  cancel(): void;
}

function dirtyByValue<TDraft>(draft: TDraft, baseline: TDraft): boolean {
  return JSON.stringify(draft) !== JSON.stringify(baseline);
}

export function createDraftCollection<TDraft, TServer, TChange = Partial<TDraft>>(spec: DraftSpec<TDraft, TServer, TChange>): DraftCollection<TDraft, TChange, TServer> {
  const listeners = new Set<() => void>();
  let server: TServer | null = null;
  let draft: TDraft | null = null;
  let baseline: TDraft | null = null;
  // 当前 server / draft / baseline 所属的对象；写意图必须与它一致。
  let dataIdentity: string | null = null;
  // 首次渲染即视为加载中：避免挂载后的 useEffect 才开始 load 时闪一下空状态。
  let loading = true;
  let saving = false;
  let publishing = false;
  let validationError: string | null = null;
  let loads: OriginLoadResults = {};
  let generation = 0;
  let current: DraftSnapshot<TDraft, TServer>;
  let revision = 0;

  const errorOf = (): ConsoleError | undefined => declaredErrors(resolveLoadErrors(loads), [spec.collection])[spec.collection];

  const currentIdentity = (): string | null => spec.identity?.() ?? null;

  /** 丢弃数据但保留加载 / 保存的进行中状态：换对象时由 load 调用。 */
  function discardData(): void {
    server = null;
    draft = null;
    baseline = null;
    loads = {};
  }

  function recompute(): void {
    const loadError = errorOf();
    // 翻译在渲染期完成：snapshot 只在状态变更时重算，不持有翻译后的常量。
    const error = validationError ?? (loadError ? describeConsoleError(loadError) : null);
    current = {
      server,
      draft,
      baseline,
      origin: resolveOrigins(emptyOrigins(), loads)[spec.collection],
      errors: declaredErrors(resolveLoadErrors(loads), [spec.collection]),
      error,
      loading,
      saving,
      publishing,
      dirty: draft && baseline ? (spec.dirty ?? dirtyByValue)(draft, baseline) : false,
    };
  }

  function publishChange(): void {
    recompute();
    for (const listener of listeners) listener();
  }

  function setLoadResult(status: "fulfilled" | "rejected", value: unknown): void {
    const result = status === "fulfilled"
      ? { status: "fulfilled" as const, value }
      : { status: "rejected" as const, reason: value };
    loads = { [spec.collection]: result } as OriginLoadResults;
  }

  function apply(next: TServer, submittedRevision: number): void {
    server = next;
    baseline = spec.project(next);
    if (revision === submittedRevision) draft = baseline;
    setLoadResult("fulfilled", next);
    validationError = null;
  }

  recompute();

  return {
    snapshot: () => current,
    subscribe(listener) {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },

    async load() {
      const mine = ++generation;
      const identity = currentIdentity();
      if (identity !== dataIdentity) {
        // 换对象：旧对象的基准与草稿都不属于当前集合，连同旧错误一起丢弃再装载。
        discardData();
        dataIdentity = identity;
      }
      loading = true;
      validationError = null;
      publishChange();
      try {
        const next = await spec.load();
        if (mine !== generation || identity !== currentIdentity()) return;
        if (next === null) {
          discardData();
        } else {
          server = next;
          baseline = spec.project(next);
          draft = baseline;
          setLoadResult("fulfilled", next);
        }
      } catch (reason) {
        if (mine !== generation || identity !== currentIdentity()) return;
        // 读取失败保留上一次草稿与基准；错误归属本集合，其余集合不受影响。
        setLoadResult("rejected", reason);
      } finally {
        // 旧 generation 不得释放新装载持有的 loading 租约。
        if (mine === generation) {
          loading = false;
          publishChange();
        }
      }
    },

    update(change) {
      if (!draft || currentIdentity() !== dataIdentity) return;
      revision++;
      draft = spec.patch(draft, change);
      validationError = null;
      publishChange();
    },

    async save() {
      if (saving || publishing || loading || draft === null || server === null) return false;
      const initial = { draft, server };
      // 写意图绑定装载时的对象：对象已切换时，旧草稿不得写进新对象。
      if (currentIdentity() !== dataIdentity) return false;
      const invalid = spec.validate?.(initial.draft) ?? null;
      if (invalid) {
        validationError = invalid;
        publishChange();
        return false;
      }
      const submitted = initial.draft;
      const at = initial.server;
      const mine = generation;
      const identity = dataIdentity;
      const submittedRevision = revision;
      saving = true;
      validationError = null;
      publishChange();
      try {
        const result = await spec.write(submitted, at);
        if (!result.ok) {
          // 写模块已经 notify 失败；这里不写内联 error，避免 toast + 段落双重报错。
          return false;
        }
        if (mine === generation && identity === currentIdentity()) apply(result.value, submittedRevision);
        return true;
      } catch {
        // adapter 也可能以 throw 传递写意图失败；同样只由写模块的 toast 报告。
        return false;
      } finally {
        saving = false;
        publishChange();
      }
    },

    async publish() {
      if (!draft || !server || loading || saving || publishing || !spec.publish) return false;
      if (currentIdentity() !== dataIdentity) return false;
      const blocked = spec.publishGuard?.(draft, baseline ?? draft) ?? null;
      if (blocked) {
        validationError = blocked;
        publishChange();
        return false;
      }
      const at = server;
      const mine = generation;
      const identity = dataIdentity;
      const submittedRevision = revision;
      publishing = true;
      validationError = null;
      publishChange();
      try {
        const result = await spec.publish(draft, at);
        if (!result.ok) return false;
        if (mine === generation && identity === currentIdentity()) apply(result.value, submittedRevision);
        return true;
      } catch {
        return false;
      } finally {
        publishing = false;
        publishChange();
      }
    },

    cancel() { generation++; loading = false; publishChange(); },

    retry() {
      void this.load();
    },
  };
}
