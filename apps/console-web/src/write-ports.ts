// C5 内部 port 与共享类型。纯 TS，无运行时 import。

export type NoticeTone = "info" | "success" | "error";

export interface Notice {
  text: string;
  tone: NoticeTone;
  code: string;
}

export interface OneTimeCredential {
  label: string;
  value: string;
  hint: string;
}

/** action 唯一需要构造的东西：领域意图。 */
export interface WriteSpec<T> {
  intent: string;
  label: string;
  live: (() => Promise<T>) | null;
  applyLocal: () => T;
  onCredential?: (value: T) => OneTimeCredential | null;
  refresh: "server" | "none";
  /** 设计 §2.3：testProvider 等可保留自定义缺口文案，默认用统一文案。 */
  gapMessage?: string;
}

export type WriteMode = "live" | "local-gap" | "demo";

export type WriteResult<T> =
  | { ok: true; mode: WriteMode; code: string; message: string; value: T; credential: OneTimeCredential | null }
  | { ok: false; mode: WriteMode; code: string; message: string; value: null; credential: null };

/** 内部 port：模式来源。生产 adapter = consoleMode；测试 adapter = MemoryModeSource。 */
export interface WriteModeSource {
  connected(): boolean;
}

/** 内部 port：副作用。生产 adapter = ConsoleEffects；测试 adapter = MemoryEffects。 */
export interface WriteEffects {
  notify(n: Notice): void;
  invalidate(): void;
  revealCredential(c: OneTimeCredential): void;
}

/** 唯一外部 seam。 */
export interface AdminWriteModule {
  execute<T>(spec: WriteSpec<T>): Promise<WriteResult<T>>;
}
