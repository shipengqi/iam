import { t } from "./i18n/index.ts";
import { INTENTS, ROUTES, path } from "./admin-contract.generated.ts";
import { describeConsoleError, toConsoleError } from "./console-error.ts";
import { WRITE_REGISTRY, type LiveIntentEntry } from "./write-registry.ts";
import type { AdminWriteModule, HttpTransport, WriteEffects, WriteIntent, WriteParams, WriteResult } from "./write-ports.ts";

export type { AdminWriteModule, Notice, NoticeTone, OneTimeCredential, WriteEffects, WriteResult } from "./write-ports.ts";

export interface AdminWriteDeps {
  isConnected: () => boolean;
  effects: WriteEffects;
  transport: HttpTransport;
}

export function createAdminWriteModule({ isConnected, effects, transport }: AdminWriteDeps): AdminWriteModule {
  const counts = new Map<string, number>();
  const listeners = new Set<() => void>();
  let total = 0;
  const subscribe = (listener: () => void) => { listeners.add(listener); return () => { listeners.delete(listener); }; };
  function isPending(intent?: WriteIntent, target?: string): boolean {
    const key = intent && target ? `intent-target:${intent}:${target}` : intent ? `intent:${intent}` : target ? `target:${target}` : null;
    return key ? (counts.get(key) ?? 0) > 0 : total > 0;
  }
  function change(intent: WriteIntent, target: string | null, delta: number) {
    const keys = [`intent:${intent}`, ...(target ? [`target:${target}`, `intent-target:${intent}:${target}`] : [])];
    for (const key of keys) {
      const next = (counts.get(key) ?? 0) + delta;
      if (next) counts.set(key, next); else counts.delete(key);
    }
    total += delta;
    for (const listener of listeners) listener();
  }
  async function write<K extends WriteIntent>(intent: K, rawParams: WriteParams[K]): Promise<WriteResult> {
    const decl = INTENTS[intent];
    // Registry is exhaustive; narrowing the generic lookup preserves its matching parameter type.
    const entry = WRITE_REGISTRY[intent] as LiveIntentEntry<K> & { gapMessage?: () => string };
    const target = entry.target?.(rawParams) || null;
    let label: string = decl.label;
    change(intent, target, 1);
    try {
      label = entry.label ? entry.label(rawParams) : decl.label;
      if (!isConnected()) throw { code: "LOGIN_REQUIRED", message: t("error.signInFirst") };
      const params = entry.prepare ? entry.prepare(rawParams) : rawParams;
      label = entry.label ? entry.label(params) : decl.label;
      if (decl.localOnly) throw { code: "FEATURE_UNAVAILABLE", message: entry.gapMessage?.() ?? (label + t("common.featureUnavailableSuffix")) };
      const routeID = decl.routeID;
      if (!routeID || !entry.request) throw new Error(`no write binding for intent ${intent}`);
      const req = entry.request(params);
      const init: RequestInit = { method: ROUTES[routeID].method };
      if (req.body !== undefined) init.body = JSON.stringify(req.body);
      const value = await transport(path(routeID, req.vars ?? {}), init);
      if (decl.refresh === "server") effects.invalidate(entry.invalidates, value);
      const credential = entry.onCredential?.(value, params) ?? null;
      const message = label + t("audit.success");
      const code = intent + ".OK";
      effects.notify({ text: message, tone: "success", code });
      if (credential) effects.revealCredential(credential);
      return { ok: true, code, message, value, credential };
    } catch (error) {
      const parsed = toConsoleError(error, `${intent}.FAILED`);
      const code = parsed.code;
      const message = describeConsoleError(parsed);
      if (intent === "ROLE_PERMISSIONS_SET" && code === "CONFLICT") effects.invalidate(entry.invalidates);
      effects.notify({ text: `${label}失败：${message}`, tone: "error", code });
      return { ok: false, code, message, value: null, credential: null };
    } finally { change(intent, target, -1); }
  }
  return { write, subscribe, isPending };
}
