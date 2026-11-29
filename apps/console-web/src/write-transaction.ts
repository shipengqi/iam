// C5 核心：管理端写事务深模块。
// module 只持有 spec（intent / 参数 / refresh / localOnly）并仲裁模式；真正的执行
// 交给两个 WritePort adapter——live 用 HttpWritePort，demo / local-gap 用 LocalWritePort。
// 通知、失效、返回值与机器码在此统一产出，adapter 不得各自决定。

import type {
  AdminWriteModule,
  HttpWritePort,
  LocalWritePort,
  WriteEffects,
  WriteMode,
  WriteModeSource,
  WriteResult,
  WriteSpec,
} from "./write-ports.ts";

export type {
  AdminWriteModule,
  Notice,
  NoticeTone,
  OneTimeCredential,
  WriteEffects,
  WriteMode,
  WriteModeSource,
  WriteResult,
  WriteSpec,
} from "./write-ports.ts";

const FALLBACK_MESSAGE = "操作失败，请重试";

function codeOf(error: unknown, intent: string): string {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string" && code.length > 0) return code;
  }
  return `${intent}.FAILED`;
}

function messageOf(error: unknown): string {
  if (error instanceof Error && error.message) return error.message;
  if (error !== null && typeof error === "object" && "message" in error) {
    const message = (error as { message?: unknown }).message;
    if (typeof message === "string" && message) return message;
  }
  return FALLBACK_MESSAGE;
}

export interface AdminWriteDeps {
  mode: WriteModeSource;
  effects: WriteEffects;
  http: HttpWritePort;
  local: LocalWritePort;
}

export function createAdminWriteModule({ mode, effects, http, local }: AdminWriteDeps): AdminWriteModule {
  async function execute(spec: WriteSpec): Promise<WriteResult> {
    // live 只属于「有后端端点」的意图；local-only 在已连接时仍是 local-gap。
    const currentMode: WriteMode = mode.connected() ? (spec.localOnly ? "local-gap" : "live") : "demo";
    const successCode = `${spec.intent}.${currentMode === "live" ? "OK" : currentMode === "local-gap" ? "LOCAL_GAP" : "DEMO_OK"}`;
    try {
      if (currentMode === "live") {
        // HttpWritePort 是唯一调用服务端的地方；返回值与机器码必须原样保留。
        const value = await http.perform(spec);
        if (spec.refresh === "server") effects.invalidate();
        const credential = spec.onCredential ? spec.onCredential(value) : null;
        const message = `${spec.label}成功`;
        effects.notify({ text: message, tone: "success", code: successCode });
        if (credential) effects.revealCredential(credential);
        return { ok: true, mode: currentMode, code: successCode, message, value, credential };
      }

      // demo / local-gap 只更新本地视图，不触发服务端重载；绝不伪造一次性明文。
      const value = local.perform(spec);
      const message = currentMode === "local-gap"
        ? spec.gapMessage ?? `${spec.label}：后端尚未提供该接口，已更新本地视图`
        : `${spec.label}成功`;
      effects.notify({
        text: message,
        tone: currentMode === "local-gap" ? "info" : "success",
        code: successCode,
      });
      return { ok: true, mode: currentMode, code: successCode, message, value, credential: null };
    } catch (error) {
      const code = codeOf(error, spec.intent);
      const message = messageOf(error);
      effects.notify({ text: `${spec.label}失败：${message}`, tone: "error", code });
      return { ok: false, mode: currentMode, code, message, value: null, credential: null };
    }
  }

  return { execute };
}
