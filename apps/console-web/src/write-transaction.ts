// C5 核心：管理端写事务深模块。模式仲裁、失效、通知、返回值与机器码都收在此处。
// 纯 TS 零运行时依赖；IAMError 只做结构化读取（{code,message}）。

import type {
  AdminWriteModule,
  Notice,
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

export function createAdminWriteModule(mode: WriteModeSource, effects: WriteEffects): AdminWriteModule {
  async function execute<T>(spec: WriteSpec<T>): Promise<WriteResult<T>> {
    const currentMode: WriteMode = mode.connected() ? (spec.live ? "live" : "local-gap") : "demo";
    const successCode = `${spec.intent}.${currentMode === "local-gap" ? "LOCAL_GAP" : currentMode === "demo" ? "DEMO_OK" : "OK"}`;
    try {
      if (currentMode === "live") {
        // 有 live 端点时返回值必须保留；refresh 是声明，不是调用方分支。
        const value = await (spec.live as () => Promise<T>)();
        if (spec.refresh === "server") effects.invalidate();
        const credential = spec.onCredential ? spec.onCredential(value) : null;
        const message = `${spec.label}成功`;
        const notice: Notice = { text: message, tone: "success", code: successCode };
        effects.notify(notice);
        if (credential) effects.revealCredential(credential);
        return { ok: true, mode: currentMode, code: successCode, message, value, credential };
      }

      // local-gap / demo 只更新本地视图，不触发服务端重载；绝不伪造明文。
      const value = spec.applyLocal();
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

const _contract: (mode: WriteModeSource, effects: WriteEffects) => AdminWriteModule = createAdminWriteModule;
void _contract;
