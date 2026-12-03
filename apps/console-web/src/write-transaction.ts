// C5 核心：管理端写事务深模块。
// module 只持有 spec（intent / 参数 / refresh / localOnly）并仲裁模式；真正的执行
// 交给两个 WritePort adapter——live 用 HttpWritePort，demo / local-gap 用 LocalWritePort。
// 通知、失效、返回值与机器码在此统一产出，adapter 不得各自决定。

import { INTENTS } from "./admin-contract.generated.ts";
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
import { toConsoleError } from "./console-error.ts";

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

function codeOf(error: unknown, intent: string): string {
  return toConsoleError(error, `${intent}.FAILED`).code;
}

function messageOf(error: unknown): string {
  return toConsoleError(error).message;
}

export interface AdminWriteDeps {
  mode: WriteModeSource;
  effects: WriteEffects;
  http: HttpWritePort;
  local: LocalWritePort;
}

export function createAdminWriteModule({ mode, effects, http, local }: AdminWriteDeps): AdminWriteModule {
  async function execute(spec: WriteSpec): Promise<WriteResult> {
    // 生成契约是 localOnly 的真相源：即使 spec 被手工构造为 false，
    // 契约里的 local-only 意图也绝不路由到 HTTP 端口；spec 标志仍可让
    // 调用方把 live 意图降级为 local-gap（现有 fixture 依赖此行为）。
    const localOnly: boolean = INTENTS[spec.intent].localOnly || spec.localOnly;
    const currentMode: WriteMode = mode.connected() ? (localOnly ? "local-gap" : "live") : "demo";
    const successCode = `${spec.intent}.${currentMode === "live" ? "OK" : currentMode === "local-gap" ? "LOCAL_GAP" : "DEMO_OK"}`;
    try {
      // localOnly 意图由生成判别式拦在 local-gap，HTTP 端口无需 default:throw。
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
