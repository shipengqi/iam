import { t } from "./i18n/index.ts";
// C5 核心：管理端写事务深模块。
// module 只持有 spec（intent / 参数 / refresh / localOnly）并校验登录状态；真正的执行
// 交给 HttpWritePort；未登录或未实现的操作直接拒绝。
// 通知、失效、返回值与机器码在此统一产出，adapter 不得各自决定。

import { INTENTS } from "./admin-contract.generated.ts";
import type {
  AdminWriteModule,
  HttpWritePort,
  WriteEffects,
  WriteIntent,
  WriteParams,
  WriteResult,
  WriteSpec,
} from "./write-ports.ts";
import { beginWrite, endWrite } from "./write-pending.ts";
import { describeConsoleError, toConsoleError } from "./console-error.ts";
import { buildWriteSpec, invalidatedCollections } from "./write-registry.ts";

export type {
  AdminWriteModule,
  Notice,
  NoticeTone,
  OneTimeCredential,
  WriteEffects,
  WriteResult,
  WriteSpec,
} from "./write-ports.ts";

function codeOf(error: unknown, intent: string): string {
  return toConsoleError(error, `${intent}.FAILED`).code;
}

function messageOf(error: unknown): string {
  return describeConsoleError(toConsoleError(error));
}

export interface AdminWriteDeps {
  /** 登录状态 seam：只回答「能否发起写」，不参与领域规则。 */
  isConnected: () => boolean;
  effects: WriteEffects;
  http: HttpWritePort;
}

export function createAdminWriteModule({ isConnected: connected, effects, http }: AdminWriteDeps): AdminWriteModule {
  async function execute(spec: WriteSpec): Promise<WriteResult> {
    beginWrite(spec);
    try {
      if (!connected()) throw { code: "LOGIN_REQUIRED", message: t("error.signInFirst") };
      if (INTENTS[spec.intent].localOnly || spec.localOnly) {
        throw { code: "FEATURE_UNAVAILABLE", message: spec.gapMessage ?? (spec.label + t("common.featureUnavailableSuffix")) };
      }
      const value = await http.perform(spec);
      if (spec.refresh === "server") effects.invalidate(invalidatedCollections(spec.intent), value);
      const credential = spec.onCredential ? spec.onCredential(value) : null;
      const message = spec.label + t("audit.success");
      const code = spec.intent + ".OK";
      effects.notify({ text: message, tone: "success", code });
      if (credential) effects.revealCredential(credential);
      return { ok: true, code, message, value, credential };
    } catch (error) {
      const code = codeOf(error, spec.intent);
      const message = messageOf(error);
      if (spec.intent === "ROLE_PERMISSIONS_SET" && code === "CONFLICT") {
        effects.invalidate(invalidatedCollections(spec.intent));
      }
      effects.notify({ text: `${spec.label}失败：${message}`, tone: "error", code });
      return { ok: false, code, message, value: null, credential: null };
    } finally {
      endWrite(spec);
    }
  }

  function write<K extends WriteIntent>(intent: K, params: WriteParams[K]): Promise<WriteResult> {
    return execute(buildWriteSpec(intent, params));
  }

  return { write, execute };
}
