// 测试 adapter：AuthOperations 的内存实现。可编程 script + setNext，记录调用序列。
// 与 SdkAuthOperations 构成真 seam：核心状态机只依赖 port，不感知二者差异。

import type { AuthOperations, LoginOutcome, MfaChallenge, MfaVerifyResult, PasskeyCeremony, WebAuthnCredentialView } from "./ports.ts";

export interface MemoryAuthOperations extends AuthOperations {
  calls: string[];
  setNext(kind: string, result: unknown): void;
}

type Script = Partial<Record<keyof AuthOperations, unknown>>;

function isErrorLike(value: unknown): value is Error {
  return value instanceof Error;
}

export function createMemoryOperations(script: Script = {}): MemoryAuthOperations {
  const calls: string[] = [];
  const once = new Map<string, unknown>();
  const hasOwn = (object: object, key: string): boolean => Object.prototype.hasOwnProperty.call(object, key);

  async function resolve<T>(kind: keyof AuthOperations, fallback: T, args: unknown[]): Promise<T> {
    calls.push([kind, ...args.map((arg) => String(arg))].join("|"));
    const useOnce = once.has(kind);
    const source: unknown = useOnce ? once.get(kind) : hasOwn(script, kind) ? script[kind] : undefined;
    if (useOnce) once.delete(kind);

    if (source === undefined && !useOnce && !hasOwn(script, kind)) return fallback;
    if (isErrorLike(source)) throw source;
    if (typeof source === "function") {
      const produced = await (source as (...values: unknown[]) => unknown)(...args);
      if (isErrorLike(produced)) throw produced;
      return (produced ?? fallback) as T;
    }
    return source as T;
  }

  const operations: MemoryAuthOperations = {
    calls,
    setNext(kind: string, result: unknown): void {
      once.set(kind, result);
    },
    login: (input) => resolve<LoginOutcome>("login", { challenge: null }, [
      input.identifier, input.password, ...(input.captcha ? [input.captcha.id] : []),
    ]),
    ssoLogin: (input) => resolve<LoginOutcome>("ssoLogin", { challenge: null }, [
      input.identifier, input.password, ...(input.captcha ? [input.captcha.id] : []),
    ]),
    forgotPassword: async (identifier, captcha) => {
      await resolve<void>("forgotPassword", undefined, [
        identifier, ...(captcha ? [captcha.id] : []),
      ]);
    },
    resetPassword: async (token, password) => {
      await resolve<void>("resetPassword", undefined, [token, password]);
    },
    verifyEmail: async (token) => {
      await resolve<void>("verifyEmail", undefined, [token]);
    },
    resendEmailVerification: async (identifier) => {
      await resolve<void>("resendEmailVerification", undefined, [identifier]);
    },
    register: async (input) => {
      await resolve<void>("register", undefined, [input.password]);
    },
    verifyMfa: async (code, challenge: MfaChallenge) =>
      resolve<MfaVerifyResult>("verifyMfa", { ok: true }, [code, challenge.token]),
    mfaEnroll: (challengeToken) => resolve("mfaEnroll", {
      secret: "JBSWY3DPEHPK3PXP", provision_uri: "otpauth://totp/test", recovery_codes: ["AAAA-BBBB"],
    }, [challengeToken]),
    mfaConfirm: (code, challengeToken) => resolve("mfaConfirm", {}, [code, challengeToken]),
    authorizeURL: () => resolve<string>("authorizeURL", "https://id.test/oauth2/authorize?pkce=1", []),
    webAuthnLoginBegin: (identifier) => resolve("webAuthnLoginBegin", { session_id: "s_login", options: { challenge: "c" } }, [identifier]),
    webAuthnLoginFinish: async (sessionID, credential) => {
      await resolve<void>("webAuthnLoginFinish", undefined, [sessionID, credential]);
    },
    webAuthnRegisterBegin: () => resolve("webAuthnRegisterBegin", { session_id: "s_register", options: { challenge: "c" } }, []),
    webAuthnRegisterFinish: async (sessionID, credential) => {
      await resolve<void>("webAuthnRegisterFinish", undefined, [sessionID, credential]);
    },
    webAuthnCredentials: () => resolve("webAuthnCredentials", { credentials: [] as WebAuthnCredentialView[] }, []),
    webAuthnDeleteCredential: async (id) => {
      await resolve<void>("webAuthnDeleteCredential", undefined, [id]);
    },
    passkey: (options, kind: PasskeyCeremony) => resolve("passkey", { id: "credential-1" }, [kind, options]),
  };
  return operations;
}
