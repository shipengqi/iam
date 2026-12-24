// OAuth2 授权同意页控制器：框架无关状态机，隔离 URL 参数读取与浏览器重定向副作用。

import { readIAMError, type ConsentChallengeView, type IAMClient } from "@iam/sdk-js";

export interface ConsentState {
  loading: boolean;
  busy: boolean;
  error: string | null;
  challenge: ConsentChallengeView | null;
  selected: string[];
}

export interface ConsentEffects {
  assign(url: string): void;
}

export interface ConsentController {
  readonly state: ConsentState;
  subscribe(listener: () => void): () => void;
  load(token: string): Promise<void>;
  toggleScope(code: string): void;
  decide(approved: boolean): Promise<void>;
}

/** 从托管同意页 URL 查询串读取 auth-service 签发的一次性 token。 */
export function readConsentToken(search: string): string {
  const params = new URLSearchParams(search);
  return (params.get("token") || "").trim();
}

export function createConsentController(
  client: IAMClient,
  effects: ConsentEffects,
): ConsentController {
  let state: ConsentState = {
    loading: false,
    busy: false,
    error: null,
    challenge: null,
    selected: [],
  };
  let activeToken = "";
  const listeners = new Set<() => void>();

  function patch(next: Partial<ConsentState>): void {
    state = { ...state, ...next };
    for (const listener of [...listeners]) listener();
  }

  return {
    get state(): ConsentState {
      return state;
    },
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    async load(token: string): Promise<void> {
      activeToken = token.trim();
      if (!activeToken) {
        patch({ loading: false, challenge: null, selected: [], error: "缺少授权事务参数 token" });
        return;
      }
      patch({ loading: true, error: null });
      try {
        const challenge = await client.getConsentChallenge(activeToken);
        patch({
          loading: false,
          challenge,
          selected: challenge.scopes.map((s) => s.code),
        });
      } catch (err) {
        patch({
          loading: false,
          challenge: null,
          error: readIAMError(err, "CONSENT_LOAD_FAILED", "无法加载授权详情，请重新发起登录").message,
        });
      }
    },
    toggleScope(code: string): void {
      if (code === "openid") return;
      const next = state.selected.includes(code)
        ? state.selected.filter((item) => item !== code)
        : [...state.selected, code];
      patch({ selected: next });
    },
    async decide(approved: boolean): Promise<void> {
      if (!activeToken || state.busy) return;
      patch({ busy: true, error: null });
      try {
        const res = await client.submitConsent({
          token: activeToken,
          approved,
          ...(approved ? { scopes: state.selected } : {}),
        });
        if (res.redirect_url) {
          effects.assign(res.redirect_url);
        }
      } catch (err) {
        patch({ error: readIAMError(err, "CONSENT_FAILED", "提交授权决定失败，请重试").message });
      } finally {
        patch({ busy: false });
      }
    },
  };
}
