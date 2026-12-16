// OIDC token 会话深模块：刷新算法与并发去重收口在此，app 只提供存储适配与
// 「凭证彻底失效 → 重新登录」回调。
//
// 为什么在 SDK 而不是每个 app 自己写：
//  1. refresh token 是一次性轮换的（服务端 Take 后旧 token 立即作废），
//     「刷新成功 → 立刻写回新 token」必须原子绑定，漏写回一次就永久失效；
//  2. 多个并发请求同时 401 时只能有一个发起 refresh，其余复用结果，
//     否则轮换 token 互相踩踏（replay 检测会把用户踢下线）；
//  3. 凭证失效（401）与服务暂不可用（503）语义必须分开。

import { IAMError, readIAMError, requestEnvelope, requestRawResponse, type EnvelopeRequestInput } from "./envelope.ts";
import { isAuthenticationFailure, isCredentialFailure } from "./error-code.ts";
import type { TokenSet } from "./oauth.ts";
import type { IAMClient } from "./client.ts";

/** app 持有的 token 快照（与后端 TokenSet 解耦，app 可自定义存储）。 */
export interface TokenSnapshot {
  accessToken: string;
  refreshToken: string;
  idToken?: string;
  /** 绝对过期时间（epoch ms）。 */
  expiresAt: number;
  /** 同一次刷新的稳定关联 ID；网络失败重试必须沿用，成功后清除。 */
  refreshRequestID?: string;
}

/** app 注入的存储适配：console 用 sessionStorage，其他 app 可用内存/安全存储。 */
export interface TokenStore {
  read(): TokenSnapshot | null;
  /** 写回新 token（含轮换后的 refresh token）；实现必须保证写入成功才返回。 */
  write(snapshot: TokenSnapshot): void;
  clear(): void;
}

export interface TokenSessionOptions {
  /** 提前刷新阈值：access token 剩余寿命 <= 此值时主动刷新（默认 60s）。 */
  skewMs?: number;
  /** 凭证彻底失效时的回调（清会话 + 跳登录页）；SDK 不管 UI 导航。 */
  onExpired?: () => void;
}

/** 把服务端 TokenSet 合并进旧快照（refresh 响应可能不带 id_token/scope）。 */
export function mergeTokenSet(previous: TokenSnapshot | null, tokens: TokenSet, now: number): TokenSnapshot {
  if (!tokens.access_token) {
    throw new IAMError("token response missing access_token", "TOKEN_EXCHANGE_FAILED");
  }
  return {
    accessToken: tokens.access_token,
    // 轮换响应必须带新 refresh token；缺失时保留旧值会导致下次 replay——
    // 宁可让调用方明确失败，也不静默续用旧 token。
    refreshToken: tokens.refresh_token || "",
    idToken: tokens.id_token || previous?.idToken,
    expiresAt: now + Math.max(tokens.expires_in, 0) * 1000,
  };
}

/** 刷新时「凭证彻底失效」类错误：清本地 + 跳登录。
 * 判定由 error-code module 统一拥有：语义优先，未知 code 看 HTTP 401。 */
function newRequestID(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return crypto.randomUUID();
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
}

export class TokenSession {
  private readonly client: IAMClient;
  private readonly store: TokenStore;
  private readonly skewMs: number;
  private readonly onExpired?: () => void;
  /** 并发刷新的单飞 promise；null 表示当前无刷新在进行。 */
  private inFlight: Promise<TokenSnapshot> | null = null;
  /** 会话代际：每次 expire() 递增；刷新在异步边界前后比对，防止复活已登出会话。 */
  private generation = 0;

  constructor(client: IAMClient, store: TokenStore, options: TokenSessionOptions = {}) {
    this.client = client;
    this.store = store;
    this.skewMs = options.skewMs ?? 60_000;
    this.onExpired = options.onExpired;
  }

  /** 当前 access token（临期则刷新）；无会话返回空串。 */
  async accessToken(): Promise<string> {
    const snapshot = this.store.read();
    if (!snapshot) return "";
    if (snapshot.expiresAt - Date.now() > this.skewMs && snapshot.accessToken) {
      return snapshot.accessToken;
    }
    if (!snapshot.refreshToken) {
      this.expire();
      return "";
    }
    return (await this.refresh()).accessToken;
  }

  /** 强制刷新（401 后调用）。并发调用共享同一次轮换。 */
  refresh(): Promise<TokenSnapshot> {
    if (this.inFlight) return this.inFlight;
    const task = this.doRefresh().finally(() => {
      // expire() 会丢弃旧 inFlight；只有仍是当前任务时才清空，避免误清后续刷新。
      if (this.inFlight === task) this.inFlight = null;
    });
    this.inFlight = task;
    return task;
  }

  private async doRefresh(): Promise<TokenSnapshot> {
    const generation = this.generation;
    let current = this.store.read();
    if (!current?.refreshToken) {
      this.expire();
      throw new IAMError("no refresh token in session", "UNAUTHORIZED");
    }
    // 先持久化 request_id：响应丢失后的重试必须带同一个 ID，才能命中服务端
    // 30 秒提交结果回取，而不是用已消费的 refresh token 再轮换一次。
    const requestID = current.refreshRequestID ?? newRequestID();
    if (!current.refreshRequestID) {
      this.store.write({ ...current, refreshRequestID: requestID });
      current = { ...current, refreshRequestID: requestID };
    }
    let tokens: TokenSet;
    try {
      tokens = await this.client.refreshToken(current.refreshToken, requestID, current.idToken);
    } catch (err) {
      // 503 / 网络故障：保留本地 token 与 request_id，不触发重登——稍后重试仍可恢复。
      // 凭证失效（含 OAuth invalid_grant 映射后的 UNAUTHORIZED 与 401 变体）才清本地。
      // 刷新期间已被登出（代际变化）则不再重复 expire/onExpired。
      if (this.generation === generation && isCredentialFailure(readIAMError(err, "AUTH_FAILED", ""))) this.expire();
      throw err;
    }
    if (this.generation !== generation) {
      // 刷新在途时会话被 expire（登出 / 失效）：丢弃轮换结果，不写回，避免复活已登出会话。
      throw new IAMError("session invalidated during refresh", "UNAUTHORIZED");
    }
    const next = mergeTokenSet(current, tokens, Date.now());
    next.refreshRequestID = undefined;
    if (!next.refreshToken) {
      // 服务端未返回新 refresh token：轮换链已断，明确失效而非静默续用旧值。
      this.expire();
      throw new IAMError("refresh response missing new refresh token", "UNAUTHORIZED");
    }
    // 写回与刷新在同一临界段：写入失败时抛错，绝不返回未持久化的新 token。
    this.store.write(next);
    return next;
  }

  /**
   * 带 Bearer 的 Envelope 请求；收到 401 时强制刷新并重试一次。
   * 重试仍失败则按错误语义传播（凭证失效已触发 onExpired）。
   */
  async request<T>(url: string, init: RequestInit | undefined, headers: HeadersInit | undefined,
                   credentials?: RequestCredentials): Promise<T> {
    const token = await this.accessToken();
    if (!token) throw new IAMError("not authenticated", "UNAUTHORIZED");
    const doRequest = (access: string) => {
      const h = new Headers(headers);
      h.set("Authorization", `Bearer ${access}`);
      const input: EnvelopeRequestInput = { url, headers: h, init, credentials };
      return requestEnvelope<T>(input);
    };
    try {
      return await doRequest(token);
    } catch (err) {
      // 401 家族由 error-code module 判定：已登记 code 看语义，未知 code 看 status。
      // 不再要求 code 恰好等于 UNAUTHORIZED——服务端 401 带变体也能刷新重试。
      if (!isAuthenticationFailure(readIAMError(err, "AUTH_FAILED", ""))) throw err;
      // 若并发请求已轮换出新 token 则直接复用，避免错峰 401 触发二次轮换。
      return doRequest(await this.recoverFromUnauthorized(token));
    }
  }

  /**
   * 带 Bearer 的原始响应请求（CSV / 附件导出）：成功体不是 Envelope，因此不解析。
   * token 获取、401 刷新重试与 request 完全同一套逻辑，避免导出路径绕过轮换单飞。
   */
  async requestRaw(url: string, init: RequestInit | undefined, headers: HeadersInit | undefined,
                   credentials?: RequestCredentials): Promise<Response> {
    const token = await this.accessToken();
    if (!token) throw new IAMError("not authenticated", "UNAUTHORIZED");
    const doRequest = (access: string) => {
      const h = new Headers(headers);
      h.set("Authorization", `Bearer ${access}`);
      const input: EnvelopeRequestInput = { url, headers: h, init, credentials };
      return requestRawResponse(input);
    };
    try {
      return await doRequest(token);
    } catch (err) {
      if (!isAuthenticationFailure(readIAMError(err, "AUTH_FAILED", ""))) throw err;
      return doRequest(await this.recoverFromUnauthorized(token));
    }
  }

  /**
   * 401 后的恢复：先比对 store 当前 token 与本次失败请求使用的 token。
   * 若已被其他并发请求刷新过，直接复用当前 token 重试；否则才强制刷新。
   * 会话已被清除时不触发刷新，直接按未认证失败。
   */
  private async recoverFromUnauthorized(usedToken: string): Promise<string> {
    const current = this.store.read();
    if (!current) throw new IAMError("not authenticated", "UNAUTHORIZED");
    if (current.accessToken && current.accessToken !== usedToken) {
      const token = await this.accessToken();
      if (!token) throw new IAMError("not authenticated", "UNAUTHORIZED");
      return token;
    }
    return (await this.refresh()).accessToken;
  }

  /** 清本地会话并通知 app 跳登录。 */
  expire(): void {
    this.invalidate();
    this.store.clear();
    this.onExpired?.();
  }

  /** Retire in-flight work without clearing a newly installed session. */
  invalidate(): void {
    this.generation++;
    // 旧刷新任务已失效，不再让后续调用复用；其 finally 不会误清新 inFlight。
    this.inFlight = null;
  }
}
