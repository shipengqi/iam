// 纯 PKCE 算法与一次性会话：S256、字节长度、存储键命名只在这里定义一次。
// 模块不碰任何具体存储；宿主应用各自注入 adapter。

export interface PKCE {
  verifier: string;
  challenge: string;
  state: string;
  nonce: string;
}

export function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function randomURL(byteLength: number): string {
  return base64url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

/** S256：challenge = BASE64URL(SHA-256(ASCII(verifier)))。 */
export async function challengeFor(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return base64url(new Uint8Array(digest));
}

export async function createPKCE(): Promise<PKCE> {
  const verifier = randomURL(32);
  return {
    verifier,
    challenge: await challengeFor(verifier),
    state: randomURL(16),
    nonce: randomURL(16),
  };
}

/** 每个 owner 一套键：同源部署的多个应用不会覆盖彼此的授权槽位。 */
export interface PKCEKeys {
  verifier: string;
  state: string;
  nonce: string;
}

export function pkceKeys(owner: string): PKCEKeys {
  const prefix = `iam_pkce_${owner}`;
  return {
    verifier: `${prefix}_verifier`,
    state: `${prefix}_state`,
    nonce: `${prefix}_nonce`,
  } as const;
}

export interface PKCEStorage {
  get(key: string): string | null;
  set(key: string, value: string): void;
  remove(key: string): void;
}

export interface PKCESession {
  readonly keys: PKCEKeys;
  /** 生成并落盘；返回的参数只含 challenge，verifier 不进 URL。 */
  begin(): Promise<PKCE>;
  /** 校验 state 后一次性取回 verifier/nonce；无论成败都不留下可重放的凭据。 */
  take(state: string): { verifier: string; nonce: string } | null;
  /** 只取 nonce（SDK 直接模式换 token 时用），同样一次性。 */
  takeNonce(): string | null;
  clear(): void;
}

export function createPKCESession(keys: PKCEKeys, storage: PKCEStorage): PKCESession {
  const clear = () => {
    storage.remove(keys.verifier);
    storage.remove(keys.state);
    storage.remove(keys.nonce);
  };
  return {
    keys,
    async begin() {
      const params = await createPKCE();
      storage.set(keys.verifier, params.verifier);
      storage.set(keys.state, params.state);
      storage.set(keys.nonce, params.nonce);
      return params;
    },
    take(state) {
      const expected = storage.get(keys.state);
      if (!state || !expected || state !== expected) return null;
      const verifier = storage.get(keys.verifier);
      const nonce = storage.get(keys.nonce);
      clear(); // 先清后用：verifier / state 只能消费一次。
      return verifier && nonce ? { verifier, nonce } : null;
    },
    takeNonce() {
      const nonce = storage.get(keys.nonce);
      storage.remove(keys.nonce);
      return nonce;
    },
    clear,
  };
}
