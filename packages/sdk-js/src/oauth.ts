import { IAMError } from "./envelope.ts";

/** OIDC token 响应（标准 OAuth2 字段）。 */
export interface TokenSet {
  access_token: string;
  token_type: string;
  expires_in: number;
  refresh_token?: string;
  id_token?: string;
  scope?: string;
}

/** Standard OAuth responses have top-level fields, including errors. */
export async function requestOAuth<T>(input: string | {url:string;headers?:HeadersInit;init?:RequestInit}, init?: RequestInit): Promise<T> {
 const url = typeof input === "string" ? input : input.url;
 const options = typeof input === "string" ? init : {...input.init, headers:input.headers};
 let response: Response;
 try {
  response = await fetch(url, options);
 } catch (cause) {
  // 网络层异常没有 OAuth 错误体；统一成可重试的“服务不可用”，不泄漏底层原文。
  throw new IAMError("网络请求失败，请稍后重试", "STATE_UNAVAILABLE", { cause });
 }
 const body = await response.json().catch(() => ({}));
 if (!response.ok || body.error) {
  const oauth = typeof body.error === "string" ? body.error : "invalid_response";
  const code = response.status >= 500 ? "STATE_UNAVAILABLE" : oauth === "invalid_grant" ? "UNAUTHORIZED" : oauth.toUpperCase();
  throw new IAMError(body.error_description || "OAuth request failed (" + response.status + ")", code, {oauth_error:oauth,http_status:response.status}, response.status);
 }
 if (!body || typeof body !== "object" || "data" in body) throw new IAMError("Invalid OAuth response", "INVALID_RESPONSE");
 return body as T;
}
function bytes(value: string): Uint8Array<ArrayBuffer> {
 if (!value || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error("Invalid base64url");
 const raw = atob(value.replace(/-/g,"+").replace(/_/g,"/") + "=".repeat((4-value.length%4)%4));
 return Uint8Array.from(raw, c => c.charCodeAt(0));
}

type SigningJWK = JsonWebKey & { kid?: string };
interface VerificationKeys { uri: string; keys: SigningJWK[] }
const KEY_TTL_MS = 300_000;
const keyCache = new Map<string, { expires: number; task: Promise<VerificationKeys> }>();
const keyReloads = new Map<string, Promise<VerificationKeys>>();
/** Clear verifier metadata, e.g. when isolating a new host/test session. */
export function clearIDTokenCache(): void { keyCache.clear(); keyReloads.clear(); }
const invalidIDToken = () => new IAMError("ID Token verification failed", "INVALID_ID_TOKEN");

async function loadKeys(uri: string): Promise<SigningJWK[]> {
 const jwks = await requestOAuth<{ keys: SigningJWK[] }>(uri);
 if (!Array.isArray(jwks.keys) || jwks.keys.some(k => !k || typeof k !== "object")) throw invalidIDToken();
 return jwks.keys;
}

function verificationKeys(issuer: string): Promise<VerificationKeys> {
 const cached = keyCache.get(issuer);
 if (cached && cached.expires > Date.now()) return cached.task;
 const task = (async () => {
  const discovery = await requestOAuth<{ issuer: string; jwks_uri: string }>(issuer + "/.well-known/openid-configuration");
  if (discovery.issuer !== issuer || typeof discovery.jwks_uri !== "string" || new URL(discovery.jwks_uri).origin !== new URL(issuer).origin) throw invalidIDToken();
  return { uri: discovery.jwks_uri, keys: await loadKeys(discovery.jwks_uri) };
 })();
 if (keyCache.size >= 64) keyCache.delete(keyCache.keys().next().value!);
 keyCache.set(issuer, { expires: Date.now() + KEY_TTL_MS, task });
 void task.catch(() => { if (keyCache.get(issuer)?.task === task) keyCache.delete(issuer); });
 return task;
}

function reloadKeys(issuer: string, uri: string): Promise<VerificationKeys> {
 const pending = keyReloads.get(issuer);
 if (pending) return pending;
 const task = loadKeys(uri).then(keys => {
  const value = { uri, keys };
  keyCache.set(issuer, { expires: Date.now() + KEY_TTL_MS, task: Promise.resolve(value) });
  return value;
 }).finally(() => { keyReloads.delete(issuer); });
 keyReloads.set(issuer, task);
 return task;
}
/** Verify with the configured issuer and RP, including the original nonce. */
export async function verifyIDToken(token: string, issuer: string, clientID: string, nonce?: string): Promise<Record<string, unknown>> {
 const invalid = invalidIDToken;
 try {
 if (typeof token !== "string" || !issuer || !clientID) throw invalid();
 const parts = token.split("."); if(parts.length !== 3) throw invalid();
 let header: any, claims: any;
 try { header = JSON.parse(new TextDecoder().decode(bytes(parts[0]))); claims = JSON.parse(new TextDecoder().decode(bytes(parts[1]))); } catch { throw invalid(); }
 if (!header || !claims || typeof header !== "object" || typeof claims !== "object" || Array.isArray(header) || Array.isArray(claims)) throw invalid();
 const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
 if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid || header.typ === "at+jwt" || claims.iss !== issuer || !aud.every((a: unknown) => typeof a === "string") || !aud.includes(clientID) ||
  (aud.length > 1 && claims.azp !== clientID) || typeof claims.sub !== "string" || !claims.sub || !Number.isFinite(claims.exp) || claims.exp <= Date.now()/1000 ||
  !Number.isFinite(claims.iat) || claims.iat > Date.now()/1000+30 || (nonce !== undefined && (!nonce || claims.nonce !== nonce))) throw invalid();
 let metadata = await verificationKeys(issuer);
 const find = () => metadata.keys.find(k => k.kid === header.kid && k.kty === "RSA" && (!k.use || k.use === "sig") && (!k.alg || k.alg === "RS256"));
 let jwk = find();
 if (!jwk) { metadata = await reloadKeys(issuer, metadata.uri); jwk = find(); }
 if (!jwk) throw invalid();
 const key = await crypto.subtle.importKey("jwk",jwk,{name:"RSASSA-PKCS1-v1_5",hash:"SHA-256"},false,["verify"]);
 if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5",key,bytes(parts[2]),new TextEncoder().encode(parts[0]+"."+parts[1]))) throw invalid();
 return claims;
 } catch (error) {
  if (error instanceof IAMError) throw error;
  throw invalid();
 }
}
