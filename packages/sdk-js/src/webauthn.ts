// WebAuthn 浏览器适配：把服务端 JSON 选项交给认证器，并把凭据序列化回 wire 形状。
// 与 IAMClient 的 HTTP 端点无关，独立成模块便于单独替换浏览器依赖。

import { IAMError } from "./envelope.ts";
import { base64url } from "./pkce.ts";

function fromBase64URL(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
}

function toBase64URL(buffer: ArrayBuffer): string {
  return base64url(new Uint8Array(buffer));
}

export async function createPasskey(options: Record<string, any>): Promise<Record<string, unknown>> {
  const publicKey = {
    ...options,
    challenge: fromBase64URL(options.challenge),
    user: { ...options.user, id: fromBase64URL(options.user.id) },
    excludeCredentials: (options.excludeCredentials || []).map((item: any) => ({
      ...item, id: fromBase64URL(item.id),
    })),
  };
  const credential = await navigator.credentials.create({ publicKey } as unknown as CredentialCreationOptions);
  if (!credential) throw new IAMError("认证器未返回凭据", "WEBAUTHN_CANCELLED");
  const pk = credential as PublicKeyCredential;
  const response = pk.response as AuthenticatorAttestationResponse;
  return {
    id: pk.id,
    rawId: toBase64URL(pk.rawId),
    type: pk.type,
    response: {
      clientDataJSON: toBase64URL(response.clientDataJSON),
      attestationObject: toBase64URL(response.attestationObject),
    },
    clientExtensionResults: pk.getClientExtensionResults(),
  };
}

export async function getPasskey(options: Record<string, any>): Promise<Record<string, unknown>> {
  const publicKey = {
    ...options,
    challenge: fromBase64URL(options.challenge),
    allowCredentials: (options.allowCredentials || []).map((item: any) => ({
      ...item, id: fromBase64URL(item.id),
    })),
  };
  const credential = await navigator.credentials.get({ publicKey } as unknown as CredentialRequestOptions);
  if (!credential) throw new IAMError("认证器未返回凭据", "WEBAUTHN_CANCELLED");
  const pk = credential as PublicKeyCredential;
  const response = pk.response as AuthenticatorAssertionResponse;
  return {
    id: pk.id,
    rawId: toBase64URL(pk.rawId),
    type: pk.type,
    response: {
      clientDataJSON: toBase64URL(response.clientDataJSON),
      authenticatorData: toBase64URL(response.authenticatorData),
      signature: toBase64URL(response.signature),
      userHandle: response.userHandle ? toBase64URL(response.userHandle) : null,
    },
    clientExtensionResults: pk.getClientExtensionResults(),
  };
}
