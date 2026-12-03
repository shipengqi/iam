// 绑定信息展示的深模块：把 SDK 的 enrollment wire 形状投影成可直接渲染的视图。
// 二维码生成、otpauth URI 校验、恢复码过滤都收在这里；页面只看三个字段，
// 不接触 wire 形状、不决定二维码参数、不处理非法输入。

import QRCode from "qrcode";
import type { MfaEnrollmentView } from "@iam/sdk-react";

export interface EnrollmentView {
  /** 手动输入用的 Base32 密钥。 */
  secret: string;
  /** 可直接放进 <img src> 的 SVG data URL；provision_uri 缺失或非法时为 null。 */
  qrDataURL: string | null;
  /** 需要用户妥善保存的一次性恢复码。 */
  recoveryCodes: string[];
}

/** otpauth 只允许标准 TOTP URI；其它 scheme 一律不生成二维码。 */
function otpauthURIOf(value: unknown): string | null {
  if (typeof value !== "string" || !value.startsWith("otpauth://totp/")) return null;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "otpauth:" && parsed.searchParams.get("secret") ? value : null;
  } catch {
    return null;
  }
}

/** 渲染为白底黑模块的 SVG data URL；QR 矩阵的编码细节不泄漏给调用方。 */
function qrDataURLOf(uri: string): string {
  const qr = QRCode.create(uri, { errorCorrectionLevel: "M" });
  const size = qr.modules.size;
  const cells = qr.modules.data;
  const quiet = 4;
  const dimension = size + quiet * 2;
  const paths: string[] = [];
  for (let row = 0; row < size; row++) {
    for (let col = 0; col < size; col++) {
      if (cells[row * size + col]) paths.push(`M${col + quiet} ${row + quiet}h1v1h-1z`);
    }
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${dimension} ${dimension}" shape-rendering="crispEdges"><rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="${paths.join("")}"/></svg>`;
  return `data:image/svg+xml,${encodeURIComponent(svg)}`;
}

export function enrollmentViewOf(view: MfaEnrollmentView | null): EnrollmentView | null {
  if (!view) return null;
  const secret = typeof view.secret === "string" ? view.secret.trim() : "";
  if (!secret) return null;
  const uri = otpauthURIOf(view.provision_uri);
  const codes = Array.isArray(view.recovery_codes)
    ? view.recovery_codes.filter((code): code is string => typeof code === "string" && code.trim().length > 0)
    : [];
  return {
    secret,
    qrDataURL: uri ? qrDataURLOf(uri) : null,
    recoveryCodes: codes,
  };
}
