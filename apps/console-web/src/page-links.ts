// 托管页面链接的 console 适配层：base 校验直接委托给 @iam/sdk-js，
// 登录握手 URL 由 SDK 的 hostedLoginURL 生成；本文件只保留邮件链接/预览按钮的
// console 专属拼装，以及 PageLinkResult 这个 UI 已使用的结果形状。

import { validateLoginBase, type LoginBaseErrorCode } from "@iam/sdk-js";

export type PageLinkErrorCode = LoginBaseErrorCode | "tenant_missing";

export type PageLinkSuccess = {
  ok: true;
  url: string;
  host: string;
};

export type PageLinkFailure = {
  ok: false;
  code: PageLinkErrorCode;
};

export type PageLinkResult = PageLinkSuccess | PageLinkFailure;

/** 与 SDK、Go 端共用的 base 校验规则；这里只做类型收窄，不再维护第二份判断。 */
export function validatePageBase(base: string): PageLinkErrorCode | null {
  return validateLoginBase(base);
}

/** 邮件链接与预览按钮：只带 tenant_id 与（有令牌时）token。 */
function assemble(
  base: string,
  path: string,
  tenantID: string,
  set: (params: URLSearchParams) => void,
): PageLinkResult {
  const invalid = validatePageBase(base);
  if (invalid) return { ok: false, code: invalid };
  const tenant = tenantID.trim();
  if (!tenant) return { ok: false, code: "tenant_missing" };
  if (!path.startsWith("/")) return { ok: false, code: "base_invalid" };

  const parsed = new URL(base.trim());
  parsed.pathname = `${parsed.pathname.replace(/\/+$/, "")}${path}`;
  parsed.search = "";
  parsed.hash = "";
  parsed.username = "";
  parsed.password = "";
  const params = new URLSearchParams();
  params.set("tenant_id", tenant);
  set(params);
  parsed.search = params.toString();
  return { ok: true, url: parsed.toString(), host: parsed.host };
}

/** 邮件链接与预览按钮：只带 tenant_id 与（有令牌时）token。 */
export function resolvePageURL(
  base: string,
  path: string,
  tenantID: string,
  token = "",
): PageLinkResult {
  return assemble(base, path, tenantID, (params) => {
    if (token) params.set("token", token);
  });
}
