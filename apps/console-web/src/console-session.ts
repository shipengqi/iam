/** Complete authentication before mounting any management page. */
import type { PageLinkErrorCode, PageLinkResult } from "./page-links.ts";

export interface ConsoleSessionPort {
  isCallback(): boolean;
  isAuthenticated(): boolean;
  completeLogin(): Promise<unknown>;
  login(): Promise<PageLinkResult>;
}

/** 托管登录页地址不可用时携带 code 上升，让 App 在渲染期翻译并展示。 */
export class LoginRedirectError extends Error {
  readonly code: PageLinkErrorCode;

  constructor(code: PageLinkErrorCode) {
    super(code);
    this.code = code;
    this.name = "LoginRedirectError";
  }
}

export async function enterConsole(session: ConsoleSessionPort): Promise<boolean> {
  if (session.isCallback()) await session.completeLogin();
  if (session.isAuthenticated()) return true;
  const result = await session.login();
  if (!result.ok) throw new LoginRedirectError(result.code);
  return false;
}
