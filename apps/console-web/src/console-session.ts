/** Complete authentication before mounting any management page. */
import type { PageLinkErrorCode, PageLinkResult } from "./page-links.ts";

export type ConsoleLoginReason = "user" | "session-expired";

export interface ConsoleSessionPort {
  /** 是否处于授权回调：成功与失败（`?error=`）都是终态，失败时由 completeLogin 抛错。 */
  isCallback(): boolean;
  isAuthenticated(): boolean;
  completeLogin(): Promise<unknown>;
  /** 校验本地凭据是否仍可用；明确失效时由实现清本地会话。 */
  validateSession(): Promise<boolean>;
  login(reason?: ConsoleLoginReason): Promise<PageLinkResult>;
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

async function redirectToLogin(
  session: ConsoleSessionPort,
  reason: ConsoleLoginReason = "user",
): Promise<boolean> {
  const result = await session.login(reason);
  if (!result.ok) throw new LoginRedirectError(result.code);
  return false;
}

export async function enterConsole(session: ConsoleSessionPort): Promise<boolean> {
  if (session.isCallback()) {
    await session.completeLogin();
    return true;
  }
  if (!session.isAuthenticated()) return redirectToLogin(session);
  if (await session.validateSession()) return true;
  return redirectToLogin(session, "session-expired");
}
