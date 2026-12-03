/** Complete authentication before mounting any management page. */
export interface ConsoleSessionPort {
  isCallback(): boolean;
  isAuthenticated(): boolean;
  completeLogin(): Promise<unknown>;
  login(): Promise<void>;
}

export async function enterConsole(session: ConsoleSessionPort): Promise<boolean> {
  if (session.isCallback()) await session.completeLogin();
  if (session.isAuthenticated()) return true;
  await session.login();
  return false;
}
