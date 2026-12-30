import type { PageKey } from "./types.ts";

/** One-time credentials belong to the mounted page, never a navigation URL. */
export function stripOneTimeToken(): void {
  const url = new URL(window.location.href);
  url.searchParams.delete("token");
  window.history.replaceState(window.history.state, "", url);
}

export function pageNavigationURL(href: string, next: PageKey): URL {
  const url = new URL(href);
  url.pathname = "/" + next;
  for (const key of ["token", "page", "session_expired", "error", "error_description", "txn", "federation_callback"]) url.searchParams.delete(key);
  return url;
}
