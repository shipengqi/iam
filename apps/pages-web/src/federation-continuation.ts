// 联邦登录回调后的继续授权：auth-service 在成功签发会话后的浏览器 303 上追加
// federation_callback=1；pages-web 登录页消费该标记后立即从历史 URL 移除，
// 再按原握手参数（state/nonce/PKCE 等）继续 /oauth2/authorize。
// 纯 URL 变换，便于测试与 Login 页共用。

export const FEDERATION_CALLBACK_PARAM = "federation_callback";

/** 交给联邦流程的当前页绝对地址：保留握手 query，去掉 hash 与继续授权标记。 */
export function federationReturnURL(href: string): string {
  const url = new URL(href);
  url.hash = "";
  url.searchParams.delete(FEDERATION_CALLBACK_PARAM);
  return url.toString();
}

/**
 * 若当前 URL 带服务端回调标记，则从历史 URL 移除并返回 true；否则返回 false。
 * replace 由宿主传入 history.replaceState，测试可直接观察被清理后的地址。
 */
export function consumeFederationCallback(
  href: string,
  replace: (url: string) => void,
): boolean {
  const url = new URL(href);
  if (url.searchParams.get(FEDERATION_CALLBACK_PARAM) !== "1") return false;
  url.searchParams.delete(FEDERATION_CALLBACK_PARAM);
  replace(url.toString());
  return true;
}
