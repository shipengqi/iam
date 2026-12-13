// 示例应用的渲染层：整份标记由 html 模板产出，插值一律转义。
//
// 不变量：demo-rp 里的动态值（error_description、userinfo 的 sub/email、/config.json 的
// tenantID/clientID）都来自本应用之外，等同不可信输入。它们只能作为 html 的插值进入页面，
// 任何位置都不得手写 `root.innerHTML = \`...${value}...\``。
// 之所以是「自带转义」而不是「依赖 @iam/ui」：demo-rp 刻意只依赖 @iam/sdk-js 的公开 API，
// 它是外部接入的证据，不能靠 IAM 仓库内部实现才安全。

const ESCAPES: Readonly<Record<string, string>> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

/** 把任意值转成可放进 HTML 文本与属性值的字符串。 */
export function escapeHtml(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return text.replace(/[&<>"']/g, (ch) => ESCAPES[ch] as string);
}

/**
 * 模板标签：静态部分原样保留，插值全部转义。
 * 用它是 demo-rp 唯一被允许的拼标记方式。
 */
export function html(strings: TemplateStringsArray, ...values: readonly unknown[]): string {
  let out = strings[0] ?? "";
  for (let i = 0; i < values.length; i += 1) {
    out += escapeHtml(values[i]) + (strings[i + 1] ?? "");
  }
  return out;
}

export interface SignedInView {
  subject: string;
  tenantID: string;
  clientID: string;
}

export function signedOutMarkup(): string {
  return html`
    <section data-testid="signed-out">
      <h1>接入示例</h1>
      <p>点下面的按钮，会跳到 IAM 托管的登录页完成认证，再带授权码回到本应用。</p>
      <button data-testid="sign-in" type="button">用 IAM 登录</button>
    </section>
  `;
}

export function errorMarkup(message: string): string {
  return html`
    <section data-testid="failed">
      <h1>接入示例</h1>
      <p data-testid="error">${message}</p>
      <button data-testid="retry" type="button">重新登录</button>
    </section>
  `;
}

export function signedInMarkup(view: SignedInView): string {
  return html`
    <section data-testid="signed-in">
      <h1>已登录</h1>
      <p>这个页面是独立的示例应用，身份由 IAM 托管登录页签发。</p>
      <p>subject：<code data-testid="subject">${view.subject}</code></p>
      <p>租户：<code>${view.tenantID}</code> · client：<code>${view.clientID}</code></p>
      <button data-testid="sign-out" type="button">退出</button>
    </section>
  `;
}

/** 页面一共只有这三态；渲染即替换 #app 的全部内容，避免残留上一态的按钮监听。 */
function mount(root: HTMLElement, markup: string): void {
  root.innerHTML = markup;
}

function onClick(root: HTMLElement, selector: string, handler: () => void | Promise<void>): void {
  root.querySelector<HTMLButtonElement>(selector)?.addEventListener("click", () => {
    void handler();
  });
}

/** 三态各自的「标记 + 事件接线」；行为由调用方注入，本模块不碰 token 与跳转。 */
export function renderSignedOut(root: HTMLElement, onSignIn: () => void | Promise<void>): void {
  mount(root, signedOutMarkup());
  onClick(root, "[data-testid='sign-in']", onSignIn);
}

export function renderError(root: HTMLElement, message: string, onRetry: () => void): void {
  mount(root, errorMarkup(message));
  onClick(root, "[data-testid='retry']", onRetry);
}

export function renderSignedIn(root: HTMLElement, view: SignedInView, onSignOut: () => void): void {
  mount(root, signedInMarkup(view));
  onClick(root, "[data-testid='sign-out']", onSignOut);
}
