// 管理台渲染期异常的兜底：不把用户留在白屏，也不吞掉错误语义。
// 领域层 t() 已是 console i18n 的唯一入口，这里不再自建文案层。

import { Component, type ReactNode } from "react";
import { t } from "./i18n/index.ts";

export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  render(): ReactNode {
    if (this.state.failed) {
      return (
        <main className="panel" role="alert">
          <div className="panel-body">
            <h1>{t("error.unexpected.title")}</h1>
            <p>{t("error.unexpected.detail")}</p>
            <button type="button" className="btn primary" onClick={() => this.setState({ failed: false })}>
              {t("error.retry")}
            </button>
          </div>
        </main>
      );
    }
    return this.props.children;
  }
}
