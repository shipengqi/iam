// 通用错误态 UI：复用 .iam-card 品牌外壳，不引入第二套 DOM/CSS 体系。
// 文案与决策在 error-state.ts；这里只做渲染与 ErrorBoundary 的状态机。

import { Component, type ReactNode } from "react";
import { Card } from "@iam/ui/card-view";
import { useI18n } from "./i18n/index.tsx";
import { errorStateText, type ErrorKind } from "./error-state.ts";

export function ErrorState({ kind, onRetry }: { kind: ErrorKind; onRetry?: () => void }) {
  const { t } = useI18n();
  const text = errorStateText(kind, (key) => t(key));
  return (
    <Card.Section role="alert">
      <Card.Title>{text.title}</Card.Title>
      <Card.Subtitle>{text.detail}</Card.Subtitle>
      {onRetry && text.retry ? (
        <Card.Button type="button" onClick={onRetry}>{text.retry}</Card.Button>
      ) : null}
    </Card.Section>
  );
}

/** 渲染期异常的兜底：重试会重新挂载子树，而不是把用户留在白屏。 */
export class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };

  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }

  render(): ReactNode {
    if (this.state.failed) {
      return <ErrorState kind="unexpected" onRetry={() => this.setState({ failed: false })} />;
    }
    return this.props.children;
  }
}
