import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { I18nProvider } from "./i18n/index.ts";
import { loadConsoleRuntimeConfig } from "./runtime-config.ts";
import "@iam/ui/branding-view.css";
import "./console-tokens.css";
import "./styles.css";

// 先读同源运行配置再挂载，避免首次渲染用构建期 localhost 默认值发起错误域名跳转。
void loadConsoleRuntimeConfig().finally(() => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <I18nProvider><App /></I18nProvider>
    </StrictMode>,
  );
});
