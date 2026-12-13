import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { startPages } from "./bootstrap";
import { loadPagesRuntimeConfig } from "./runtime-config";
import "@iam/ui/branding-view.css";
import "./styles.css";

// 运行配置先落定，再挂载：否则首帧会用空 baseURL / 占位租户先发一轮请求。
void startPages(loadPagesRuntimeConfig, (runtime) => {
  const container = document.getElementById("root");
  if (!container) throw new Error("missing #root");
  createRoot(container).render(
    <StrictMode>
      <App runtime={runtime} />
    </StrictMode>,
  );
});
