import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "@iam/ui/branding-view.css";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
