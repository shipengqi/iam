import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  // 默认 favicon 与 console-web 共用同一份静态资源（路径相对项目根目录）。
  // 品牌配置里的 faviconUrl 由 applyTheme 覆盖此默认值，无需在 pages 另存一份。
  publicDir: "../console-web/public",
  server: {
    port: 5173,
    proxy: {
      "/api": "http://localhost:8080",
      "/oauth2": "http://localhost:8080",
      "/.well-known": "http://localhost:8080",
      // SDK 的 issuer 会拼 /t/<tenant>/...；与 ECS nginx 同形，本地保持同源 issuer。
      "^/t/[^/]+/(oauth2|api|\\.well-known)/": "http://localhost:8080",
    },
  },
});
