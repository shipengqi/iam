import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5174,
    // 本地开发：同源转发到 admin-apiserver，避免 CORS；生产由网关同域转发 /api/v1。
    proxy: {
      "/api": { target: "http://127.0.0.1:8081", changeOrigin: true },
      "/oauth2": { target: "http://127.0.0.1:8080", changeOrigin: true },
    },
  },
});
