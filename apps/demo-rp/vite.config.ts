import { defineConfig } from "vite";

// 第三方接入示例：一个独立源的应用，只通过 @iam/sdk-js 的公开 API 接 IAM。
// 4184 与 console-web(4182) / pages-web(4183) 分开，确保跨源、跨站 Cookie 语义与真实客户一致。
export default defineConfig({
  server: { port: 4184, strictPort: true },
});
