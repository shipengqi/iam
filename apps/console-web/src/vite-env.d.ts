/// <reference types="vite/client" />

declare module "*.css";

interface ImportMetaEnv {
  readonly VITE_IAM_TENANT?: string;
  readonly VITE_IAM_ADMIN_BASE?: string;
  /** 托管登录页（pages-web）根地址，默认 http://localhost:5173。 */
  readonly VITE_IAM_LOGIN_BASE?: string;
  /** auth-service 根地址，默认同源（走 /oauth2 代理）。 */
  readonly VITE_IAM_AUTH_BASE?: string;
  /** 注册的 OIDC client_id，默认 console。 */
  readonly VITE_IAM_CLIENT_ID?: string;
  /** 授权回调地址，默认当前 origin 根路径。 */
  readonly VITE_IAM_REDIRECT_URI?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
