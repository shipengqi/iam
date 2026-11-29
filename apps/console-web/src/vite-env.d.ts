/// <reference types="vite/client" />

declare module "*.css";

interface ImportMetaEnv {
  readonly VITE_IAM_CONSOLE_TOKEN?: string;
  readonly VITE_IAM_TENANT?: string;
  readonly VITE_IAM_ADMIN_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
