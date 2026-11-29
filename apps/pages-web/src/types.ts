import type { PublicTenantConfig } from "@iam/sdk-js";
import type { BrandTheme } from "@iam/ui";
import type { IAMClient } from "@iam/sdk-js";

export type PageKey = "login" | "register" | "forgot-password" | "reset-password" | "mfa" | "passkey";

export interface PageProps {
  client: IAMClient;
  brand: BrandTheme;
  config: PublicTenantConfig | null;
  navigate: (page: PageKey) => void;
}
