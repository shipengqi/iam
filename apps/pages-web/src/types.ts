import type { PublicTenantConfig } from "@iam/sdk-js";
import type { Branding } from "@iam/ui";
import type { IAMClient } from "@iam/sdk-js";

export type PageKey = "login" | "register" | "forgot-password" | "reset-password" | "verify-email" | "mfa" | "passkey" | "consent" | "account" | "error";

export interface PageProps {
  client: IAMClient;
  brand: Branding;
  config: PublicTenantConfig | null;
  navigate: (page: PageKey) => void;
  onTenantResolved?: (tenantID: string) => void;
}
