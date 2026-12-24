// 薄页守卫：不再读任何包的源码文本，改在类型层跨公开 seam 断言。
// 页面内部可以有表单字段状态；提交状态机、MFA 挑战与安全文案投影留在 module 内。
import assert from "node:assert/strict";
import { test } from "node:test";
import { PAGE_KEYS } from "../../page-route.ts";
import { HOSTED_PAGE_KEYS, type HostedPage, type HostedPageKey } from "../page-contract.ts";

// 仅类型导入：Node runner 不解析 .tsx，类型检查由 tsc 完成。
import type { AccountPage } from "../Account.tsx";
import type { ConsentPage } from "../Consent.tsx";
import type { ForgotPasswordPage } from "../ForgotPassword.tsx";
import type { LoginPage } from "../Login.tsx";
import type { MfaPage } from "../Mfa.tsx";
import type { PasskeyPage } from "../Passkey.tsx";
import type { RegisterPage } from "../Register.tsx";
import type { ResetPasswordPage } from "../ResetPassword.tsx";
import type { VerifyEmailPage } from "../VerifyEmail.tsx";

type Assert<T extends true> = T;

type PageModules = {
  login: typeof LoginPage;
  register: typeof RegisterPage;
  "forgot-password": typeof ForgotPasswordPage;
  "reset-password": typeof ResetPasswordPage;
  "verify-email": typeof VerifyEmailPage;
  mfa: typeof MfaPage;
  passkey: typeof PasskeyPage;
  consent: typeof ConsentPage;
  account: typeof AccountPage;
};

/** 七个入口都只接受 PageProps 并返回视图；多一个必需参数或改成状态机对象即编译失败。 */
export type PagesAreThinAdapters = Assert<PageModules extends Record<HostedPageKey, HostedPage> ? true : false>;

test("TestHostedPageKeysMatchRouter", () => {
  assert.deepEqual([...HOSTED_PAGE_KEYS, "error"], [...PAGE_KEYS]);
});
