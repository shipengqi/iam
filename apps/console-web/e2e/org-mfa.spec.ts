// FE-07：组织级 MFA 策略按组织各自结算。切换组织后旧组织的草稿与基准不得沿用，
// 读不到当前组织的策略时不允许保存 —— 否则 Save 会把 A 的策略写进 B。
import { expect, test } from "@playwright/test";
import { gotoConsole, mockConsole } from "./fixtures.ts";

const requireMfa = "强制本组织成员启用 MFA";
const saveLabel = "保存组织 MFA 策略";

test("切换组织读到各自的 MFA 策略，互不沿用", async ({ page }) => {
  const mock = await mockConsole(page);
  mock.state.orgMfaPolicies["o-root"] = { require_mfa: true, allowed_factors: ["totp"] };

  await gotoConsole(page, "#orgs");
  await page.locator('.scope-select[data-org-id="o-root"]').click();
  await expect(page.getByLabel(requireMfa)).toBeChecked();

  await page.locator('.scope-select[data-org-id="o-child"]').click();
  await expect(page.getByLabel(requireMfa)).not.toBeChecked();
  expect(mock.requests.some((request) => request.method === "PUT")).toBe(false);
});

test("切到一个读不到策略的组织时，旧组织的草稿不残留且不允许保存", async ({ page }) => {
  const mock = await mockConsole(page);
  mock.fail("/api/v1/orgs/o-child/mfa-policy");

  await gotoConsole(page, "#orgs");
  await page.locator('.scope-select[data-org-id="o-root"]').click();
  await expect(page.getByLabel(requireMfa)).not.toBeChecked();
  // 在 A 下留下一份未保存草稿。
  await page.getByLabel(requireMfa).check();
  await expect(page.getByLabel(requireMfa)).toBeChecked();

  await page.locator('.scope-select[data-org-id="o-child"]').click();
  // B 读不到策略：没有草稿可编辑，保存被禁用，A 的策略一次都没被写出去。
  await expect(page.getByRole("button", { name: saveLabel })).toHaveCount(0);
  await expect(page.getByLabel(requireMfa)).toHaveCount(0);
  await expect(page.getByText("注入失败").first()).toBeVisible();
  expect(mock.requests.some((request) => request.method === "PUT" && request.path === "/api/v1/orgs/o-child/mfa-policy")).toBe(false);
});

test("同一组织重新加载失败时保留草稿，但不允许把过期基准当权威保存", async ({ page }) => {
  const mock = await mockConsole(page);

  await gotoConsole(page, "#orgs");
  await page.locator('.scope-select[data-org-id="o-root"]').click();
  await expect(page.getByLabel(requireMfa)).not.toBeChecked();
  await page.getByLabel(requireMfa).check();

  mock.fail("/api/v1/orgs/o-root/mfa-policy");
  await page.getByRole("button", { name: "重新加载" }).click();

  await expect(page.getByText("注入失败").first()).toBeVisible();
  await expect(page.getByLabel(requireMfa)).toBeChecked();
  await expect(page.getByRole("button", { name: saveLabel })).toBeDisabled();

  // 恢复后重试即回到可保存状态，草稿保持不变。
  mock.clearFail("/api/v1/orgs/o-root/mfa-policy");
  await page.getByRole("button", { name: "重新加载" }).click();
  await expect(page.getByRole("button", { name: saveLabel })).toBeEnabled();
  await expect(page.getByLabel(requireMfa)).not.toBeChecked();
});
