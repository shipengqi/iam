// 绑定信息展示深模块的接口级测试：调用方只传 SDK enrollment view，
// QR 生成、otpauth 校验、恢复码过滤都在模块内，页面不做这些判断。

import assert from "node:assert/strict";
import { test } from "node:test";
import { enrollmentViewOf } from "../mfa-enrollment-view.ts";

const TOTP_URI = "otpauth://totp/Acme:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA1&digits=6&period=30";

test("无绑定信息时不产生视图", () => {
  assert.equal(enrollmentViewOf(null), null);
});

test("投影密钥、二维码和恢复码，非法恢复码被过滤", () => {
  const view = enrollmentViewOf({
    secret: "  JBSWY3DPEHPK3PXP  ",
    provision_uri: TOTP_URI,
    recovery_codes: ["AAAA-BBBB", "", "  ", "CCCC-DDDD"],
  });

  assert.ok(view);
  assert.equal(view.secret, "JBSWY3DPEHPK3PXP");
  assert.deepEqual(view.recoveryCodes, ["AAAA-BBBB", "CCCC-DDDD"]);
  assert.match(view.qrDataURL ?? "", /^data:image\/svg\+xml,/);
  assert.match(decodeURIComponent(view.qrDataURL ?? ""), /viewBox="0 0 \d+ \d+"/);
  assert.match(decodeURIComponent(view.qrDataURL ?? ""), /<path fill="#000" d="M/);
});

test("缺少或非法的 otpauth URI 不生成二维码，仍保留手动密钥与恢复码", () => {
  for (const uri of [undefined, "https://example.com/secret", "otpauth://hotp/Acme?secret=ABC", "otpauth://totp/Acme?no_secret=1"]) {
    const view = enrollmentViewOf({ secret: "BASE32", provision_uri: uri, recovery_codes: ["X"] });
    assert.ok(view);
    assert.equal(view.qrDataURL, null);
    assert.equal(view.secret, "BASE32");
    assert.deepEqual(view.recoveryCodes, ["X"]);
  }
});

test("wire 形状缺失恢复码或密钥时安全降级", () => {
  const noCodes = enrollmentViewOf({ secret: "BASE32", provision_uri: TOTP_URI });
  assert.ok(noCodes);
  assert.deepEqual(noCodes.recoveryCodes, []);
  assert.ok(noCodes.qrDataURL);

  assert.equal(enrollmentViewOf({ secret: "", provision_uri: TOTP_URI, recovery_codes: ["X"] }), null);
});
