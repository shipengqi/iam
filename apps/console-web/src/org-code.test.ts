import assert from "node:assert/strict";
import { test } from "node:test";
import { isValidOrgCode, ORG_CODE_MAX_LENGTH, suggestOrgCode } from "./org-code.ts";

test("suggestOrgCode 把中文名称转成拼音 slug", () => {
  assert.equal(suggestOrgCode("算法组"), "suan-fa-zu");
  assert.equal(suggestOrgCode("研发 Team"), "yan-fa-team");
});

test("suggestOrgCode 把 ASCII 名称 slug 化，并去掉首尾分隔符", () => {
  assert.equal(suggestOrgCode("  R&D Team  "), "r-d-team");
  assert.equal(suggestOrgCode("__backend__team__"), "backend-team");
});

test("suggestOrgCode 结果始终符合后端校验规则且不超过 64 字符", () => {
  const suggested = suggestOrgCode("一个非常非常非常非常非常非常非常非常非常非常长的中文组织名称");
  assert.ok(suggested.length > 0);
  assert.ok(suggested.length <= ORG_CODE_MAX_LENGTH);
  assert.equal(isValidOrgCode(suggested), true);
});

test("suggestOrgCode 对纯符号名称不猜测，留给用户填写", () => {
  assert.equal(suggestOrgCode("🎉🎉"), "");
  assert.equal(suggestOrgCode("   "), "");
});

test("isValidOrgCode 拒绝中文、大写、空格、非法开头和超长值", () => {
  for (const code of ["", "算法组", "RD", "rd team", "-rd", "_rd", "rd:team", "a".repeat(65)]) {
    assert.equal(isValidOrgCode(code), false, code);
  }
  for (const code of ["rd", "rd-team_2", "a".repeat(64), "123", "a"]) {
    assert.equal(isValidOrgCode(code), true, code);
  }
});
