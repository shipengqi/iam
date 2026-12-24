import assert from "node:assert/strict";
import { test } from "node:test";
import { brandLightOverlay } from "./brand-contrast.ts";

test("原默认背景色完整保留，不增加蒙层", () => {
  assert.equal(brandLightOverlay("#FFE3D6"), "transparent");
  assert.equal(brandLightOverlay("#ffffff"), "transparent");
});

test("深色与饱和自定义背景只增加可读性蒙层，不修改品牌主色", () => {
  for (const color of ["#000000", "#ff0000", "#4F46E5", "#0000ff"]) {
    assert.match(brandLightOverlay(color), /^rgba\(255, 255, 255, 0\.\d+\)$/);
  }
  assert.equal(brandLightOverlay("invalid"), "transparent");
});
