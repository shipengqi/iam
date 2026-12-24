import assert from "node:assert/strict";
import { test } from "node:test";
import {
  CHAR_WAVE_MS,
  COPY_TRANSITION_MS,
  LINE_HOVER_MS,
  LOCKUP_DROP_MS,
  NAME_DROP_DELAY,
  LOGO_HOVER_MS,
  charWaveDelay,
  copyEntranceDurationMs,
  copyTransitionDurationMs,
  graphemesOf,
  lineEntranceDelay,
  lineHoverDelay,
  motionAllowed,
  playCharWave,
  playCopyTransition,
  playLineEntrance,
  playLogoEntrance,
  playLogoHover,
  playNameEntrance,
  playTitleHover,
  splitHeadlineLines,
  type MotionAnimation,
  type MotionTarget,
} from "./brand-motion.ts";

interface Call {
  frames: Keyframe[];
  options?: KeyframeAnimationOptions;
}

function mockTarget() {
  const calls: Call[] = [];
  const target: MotionTarget = {
    animate(frames, options) {
      calls.push({ frames, options });
      return { cancel() {} } satisfies MotionAnimation;
    },
  };
  return { target, calls };
}

test("motionAllowed skips preview, reduced motion and touch hover", () => {
  assert.equal(motionAllowed(false, false, "mouse"), true);
  assert.equal(motionAllowed(true, false, "mouse"), false);
  assert.equal(motionAllowed(false, true, "mouse"), false);
  assert.equal(motionAllowed(false, false, "touch"), false);
});

test("splitHeadlineLines round-trips newlines and empty lines", () => {
  for (const value of ["欢迎回到\n你的工作空间", "第一行\n\n第三行", "单行", "尾行\n\n"]) {
    const lines = splitHeadlineLines(value);
    assert.equal(lines.join("\n"), value);
    assert.equal(lines.length, value.split("\n").length);
  }
});

test("graphemesOf keeps emoji modifiers and spaces intact", () => {
  const text = "Acme 👋🏽 身份";
  assert.equal(graphemesOf(text).join(""), text);
  assert.ok(graphemesOf("👋🏽").length === 1);
});

test("motion delays stay monotonic and bounded", () => {
  assert.ok(lineEntranceDelay(1) > lineEntranceDelay(0));
  assert.ok(lineEntranceDelay(20) <= 560);
  assert.ok(charWaveDelay(39, 40) <= 260);
  assert.ok(charWaveDelay(39, 40) + CHAR_WAVE_MS <= 620);
  assert.ok(lineHoverDelay(20) <= 280);
  assert.ok(copyTransitionDurationMs(20) <= 338);
  assert.ok(copyEntranceDurationMs(2) >= lineEntranceDelay(1) + 600);
});

test("logo and name drop from above with decaying bounces and settle at rest", () => {
  const logo = mockTarget();
  playLogoEntrance(logo.target);
  assert.equal(logo.calls.length, 1);
  assert.equal(logo.calls[0].options?.duration, LOCKUP_DROP_MS);
  assert.equal(logo.calls[0].options?.fill, "backwards");
  const frames = logo.calls[0].frames;
  assert.equal(frames[0].transform, "translate3d(0px, -44px, 0px)");
  assert.equal(frames.at(-1)?.transform, "translate3d(0px, 0px, 0px)");

  // 三次落地（0px）与三次回弹顶点（-14px、-5px、-1.5px）交替且高度严格递减。
  const ys = frames.map((frame) => {
    const match = String(frame.transform).match(/translate3d\(0px, (-?[\d.]+)px/);
    if (!match) throw new Error(`unexpected transform ${String(frame.transform)}`);
    return Number(match[1]);
  });
  assert.deepEqual(ys, [-44, 0, -14, 0, -5, 0, -1.5, 0]);
  for (let index = 0; index < frames.length; index++) assert.equal(frames[index].offset, [0, 0.28, 0.44, 0.58, 0.69, 0.8, 0.88, 1][index]);

  const name = mockTarget();
  playNameEntrance(name.target);
  assert.equal(name.calls[0].options?.duration, LOCKUP_DROP_MS);
  assert.equal(name.calls[0].options?.delay, NAME_DROP_DELAY);
  assert.deepEqual(name.calls[0].frames.map((frame) => frame.transform), frames.map((frame) => frame.transform));
});

test("headline line entrance staggers and copy update uses a shorter transition", () => {
  const first = mockTarget();
  const second = mockTarget();
  playLineEntrance(first.target, 0);
  playLineEntrance(second.target, 1);
  assert.ok(Number(second.calls[0].options?.delay) > Number(first.calls[0].options?.delay));
  assert.match(String(first.calls[0].frames[0].transform), /105%/);
  assert.match(String(first.calls[0].frames[1].transform), /-4%/);

  const copy = mockTarget();
  playCopyTransition(copy.target, 0, 2);
  assert.equal(copy.calls[0].options?.duration, COPY_TRANSITION_MS);
});

test("hover animations start from captured pose and return to neutral", () => {
  const start = "matrix(0.99, -0.1, 0.1, 0.99, 0, -2)";
  const logo = mockTarget();
  playLogoHover(logo.target, start);
  assert.equal(logo.calls[0].frames[0].transform, start);
  assert.equal(logo.calls[0].options?.duration, LOGO_HOVER_MS);
  assert.ok(logo.calls[0].frames.some((frame) => String(frame.transform).includes("-10deg")));

  const a = mockTarget();
  const b = mockTarget();
  playCharWave([a.target, b.target], [start, "none"]);
  assert.equal(a.calls[0].frames[0].transform, start);
  assert.equal(b.calls[0].frames[0].transform, "none");
  assert.ok(Number(b.calls[0].options?.delay) > 0);

  const l1 = mockTarget();
  const l2 = mockTarget();
  playTitleHover([l1.target, l2.target], ["none", "none"]);
  assert.equal(l1.calls[0].options?.duration, LINE_HOVER_MS);
  assert.equal(l2.calls[0].options?.delay, 70);
  assert.match(String(l1.calls[0].frames[1].transform), /-6px/);
});
