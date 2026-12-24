// 品牌区两处文字动效的纯参数与关键帧定义：不依赖 React，可用确定性单测核对时序与回弹轨迹。

export const LOCKUP_DROP_MS = 880;
export const NAME_DROP_DELAY = 40;
export const LINE_ENTRANCE_MS = 600;
export const COPY_TRANSITION_MS = 250;
export const LOGO_HOVER_MS = 540;
export const CHAR_WAVE_MS = 360;
export const LINE_HOVER_MS = 480;

const SPRING_EASE = "cubic-bezier(0.22, 1, 0.36, 1)";
const MASK_EASE = "cubic-bezier(0.16, 1, 0.3, 1)";
const GRAVITY_FALL_EASE = "cubic-bezier(0.55, 0, 0.85, 0.45)";
const BOUNCE_UP_EASE = "cubic-bezier(0.22, 0.61, 0.36, 1)";
const REST_TRANSLATE = "translate3d(0px, 0px, 0px)";

export interface MotionAnimation {
  cancel(): void;
}

export interface MotionTarget {
  animate(keyframes: Keyframe[], options?: KeyframeAnimationOptions): MotionAnimation;
}

export function motionAllowed(preview: boolean, reducedMotion: boolean, pointerType?: string): boolean {
  return !preview && !reducedMotion && pointerType !== "touch";
}

/** 按显式换行拆行，空行与首尾空段保留；map 渲染时补回 "\n" 文本节点即可保持 textContent 原样。 */
export function splitHeadlineLines(headline: string): string[] {
  return headline.split("\n");
}

/** 按字素簇拆分，避免拆坏 emoji 修饰序列或组合字符；无 Intl.Segmenter 时退到码点。 */
export function graphemesOf(text: string): string[] {
  if (typeof Intl.Segmenter === "function") {
    return [...new Intl.Segmenter(undefined, { granularity: "grapheme" }).segment(text)].map((part) => part.segment);
  }
  return Array.from(text);
}

export function lineEntranceDelay(index: number): number {
  return Math.min(180 + Math.max(0, index) * 95, 560);
}

export function supportEntranceDelay(index: number, totalLines: number): number {
  const lastLineDelay = lineEntranceDelay(Math.max(0, totalLines - 1));
  return lastLineDelay + 80 + Math.min(Math.max(0, index) * 50, 100);
}

export function copyEntranceDurationMs(totalLines: number): number {
  const lastLine = Math.max(0, totalLines - 1);
  return Math.max(
    NAME_DROP_DELAY + LOCKUP_DROP_MS,
    lineEntranceDelay(lastLine) + LINE_ENTRANCE_MS,
    supportEntranceDelay(0, totalLines) + 400,
    supportEntranceDelay(1, totalLines) + 400,
  );
}

export function copyTransitionDurationMs(targetCount: number): number {
  const lastDelay = targetCount > 1 ? Math.min((targetCount - 1) * 22, 88) : 0;
  return lastDelay + COPY_TRANSITION_MS;
}

/** 字浪所有延迟之和封顶 260ms，配合 360ms 单字时长，整段不超过约 620ms。 */
export function charWaveDelay(index: number, count: number): number {
  if (count <= 1) return 0;
  return index * Math.min(24, 260 / (count - 1));
}

export function lineHoverDelay(index: number): number {
  return Math.min(Math.max(0, index) * 70, 280);
}

/** 顶部落下重力轨迹：三次递减回弹（-14px → -5px → -1.5px）后停在原位；下落段加速、上升段减速。 */
function dropBounceFrames(): Keyframe[] {
  return [
    { opacity: 0, transform: "translate3d(0px, -44px, 0px)", offset: 0, easing: GRAVITY_FALL_EASE },
    { opacity: 1, transform: REST_TRANSLATE, offset: 0.28, easing: BOUNCE_UP_EASE },
    { opacity: 1, transform: "translate3d(0px, -14px, 0px)", offset: 0.44, easing: GRAVITY_FALL_EASE },
    { opacity: 1, transform: REST_TRANSLATE, offset: 0.58, easing: BOUNCE_UP_EASE },
    { opacity: 1, transform: "translate3d(0px, -5px, 0px)", offset: 0.69, easing: GRAVITY_FALL_EASE },
    { opacity: 1, transform: REST_TRANSLATE, offset: 0.8, easing: BOUNCE_UP_EASE },
    { opacity: 1, transform: "translate3d(0px, -1.5px, 0px)", offset: 0.88, easing: "cubic-bezier(0.4, 0, 0.6, 1)" },
    { opacity: 1, transform: REST_TRANSLATE, offset: 1 },
  ];
}

export function playLogoEntrance(target: MotionTarget): MotionAnimation {
  return target.animate(dropBounceFrames(), {
    duration: LOCKUP_DROP_MS,
    fill: "backwards",
  });
}

export function playNameEntrance(target: MotionTarget): MotionAnimation {
  return target.animate(dropBounceFrames(), {
    duration: LOCKUP_DROP_MS,
    delay: NAME_DROP_DELAY,
    fill: "backwards",
  });
}

export function playLineEntrance(target: MotionTarget, index: number): MotionAnimation {
  return target.animate([
    { transform: "translate3d(0px, 105%, 0px)", offset: 0 },
    { transform: "translate3d(0px, -4%, 0px)", offset: 0.66 },
    { transform: REST_TRANSLATE, offset: 1 },
  ], { duration: LINE_ENTRANCE_MS, delay: lineEntranceDelay(index), easing: MASK_EASE, fill: "backwards" });
}

export function playSupportEntrance(target: MotionTarget, index: number, totalLines: number): MotionAnimation {
  return target.animate([
    { opacity: 0, transform: "translate3d(0px, 8px, 0px)", offset: 0 },
    { opacity: 1, transform: REST_TRANSLATE, offset: 1 },
  ], { duration: 400, delay: supportEntranceDelay(index, totalLines), easing: SPRING_EASE, fill: "backwards" });
}

/** 语言/异步品牌文案更新后的短过渡：不重复弹 Logo，也不重播整套入场。 */
export function playCopyTransition(target: MotionTarget, index: number, totalCount: number): MotionAnimation {
  const delay = totalCount > 1 ? Math.min(Math.max(0, index) * 22, 88) : 0;
  return target.animate([
    { opacity: 0, transform: "translate3d(0px, 6px, 0px)", offset: 0 },
    { opacity: 1, transform: REST_TRANSLATE, offset: 1 },
  ], { duration: COPY_TRANSITION_MS, delay, easing: SPRING_EASE, fill: "backwards" });
}

/** hover 首帧取鼠标进入前的 computed transform，快速重入时从当前姿态接管而不是跳回 0。 */
export function playLogoHover(target: MotionTarget, startTransform: string): MotionAnimation {
  return target.animate([
    { transform: startTransform, offset: 0 },
    { transform: "translate3d(0px, -2px, 0px) rotate(-10deg) scale(1.12)", offset: 0.32 },
    { transform: "translate3d(0px, 0px, 0px) rotate(2.5deg) scale(0.98)", offset: 0.62 },
    { transform: "translate3d(0px, 0px, 0px) rotate(-0.8deg) scale(1.01)", offset: 0.84 },
    { transform: "translate3d(0px, 0px, 0px) rotate(0deg) scale(1)", offset: 1 },
  ], { duration: LOGO_HOVER_MS, easing: SPRING_EASE, fill: "backwards" });
}

export function playCharWave(targets: readonly MotionTarget[], starts: readonly string[]): MotionAnimation[] {
  return targets.map((target, index) => target.animate([
    { transform: starts[index] ?? REST_TRANSLATE, offset: 0 },
    { transform: "translate3d(0px, -3px, 0px)", offset: 0.42 },
    { transform: REST_TRANSLATE, offset: 1 },
  ], {
    duration: CHAR_WAVE_MS,
    delay: charWaveDelay(index, targets.length),
    easing: SPRING_EASE,
    fill: "backwards",
  }));
}

export function playTitleHover(targets: readonly MotionTarget[], starts: readonly string[]): MotionAnimation[] {
  return targets.map((target, index) => target.animate([
    { transform: starts[index] ?? REST_TRANSLATE, offset: 0 },
    { transform: "translate3d(0px, -6px, 0px)", offset: 0.4 },
    { transform: "translate3d(0px, 1px, 0px)", offset: 0.75 },
    { transform: REST_TRANSLATE, offset: 1 },
  ], {
    duration: LINE_HOVER_MS,
    delay: lineHoverDelay(index),
    easing: SPRING_EASE,
    fill: "backwards",
  }));
}
