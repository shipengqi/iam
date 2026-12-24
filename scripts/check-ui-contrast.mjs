// Web token 检查：WCAG 相对亮度算法；所有文本统一采用更严格的 4.5:1。
// 检查实色内容、选中态、工具栏，以及原品牌渐变与自定义品牌的蒙层合成。
import { readFileSync } from "node:fs";
import { brandLightOverlay } from "../packages/ui/src/brand-contrast.ts";

function parse(value) {
  if (/^#[\da-f]{6}$/i.test(value)) {
    return [...value.slice(1).matchAll(/../g)].map(([channel]) => parseInt(channel, 16)).concat(1);
  }
  const match = value.match(/^rgba?\(([^)]+)\)$/);
  if (match) {
    const channels = match[1].split(",").map(Number);
    return channels.length === 3 ? [...channels, 1] : channels;
  }
  throw new Error(`Unsupported color: ${value}`);
}

function blend(front, back) {
  const a = front[3];
  return front.slice(0, 3).map((v, i) => a * v + (1 - a) * back[i]).concat(1);
}

function luminance(color) {
  const linear = color.slice(0, 3).map((v) => {
    const c = v / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return linear.reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
}

function ratio(front, back) {
  const values = [luminance(blend(front, back)), luminance(back)].sort((a, b) => b - a);
  return (values[0] + 0.05) / (values[1] + 0.05);
}

function palettes(path) {
  const css = readFileSync(new URL(path, import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  const light = {};
  const dark = {};
  for (const [, selector, body] of css.matchAll(/([^{}]+)\{([^{}]+)\}/g)) {
    if (!selector.includes("body") && !selector.includes(".iam-view")) continue;
    // 仅顶层色板含 hex/rgba token；跳过增强对比度等 var() 覆盖。
    for (const [, key, value] of body.matchAll(/(--[\w-]+):\s*(#[\da-f]{6}|rgba?\([^)]+\))\s*;/gi)) {
      (selector.includes('data-iam-theme="dark"') ? dark : light)[key] = value;
    }
  }
  return { light, dark: { ...light, ...dark } };
}

let failed = false;
let count = 0;
let minimum = Infinity;
for (const [name, path, hosted] of [
  ["console", "../apps/console-web/src/console-tokens.css", false],
  ["hosted", "../packages/ui/src/branding-view.css", true],
]) {
  for (const [mode, vars] of Object.entries(palettes(path))) {
    const surfaces = hosted ? ["canvas", "card", "field"] : ["canvas", "surface", "selected", "nav-active", "blue-bg", "amber-bg", "red-bg"];
    const pairs = surfaces.flatMap((surface) => ["ink", "muted"].map((text) => [text, surface]));
    pairs.push([hosted ? "link" : "blue", hosted ? "card" : "nav-active"]);
    pairs.push([hosted ? "link" : "blue", hosted ? "field" : "blue-bg"]);
    pairs.push([hosted ? "error" : "red", hosted ? "card" : "red-bg"]);
    if (!hosted) pairs.push(["amber", "amber-bg"]);
    pairs.push([hosted ? "primary-ink" : "#ffffff", hosted ? "primary" : "blue-fill"]);
    if (!hosted) pairs.push(["#ffffff", "red-fill"]);
    for (const [front, back] of pairs) {
      const fg = parse(front.startsWith("#") ? front : vars[`--iam-${front}`]);
      const bg = parse(vars[`--iam-${back}`]);
      const value = ratio(fg, bg);
      count++;
      minimum = Math.min(minimum, value);
      if (value < 4.5) failed = true;
      console.log(`${value < 4.5 ? "FAIL" : "PASS"} ${name}/${mode} ${front}/${back}: ${value.toFixed(2)}:1`);
    }
    if (!hosted) {
      for (const surface of ["canvas", "surface"]) {
        const bg = blend(parse(vars["--iam-chrome"]), parse(vars[`--iam-${surface}`]));
        const value = ratio(parse(vars["--iam-muted"]), bg);
        count++;
        minimum = Math.min(minimum, value);
        if (value < 4.5) failed = true;
        console.log(`${value < 4.5 ? "FAIL" : "PASS"} ${name}/${mode} muted/chrome over ${surface}: ${value.toFixed(2)}:1`);
      }
    } else {
      for (const primary of ["#FFE3D6", "#ff0000", "#4F46E5", "#000000", "#ffffff"]) {
        const overlay = mode === "dark" ? parse(vars["--iam-overlay"])
          : brandLightOverlay(primary) === "transparent" ? [0, 0, 0, 0] : parse(brandLightOverlay(primary));
        const stops = [parse(vars["--iam-grad-1"]), parse(vars["--iam-grad-2"]), parse(primary)];
        for (const text of ["ink", "brand-muted"]) {
          let value = Infinity;
          for (let i = 0; i < 2; i++) {
            for (let j = 0; j <= 100; j++) {
              const sample = stops[i].slice(0, 3).map((v, channel) => v + (stops[i + 1][channel] - v) * j / 100).concat(1);
              value = Math.min(value, ratio(parse(vars[`--iam-${text}`]), blend(overlay, sample)));
            }
          }
          count++;
          minimum = Math.min(minimum, value);
          if (value < 4.5) failed = true;
          console.log(`${value < 4.5 ? "FAIL" : "PASS"} ${name}/${mode} ${text}/gradient ${primary}: minimum ${value.toFixed(2)}:1`);
        }
      }
    }
  }
}
console.log(`${count} pairs, minimum ${minimum.toFixed(2)}:1`);
process.exitCode = failed ? 1 : 0;
