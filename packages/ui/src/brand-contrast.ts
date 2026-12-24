// 原品牌渐变保持不变；仅在自定义主色太暗时增加最少量的浅色蒙层。
// 默认粉蓝紫/桃色不需要蒙层。品牌次级文字 #47474f 的 WCAG 对比度取 4.5:1。
export function brandLightOverlay(primaryColor: string): string {
  if (!/^#[\da-f]{6}$/i.test(primaryColor)) return "transparent";
  const channels = primaryColor.slice(1).match(/../g)!.map((value) => parseInt(value, 16));
  const luminance = (rgb: number[]) => rgb.reduce((sum, value, index) => {
    const c = value / 255;
    return sum + (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4) * [0.2126, 0.7152, 0.0722][index];
  }, 0);
  const foreground = luminance([71, 71, 79]);
  // 也检验渐变路径：非线性亮度在两个色标之间可能低于端点。
  const stops = [[221, 235, 255], [233, 228, 255], channels];
  const samples = stops.slice(1).flatMap((stop, i) => Array.from({ length: 101 }, (_, j) =>
    stop.map((value, channel) => stops[i][channel] + (value - stops[i][channel]) * j / 100)));
  for (let opacity = 0; opacity <= 100; opacity++) {
    const safe = samples.every((sample) => {
      const background = luminance(sample.map((value) => value + (255 - value) * opacity / 100));
      return (background + 0.05) / (foreground + 0.05) >= 4.6;
    });
    if (safe) return opacity === 0 ? "transparent" : `rgba(255, 255, 255, ${opacity / 100})`;
  }
  return "#ffffff";
}
