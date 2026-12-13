// 托管登录页启动顺序的唯一真相源：运行配置先落定，App 才挂载。
// 反例是「先挂载、后读配置」：首帧用空 baseURL / 占位租户发一轮注定失败的请求，
// 错误态与真实错误混在一起，用户看到的是配置缺失而不是服务端原因。
import type { PagesRuntimeConfig } from "./runtime-config";

export type MountPages = (runtime: PagesRuntimeConfig) => void;

/**
 * 等运行配置落定后挂载。
 * loadPagesRuntimeConfig 自身已 fail-closed 返回 {}；这里再兜一层，
 * 任何读取异常都退化成空配置继续挂载 —— 白屏比「配置不可用」错误态更糟。
 */
async function settleRuntimeConfig(load: () => Promise<PagesRuntimeConfig>): Promise<PagesRuntimeConfig> {
  try {
    return await load();
  } catch {
    return {};
  }
}

export async function startPages(
  loadConfig: () => Promise<PagesRuntimeConfig>,
  mount: MountPages,
): Promise<PagesRuntimeConfig> {
  const runtime = await settleRuntimeConfig(loadConfig);
  mount(runtime);
  return runtime;
}
