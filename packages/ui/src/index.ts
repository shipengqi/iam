// 共享 UI token：托管页面与管理台共用的品牌/主题模块。
// 设计方向：Apple 风格 —— 系统字族、柔和渐变品牌区、320px 窄表单卡片。

// 主入口保持纯 TS：Node 测试与 SDK 只消费品牌/主题领域模块。
// JSX 视图由显式子路径 @iam/ui/branding-view 提供，避免把 React 编译要求带给所有调用方。
export * from "./brand.ts";
export * from "./locales.ts";
export * from "./messages.ts";
