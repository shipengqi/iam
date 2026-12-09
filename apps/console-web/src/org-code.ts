import { pinyin } from "pinyin-pro";

/** 组织标识 code 的唯一权威格式：1–64 位小写字母/数字/`-`/`_`，以字母或数字开头。 */
export const ORG_CODE_MAX_LENGTH = 64;
export const ORG_CODE_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export function isValidOrgCode(code: string): boolean {
  return ORG_CODE_PATTERN.test(code);
}

/**
 * 根据组织名称生成可编辑的建议 code。
 * 中文走拼音，ASCII 原样保留，最终统一 slug 化；纯符号/表情名称返回空串，交由用户填写。
 */
export function suggestOrgCode(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return "";

  const romanized = pinyin(trimmed, { toneType: "none", type: "array", nonZh: "consecutive" }).join(" ");
  return romanized
    .normalize("NFKD")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, ORG_CODE_MAX_LENGTH)
    .replace(/-+$/g, "");
}
