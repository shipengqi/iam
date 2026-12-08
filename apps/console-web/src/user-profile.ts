import { t } from "./i18n/index.ts";
// 用户资料编辑的深模块：草稿与只读视图互转、客户端校验、差量补丁都在这里。
// 唯一性与服务端规则不在此复刻，失败时由 write result 返回后端语义错误。

import type { User, UserProfilePatch } from "./data.ts";

export interface UserProfileDraft {
  name: string;
  avatarUrl: string;
  phone: string;
  email: string;
  orgIds: string[];
}

export function draftFromUser(user: User): UserProfileDraft {
  return {
    name: user.name,
    avatarUrl: user.avatarUrl ?? "",
    phone: user.phone,
    email: user.email,
    orgIds: [...user.orgIds],
  };
}

const PHONE = /^\+?[0-9]{7,20}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateProfileDraft(draft: UserProfileDraft): string | null {
  if (!draft.name.trim()) return t("users.error.nameRequired");
  return null;
}

export function validatePhone(value: string): string | null {
  const phone = value.trim();
  if (!phone || !PHONE.test(phone)) return t("users.error.phoneInvalid");
  return null;
}

export function validateEmail(value: string): string | null {
  const email = value.trim();
  if (!email || !EMAIL.test(email)) return t("users.error.emailInvalid");
  return null;
}

/** 只返回发生变化的字段；空字符串 avatarUrl 表示显式清除头像。 */
export function profilePatch(base: UserProfileDraft, draft: UserProfileDraft): UserProfilePatch {
  const patch: UserProfilePatch = {};
  const name = draft.name.trim();
  const avatarUrl = draft.avatarUrl.trim();
  if (name !== base.name) patch.displayName = name;
  if (avatarUrl !== base.avatarUrl) patch.avatarUrl = avatarUrl;
  return patch;
}

export function hasProfileChanges(base: UserProfileDraft, draft: UserProfileDraft): boolean {
  return Object.keys(profilePatch(base, draft)).length > 0;
}

export function hasPhoneChanges(base: UserProfileDraft, draft: UserProfileDraft): boolean {
  return draft.phone.trim() !== base.phone;
}

export function hasEmailChanges(base: UserProfileDraft, draft: UserProfileDraft): boolean {
  return draft.email.trim() !== base.email;
}

export function hasOrgChanges(base: UserProfileDraft, draft: UserProfileDraft): boolean {
  return draft.orgIds.length !== base.orgIds.length
    || draft.orgIds.some((id, index) => id !== base.orgIds[index]);
}
