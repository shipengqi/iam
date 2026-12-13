// 一页服务端读取的两个独立输入：查询条件与参考数据。
// 查询条件决定「这是哪一页」，参考数据只决定「这次读出来的东西怎么投影」。
// 两者分开之后，页面选择（比如当前角色）只能进查询，不能再藏在 load 闭包里；
// 参考数据（用户 / 组织 / 权限 / 绑定）到达后重读一次即可，不需要重建句柄。

import type { CollectionPage, CollectionQuery } from "./api.ts";

export type PageLoader<T> = (query: CollectionQuery) => Promise<CollectionPage<T>>;

/**
 * 查询对象的身份。字段顺序无关，空值字段不参与（缺省与空串是同一页），
 * 因此新增查询字段时不需要再记得同步一份手写的 key 拼接。
 */
export function pageQueryKey(query: CollectionQuery): string {
  const fields = query as Record<string, unknown>;
  const entries = Object.keys(fields)
    .sort()
    .filter((field) => {
      const value = fields[field];
      return value !== undefined && value !== null && value !== "";
    })
    .map((field) => [field, String(fields[field])]);
  return JSON.stringify(entries);
}

/** 参考数据是否变化：逐项身份比较；调用方负责在内容变化时换新引用。 */
export function sameReferences(previous: readonly unknown[], next: readonly unknown[]): boolean {
  if (previous.length !== next.length) return false;
  return previous.every((item, index) => Object.is(item, next[index]));
}

/** 无需读取时的空页：保留分页入参，调用方不必自己拼 total / offset / limit。 */
export function emptyPage<T>(query: CollectionQuery): CollectionPage<T> {
  return { items: [], total: 0, offset: query.offset ?? 0, limit: query.limit ?? 50 };
}

/**
 * 在当前页里按 id 取条目。详情/确认框引用的对象必须来自这一页，
 * 不能回落到被服务端上限截断的全局集合：第 201 条之后的条目在全局快照里根本不存在，
 * 回落只会拿到「查无此项」再退回默认值。不在本页即不存在。
 */
export function itemInPage<T extends { id: string }>(
  page: { items: readonly T[] },
  id: string | null,
): T | null {
  if (id === null) return null;
  return page.items.find((item) => item.id === id) ?? null;
}
