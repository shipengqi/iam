import { useCallback, useEffect, useRef, useState } from "react";
import type { CollectionPage, CollectionQuery } from "./api.ts";
import { toConsoleError } from "./console-error.ts";

/**
 * 服务端分页列表的最小 React seam：查询条件由调用方持有，加载/错误/取消由这里收口。
 * query 变化即重新读取第一页；offset 变化只翻页，不重置搜索。
 */
export function useCollectionPage<T>(load: (query: CollectionQuery) => Promise<CollectionPage<T>>, query: CollectionQuery, pageSize = 50) {
  const [page, setPage] = useState<CollectionPage<T>>({ items: [], total: 0, offset: 0, limit: pageSize });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const version = useRef(0);
  const loadRef = useRef(load);
  loadRef.current = load;
  const key = `${query.q ?? ""}|${query.roleId ?? ""}|${query.status ?? ""}|${query.offset ?? 0}|${query.limit ?? pageSize}`;

  const reload = useCallback(async () => {
    const current = ++version.current;
    setLoading(true);
    setError(null);
    try {
      const result = await loadRef.current({ ...query, limit: query.limit ?? pageSize });
      if (current === version.current) setPage(result);
    } catch (reason: unknown) {
      if (current === version.current) setError(toConsoleError(reason, "COLLECTION_PAGE.LOAD_FAILED").message);
    } finally {
      if (current === version.current) setLoading(false);
    }
  // query 由调用方以稳定 key 驱动；这里只取当次 load 的最新实现。
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  useEffect(() => { void reload(); }, [reload]);
  return { ...page, loading, error, reload };
}
