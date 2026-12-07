// 单次异步动作的写状态：接口只有 pending 与 run，
// 重复进入、失败复位和禁用态都收在这里，调用方不再自己维护 busy/ref。

import { useRef, useState } from "react";

export function usePendingAction() {
  const [pending, setPending] = useState(false);
  const active = useRef(false);

  const run = async (action: () => void | Promise<unknown>): Promise<void> => {
    if (active.current) return;
    active.current = true;
    setPending(true);
    try {
      await action();
    } finally {
      active.current = false;
      setPending(false);
    }
  };

  return { pending, run };
}
