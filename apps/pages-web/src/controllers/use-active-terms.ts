// 共享服务条款加载与勾选状态：Login 与 Register 共用同一份读取和切换逻辑。

import { useEffect, useState } from "react";
import type { ActiveTermView, IAMClient } from "@iam/sdk-js";

export interface ActiveTermsView {
  terms: ActiveTermView[];
  accepted: string[];
  toggle: (id: string) => void;
  missingRequired: boolean;
}

export function useActiveTerms(client: IAMClient): ActiveTermsView {
  const [terms, setTerms] = useState<ActiveTermView[]>([]);
  const [accepted, setAccepted] = useState<string[]>([]);

  useEffect(() => {
    let active = true;
    void client.getActiveTerms()
      .then((res) => { if (active) setTerms(res.terms ?? []); })
      .catch(() => { /* 无生效条款时静默跳过 */ });
    return () => { active = false; };
  }, [client]);

  function toggle(id: string) {
    setAccepted((prev) => (prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]));
  }

  const missingRequired = terms.filter((item) => item.required).some((item) => !accepted.includes(item.id));
  return { terms, accepted, toggle, missingRequired };
}
