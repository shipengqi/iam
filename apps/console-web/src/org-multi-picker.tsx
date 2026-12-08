import { t } from "./i18n/index.ts";
// 组织多选器：按选择顺序保存，第一项即主组织。
// 与 OrgPicker（单选）分开，避免把“租户级空值”语义混进成员组织编辑。

import { useMemo, useState } from "react";
import { useOrgDirectory } from "./store.tsx";

export function OrgMultiPicker({ value, onChange, disabled = false }: {
  value: string[];
  onChange: (orgIds: string[]) => void;
  disabled?: boolean;
}) {
  const directory = useOrgDirectory();
  const all = useMemo(() => directory.flatten(), [directory]);
  const [query, setQuery] = useState("");
  const matches = useMemo(() => directory.search(query), [directory, query]);
  const selected = new Set(value);

  const toggle = (id: string) => {
    if (disabled) return;
    onChange(selected.has(id) ? value.filter((item) => item !== id) : [...value, id]);
  };

  const move = (index: number, delta: number) => {
    if (disabled) return;
    const next = [...value];
    const target = index + delta;
    if (target < 0 || target >= next.length) return;
    [next[index], next[target]] = [next[target], next[index]];
    onChange(next);
  };

  return (
    <div className="org-multi">
      <p className="hint">{t("users.orgOrderHint")}</p>
      <div className="org-multi-selected">
        {value.length ? value.map((id, index) => (
          <div key={id} className="org-multi-item">
            <span className="small mono">{index === 0 ? t("users.primaryOrg") : String(index + 1)}</span>
            <span>{directory.name(id)}</span>
            <button type="button" className="btn small" disabled={disabled || index === 0} aria-label={`${t("common.up")} ${directory.name(id)}`} onClick={() => move(index, -1)}>↑</button>
            <button type="button" className="btn small" disabled={disabled || index === value.length - 1} aria-label={`${t("common.down")} ${directory.name(id)}`} onClick={() => move(index, 1)}>↓</button>
            <button type="button" className="btn small" disabled={disabled} aria-label={`${t("common.remove")} ${directory.name(id)}`} onClick={() => toggle(id)}>{t("common.remove")}</button>
          </div>
        )) : <p className="hint">{t("users.orgEmpty")}</p>}
      </div>
      <input
        type="search"
        value={query}
        onChange={(event) => setQuery(event.target.value)}
        placeholder={t("users.orgSearchPlaceholder")}
        aria-label={t("users.orgSearchPlaceholder")}
        disabled={disabled || all.length === 0}
      />
      <div className="org-multi-options">
        {matches.map((node) => (
          <label key={node.org.id} style={{ paddingLeft: 8 + node.depth * 12 }}>
            <input type="checkbox" checked={selected.has(node.org.id)} disabled={disabled} onChange={() => toggle(node.org.id)} />
            <span>{node.org.name}</span>
          </label>
        ))}
      </div>
    </div>
  );
}
