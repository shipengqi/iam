import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "./api.ts";
import { useConsole } from "./store.tsx";
import type { ABACPolicy, ABACPolicyInput } from "./data.ts";

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export interface ABACView {
  policies: ABACPolicy[];
  loading: boolean;
  error: string | null;
  reload: () => Promise<void>;
  create: (input: ABACPolicyInput) => Promise<boolean>;
  save: (id: string, input: ABACPolicyInput) => Promise<boolean>;
  remove: (id: string) => Promise<boolean>;
}

export function useABACPolicies(): ABACView {
  const { createABAC, saveABAC, removeABAC } = useConsole();
  const actions = useRef({ createABAC, saveABAC, removeABAC });
  actions.current = { createABAC, saveABAC, removeABAC };

  const [policies, setPolicies] = useState<ABACPolicy[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const reload = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setPolicies(await api.loadABACPolicies());
    } catch (reason) {
      setError(messageOf(reason));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { void reload(); }, [reload]);

  const create = useCallback(async (input: ABACPolicyInput) => {
    const result = await actions.current.createABAC(input);
    if (result.ok) await reload();
    return result.ok;
  }, [reload]);

  const save = useCallback(async (id: string, input: ABACPolicyInput) => {
    const result = await actions.current.saveABAC(id, input);
    if (result.ok) await reload();
    return result.ok;
  }, [reload]);

  const remove = useCallback(async (id: string) => {
    const result = await actions.current.removeABAC(id);
    if (result.ok) await reload();
    return result.ok;
  }, [reload]);

  return { policies, loading, error, reload, create, save, remove };
}
