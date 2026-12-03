// React 绑定：ARCHITECTURE.md:305 定稿 API —— <IamProvider> / useAuth()。
// 绑定层不含任何提交状态机逻辑；它只把深模块的 submit 包一层重渲染通知。

import { createContext, useCallback, useContext, useMemo, useRef, useState, type ReactNode } from "react";
import type { IAMClient } from "@iam/sdk-js";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createBrowserEffects } from "./browser-effects.ts";
import { createSdkOperations } from "./sdk-operations.ts";
import type { AuthIntent, AuthResult, AuthTransaction } from "./ports.ts";

interface IamContextValue {
  tx: AuthTransaction;
  tick: number;
  bump: () => void;
}

const IamContext = createContext<IamContextValue | null>(null);

export interface IamProviderProps {
  client: IAMClient;
  navigate: (screen: "mfa" | "login") => void;
  t: (key: string, fallback?: string) => string;
  children: ReactNode;
}

/**
 * 在 provider 生命周期内保持一个 AuthTransaction 实例：
 * needs_mfa 的 challenge 与提交后的成功态都存在状态机里，不能因 navigate / t
 * 或 client 的引用变化而丢失（运行配置加载完成后 client 会被重建）。
 * client 通过 ref 解析，操作实现始终打到最新版本，但状态机不重建。
 */
export function IamProvider({ client, navigate, t, children }: IamProviderProps): ReactNode {
  const latest = useRef({ navigate, t });
  latest.current = { navigate, t };

  const clientRef = useRef<IAMClient>(client);
  clientRef.current = client;
  const txRef = useRef<AuthTransaction | null>(null);
  let tx = txRef.current;
  if (tx === null) {
    tx = createAuthTransaction(
      createSdkOperations(() => clientRef.current),
      createBrowserEffects(
        (screen) => latest.current.navigate(screen),
        (key, fallback) => latest.current.t(key, fallback),
      ),
    );
    txRef.current = tx;
  }

  const [tick, setTick] = useState(0);
  const bump = useCallback(() => setTick((value) => value + 1), []);
  const value = useMemo<IamContextValue>(
    () => ({ tx, tick, bump }),
    [tx, tick, bump],
  );

  return <IamContext.Provider value={value}>{children}</IamContext.Provider>;
}

/** 暴露 submit / state / refreshCredentials / reset，函数引用稳定，state 快照随 tick 更新。 */
export function useAuth(): AuthTransaction {
  const context = useContext(IamContext);
  if (!context) throw new Error("useAuth 必须在 IamProvider 内使用");
  const { tx, bump, tick } = context;

  const submit = useCallback(async (intent: AuthIntent): Promise<AuthResult> => {
    const result = await tx.submit(intent);
    bump();
    return result;
  }, [tx, bump]);

  const refreshCredentials = useCallback(async (): Promise<void> => {
    await tx.refreshCredentials();
    bump();
  }, [tx, bump]);

  const reset = useCallback((): void => {
    tx.reset();
    bump();
  }, [tx, bump]);

  return useMemo<AuthTransaction>(
    () => ({ submit, state: tx.state, refreshCredentials, reset }),
    // tick 参与依赖：提交后重渲染，页面读到最新的 state 快照。
    [submit, refreshCredentials, reset, tx, tick],
  );
}
