// React 绑定：ARCHITECTURE.md:305 定稿 API —— <IamProvider> / useAuth()。
// 绑定层不含任何提交状态机逻辑：busy / error 何时可见由深模块的 subscribe 决定，
// 这里只用 useSyncExternalStore 把不可变快照接进 React 渲染。

import { createContext, useContext, useMemo, useRef, useLayoutEffect, useSyncExternalStore, type ReactNode } from "react";
import type { IAMClient } from "@iam/sdk-js";
import { createAuthTransaction } from "./auth-transaction.ts";
import { createBrowserEffects } from "./browser-effects.ts";
import type { AuthTransaction, AuthTransactionOptions } from "./ports.ts";

interface IamContextValue {
  tx: AuthTransaction;
}

const IamContext = createContext<IamContextValue | null>(null);

export interface IamProviderProps extends AuthTransactionOptions {
  /** 当前宿主路由；页面无需自行清理事务状态。 */
  screen?: string;
  client: IAMClient;
  navigate: (screen: "mfa" | "login" | "verify-email") => void;
  children: ReactNode;
}

/**
 * 在 provider 生命周期内保持一个 AuthTransaction 实例：
 * needs_mfa 的 challenge 与提交后的成功态都存在状态机里，不能因 navigate / t
 * 或 client 的引用变化而丢失（运行配置加载完成后 client 会被重建）。
 * client 通过 ref 解析，操作实现始终打到最新版本，但状态机不重建。
 */
export function IamProvider({ client, navigate, children, screen, onTenantResolved }: IamProviderProps): ReactNode {
  const latest = useRef({ navigate, onTenantResolved });
  latest.current = { navigate, onTenantResolved };

  const clientRef = useRef<IAMClient>(client);
  clientRef.current = client;
  const txRef = useRef<AuthTransaction | null>(null);
  let tx = txRef.current;
  if (tx === null) {
    tx = createAuthTransaction(
      () => clientRef.current,
      createBrowserEffects((screen) => latest.current.navigate(screen)),
      () => ({ onTenantResolved: latest.current.onTenantResolved }),
    );
    txRef.current = tx;
  }

  // 路由先绑定事务，再运行子页的邮箱验证等挂载 effect；StrictMode 重绑同屏幂等。
  useLayoutEffect(() => {
    if (screen !== undefined) tx.enterScreen(screen);
  }, [tx, screen]);

  const value = useMemo<IamContextValue>(() => ({ tx }), [tx]);
  return <IamContext.Provider value={value}>{children}</IamContext.Provider>;
}

/**
 * 将事务方法与快照直接暴露给宿主。
 * state 来自 useSyncExternalStore：module 每次写状态换新快照就重渲染，
 * 因此提交一开始（busy=true）页面立刻能看到，不必等 promise 落地。
 * 方法直接取自状态机，引用在 provider 生命周期内稳定：页面把 submit 放进
 * useEffect 依赖（如邮箱验证自动提交）不会因状态更新反复触发。
 */
export function useAuth(): AuthTransaction {
  const context = useContext(IamContext);
  if (!context) throw new Error("useAuth 必须在 IamProvider 内使用");
  const { tx } = context;

  const getSnapshot = useMemo(() => () => tx.state, [tx]);
  const state = useSyncExternalStore(tx.subscribe, getSnapshot, getSnapshot);

  return useMemo<AuthTransaction>(
    () => ({
      submit: tx.submit,
      continueAuthorization: tx.continueAuthorization,
      state,
      subscribe: tx.subscribe,
      refreshCredentials: tx.refreshCredentials,
      reset: tx.reset,
      enterScreen: tx.enterScreen,
    }),
    [tx, state],
  );
}
