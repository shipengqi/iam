// 自助账号与隐私中心控制器：框架无关状态机，把授权管理、改密、TOTP 与 GDPR 导出/注销
// 从 TSX 视图剥离，仅通过 downloadFile 隔离浏览器下载副作用。

import {
  readIAMError,
  type IAMClient,
  type MfaStatusView,
  type OAuthGrantView,
} from "@iam/sdk-js";

export interface AccountState {
  grants: OAuthGrantView[];
  mfaStatus: MfaStatusView | null;
  deletionRetainUntil: string | null;
  newRecoveryCodes: string[] | null;
  busy: boolean;
  notice: string | null;
  error: string | null;
}

export interface AccountEffects {
  downloadFile(filename: string, blob: Blob): void;
}

export interface AccountController {
  readonly state: AccountState;
  subscribe(listener: () => void): () => void;
  refresh(): Promise<void>;
  revokeGrant(clientID: string): Promise<boolean>;
  changePassword(currentPassword: string, newPassword: string): Promise<boolean>;
  regenerateRecoveryCodes(code: string): Promise<boolean>;
  disableMfa(code: string): Promise<boolean>;
  exportPersonalData(format?: "json" | "csv"): Promise<boolean>;
  requestAccountDeletion(): Promise<boolean>;
}

export function createBrowserDownload(): AccountEffects {
  return {
    downloadFile(filename: string, blob: Blob): void {
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
    },
  };
}

export function createAccountController(
  client: IAMClient,
  effects: AccountEffects,
): AccountController {
  let state: AccountState = {
    grants: [],
    mfaStatus: null,
    deletionRetainUntil: null,
    newRecoveryCodes: null,
    busy: false,
    notice: null,
    error: null,
  };
  const listeners = new Set<() => void>();

  function patch(next: Partial<AccountState>): void {
    state = { ...state, ...next };
    for (const listener of [...listeners]) listener();
  }

  async function refresh(): Promise<void> {
    patch({ error: null });
    const [g, m] = await Promise.allSettled([
      client.listGrants(),
      client.getMfaStatus(),
    ]);
    const next: Partial<AccountState> = {};
    if (g.status === "fulfilled") next.grants = g.value.grants ?? [];
    if (m.status === "fulfilled") next.mfaStatus = m.value;
    patch(next);
  }

  async function runAction(fn: () => Promise<void>, successMessage: string): Promise<boolean> {
    if (state.busy) return false;
    patch({ busy: true, error: null, notice: null });
    try {
      await fn();
      patch({ notice: successMessage });
      return true;
    } catch (err) {
      patch({ error: readIAMError(err, "ACTION_FAILED", "操作失败，请确认当前已登录").message });
      return false;
    } finally {
      patch({ busy: false });
    }
  }

  return {
    get state(): AccountState {
      return state;
    },
    subscribe(listener: () => void): () => void {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    refresh,
    revokeGrant(clientID: string): Promise<boolean> {
      return runAction(async () => {
        await client.revokeGrant(clientID);
        await refresh();
      }, "已撤销应用授权。");
    },
    changePassword(currentPassword: string, newPassword: string): Promise<boolean> {
      return runAction(async () => {
        await client.changePassword(currentPassword, newPassword);
      }, "密码已修改，其它设备的旧会话已失效。");
    },
    regenerateRecoveryCodes(code: string): Promise<boolean> {
      return runAction(async () => {
        const res = await client.regenerateRecoveryCodes(code.trim());
        patch({ newRecoveryCodes: res.recovery_codes });
        await refresh();
      }, "已生成新的恢复码，旧恢复码已失效。");
    },
    disableMfa(code: string): Promise<boolean> {
      return runAction(async () => {
        await client.disableMfa(code.trim());
        patch({ newRecoveryCodes: null });
        await refresh();
      }, "已关闭 TOTP 双因素认证。");
    },
    exportPersonalData(format: "json" | "csv" = "json"): Promise<boolean> {
      return runAction(async () => {
        const exported = await client.exportMyData(format);
        effects.downloadFile(exported.filename, exported.blob);
      }, "个人数据已导出。");
    },
    requestAccountDeletion(): Promise<boolean> {
      return runAction(async () => {
        const res = await client.requestAccountDeletion();
        patch({ deletionRetainUntil: res.retain_until });
      }, "已提交账号注销申请，当前会话已失效。");
    },
  };
}
