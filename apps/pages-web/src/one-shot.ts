// 一次性动作闸门：同一个 key 只放行一次。
// React StrictMode 会「挂载 → 卸载 → 再挂载」执行 effect，且 reset() 会把在途提交的
// busy 清掉，一次性 token（邮箱验证链接）因此会被提交两次：第二次撞上「token 已消费」
// 反而把成功态盖成失败态。凭 ref 持有本闸门，同一 key 的第二次调用直接丢弃。
// 只记最近一个 key：内存有界，语义就是「重复执行同一 key 只做一次」。
export interface OneShotGate {
  /** 首次见到 key 返回 true，之后同一 key 返回 false。 */
  claim(key: string): boolean;
}

export function createOneShotGate(): OneShotGate {
  let claimed: string | null = null;
  return {
    claim(key: string): boolean {
      // 空 key 不构成一次性动作，不能因为「空 == 空」被当成已认领。
      if (!key || key === claimed) return false;
      claimed = key;
      return true;
    },
  };
}
