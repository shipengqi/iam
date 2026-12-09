// 验证码编排的唯一 owner：页面只构造业务 intent 并渲染；提交、防重入、
// 按服务端结果纠偏、行为确认后自动重提都在本 module 内。
// 首屏是否渲染图像由公开配置决定；服务端要求图像但未渲染时由 flow 补齐；行为只在收到要求后弹窗。

import { useRef, useState } from "react";
import type { AuthIntent, AuthResult } from "@iam/sdk-react";
import { useI18n } from "../i18n";
import type { CaptchaAnswer } from "./Captcha";

export interface CaptchaFlowOptions {
  /** 公开配置里的图像验证码常驻开关。 */
  imageEnabled: boolean;
  /** 公开配置里的行为验证码开关。 */
  behaviorEnabled: boolean;
  /**
   * 高风险入口（注册/找回/重发）：服务端按配置恒要求一种挑战，与风险信号无关。
   * 行为开时首屏不渲染图像——否则用户填了图像答案、服务端却按行为校验，
   * 得到 CAPTCHA_INVALID 而非 CAPTCHA_REQUIRED，前端只换图不弹窗而卡死。
   */
  highRisk?: boolean;
  /** 来自 useAuth().submit：唯一的认证提交入口。 */
  submit: (intent: AuthIntent) => Promise<AuthResult>;
  /** 页面把当前表单字段与验证码答案组装成 intent；重提时用新答案再调用一次。 */
  buildIntent: (answer: CaptchaAnswer | undefined) => AuthIntent;
}

export interface CaptchaFlow {
  answer: CaptchaAnswer | undefined;
  showImage: boolean;
  refreshKey: number;
  modalOpen: boolean;
  notice: string | undefined;
  setAnswer: (answer: CaptchaAnswer | null) => void;
  /** 表单提交：带当前答案提交，由 hook 防重入并应用结果。 */
  submit: () => void;
  /** 行为验证码确认：记录答案、关弹窗、立即用该答案自动重提。 */
  confirm: (answer: CaptchaAnswer) => void;
  closeModal: () => void;
}

/** 单请求单挑战：页面不预判风险，只在服务端要求时纠正渲染。 */
export function useCaptchaFlow({
  imageEnabled, behaviorEnabled, highRisk = false, submit, buildIntent,
}: CaptchaFlowOptions): CaptchaFlow {
  const { t } = useI18n();
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [imageRequired, setImageRequired] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [notice, setNotice] = useState<string | undefined>(undefined);
  const submitting = useRef(false);
  // 每次渲染的 submit/buildIntent 可能变化（表单字段闭包）；重提必须读到最新一份。
  const latest = useRef({ submit, buildIntent });
  latest.current = { submit, buildIntent };

  function apply(result: AuthResult) {
    if (result.status === "captcha-required") {
      const wantsImage = result.kinds.includes("image");
      setNotice(t(wantsImage ? "captcha.requiredImage" : "captcha.requiredBehavior"));
      if (wantsImage) {
        setImageRequired(true);
        setAnswer(null);
        setRefreshKey((key) => key + 1);
      }
      if (result.kinds.includes("behavior")) setModalOpen(true);
      return;
    }
    setNotice(undefined);
    if (result.status === "failed") {
      // 挑战一次性消费；失败后必须换一张，否则重试必失败。
      setAnswer(null);
      setRefreshKey((key) => key + 1);
    }
  }

  async function dispatch(next: CaptchaAnswer | undefined) {
    if (submitting.current) return;
    submitting.current = true;
    try {
      const result = await latest.current.submit(latest.current.buildIntent(next));
      apply(result);
    } finally {
      submitting.current = false;
    }
  }

  // 高风险入口的首屏挑战类型由配置确定（服务端恒定要求，非风险预判）：
  // 行为开 → 等服务端要求后弹行为弹窗；行为关 → 首屏渲染图像（服务端恒要图像）。
  // 登录入口维持原语义：图像常驻，行为只在风险命中后按 401 弹窗。
  const showImage = highRisk
    ? (behaviorEnabled ? imageRequired : true)
    : (imageEnabled || imageRequired);

  return {
    answer: answer ?? undefined,
    showImage,
    refreshKey,
    modalOpen,
    notice,
    setAnswer,
    submit: () => { void dispatch(answer ?? undefined); },
    confirm: (next) => {
      setAnswer(next);
      setModalOpen(false);
      setNotice(undefined);
      void dispatch(next);
    },
    closeModal: () => setModalOpen(false),
  };
}
