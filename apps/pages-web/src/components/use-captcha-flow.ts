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
export function useCaptchaFlow({ imageEnabled, submit, buildIntent }: CaptchaFlowOptions): CaptchaFlow {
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

  return {
    answer: answer ?? undefined,
    showImage: imageEnabled || imageRequired,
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
