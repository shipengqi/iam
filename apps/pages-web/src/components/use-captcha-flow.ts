// 验证码编排的唯一 owner：页面只把服务端结果交给 apply，把 flow.answer 带给下一次提交。
// 首屏是否渲染图像由公开配置决定；服务端要求图像但未渲染时由 flow 补齐；行为只在收到要求后弹窗。

import { useState } from "react";
import type { AuthResult } from "@iam/sdk-react";
import { useI18n } from "../i18n";
import type { CaptchaAnswer } from "./Captcha";

export interface CaptchaFlowOptions {
  /** 公开配置里的图像验证码常驻开关。 */
  imageEnabled: boolean;
}

export interface CaptchaFlow {
  answer: CaptchaAnswer | undefined;
  showImage: boolean;
  refreshKey: number;
  modalOpen: boolean;
  notice: string | undefined;
  setAnswer: (answer: CaptchaAnswer | null) => void;
  apply: (result: AuthResult) => void;
  confirm: (answer: CaptchaAnswer) => void;
  closeModal: () => void;
}

/** 单请求单挑战：页面不预判风险，只在服务端要求时纠正渲染。 */
export function useCaptchaFlow({ imageEnabled }: CaptchaFlowOptions): CaptchaFlow {
  const { t } = useI18n();
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  const [refreshKey, setRefreshKey] = useState(0);
  const [imageRequired, setImageRequired] = useState(false);
  const [modalOpen, setModalOpen] = useState(false);
  const [notice, setNotice] = useState<string | undefined>(undefined);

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

  function confirm(next: CaptchaAnswer) {
    setAnswer(next);
    setModalOpen(false);
    setNotice(undefined);
  }

  return {
    answer: answer ?? undefined,
    showImage: imageEnabled || imageRequired,
    refreshKey,
    modalOpen,
    notice,
    setAnswer,
    apply,
    confirm,
    closeModal: () => setModalOpen(false),
  };
}
