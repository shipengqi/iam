// 行为验证码只在弹窗里出现：登录表单保持只收集凭据，挑战在用户提交后按需获取。
// image 模式仍由调用方内联渲染，这个组件只承载 behavior 模式。

import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { CaptchaMode, IAMClient } from "@iam/sdk-js";
import { useI18n } from "../i18n";
import { Captcha, type CaptchaAnswer } from "./Captcha";

interface CaptchaModalProps {
  client: IAMClient;
  mode: CaptchaMode;
  open: boolean;
  refreshKey?: number;
  onConfirm: (answer: CaptchaAnswer) => void;
  onClose: () => void;
}

const FOCUSABLE = 'button:not([disabled]), input:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function CaptchaModal({ client, mode, open, refreshKey = 0, onConfirm, onClose }: CaptchaModalProps) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLElement>(null);
  const closeRef = useRef(onClose);
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  closeRef.current = onClose;

  useEffect(() => {
    if (!open) return;
    setAnswer(null);
    const focusables = () => Array.from(panelRef.current?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? []);
    focusables()[0]?.focus();

    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        closeRef.current();
        return;
      }
      if (event.key !== "Tab") return;
      const items = focusables();
      if (!items.length) return;
      const first = items[0];
      const last = items[items.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }

    document.addEventListener("keydown", onKeyDown);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      document.body.style.overflow = previousOverflow;
    };
  }, [open, refreshKey]);

  if (!open) return null;

  return createPortal(
    <div
      className="captcha-modal-backdrop"
      data-testid="captcha-modal-backdrop"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) closeRef.current();
      }}
    >
      <section
        ref={panelRef}
        className="captcha-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="captcha-modal-title"
      >
        <header className="captcha-modal-head">
          <div>
            <h2 id="captcha-modal-title" className="captcha-modal-title">{t("captcha.modalTitle")}</h2>
            <p className="captcha-modal-desc">{t("captcha.modalDesc")}</p>
          </div>
          <button
            type="button"
            className="captcha-modal-close"
            aria-label={t("captcha.modalClose")}
            onClick={() => closeRef.current()}
          >
            ×
          </button>
        </header>
        <Captcha
          key={refreshKey}
          client={client}
          mode={mode}
          onChange={(next) => setAnswer(next)}
        />
        <footer className="captcha-modal-actions">
          <button type="button" className="captcha-modal-secondary" onClick={() => closeRef.current()}>
            {t("captcha.modalCancel")}
          </button>
          <button
            type="button"
            className="captcha-modal-primary"
            disabled={!answer}
            onClick={() => { if (answer) onConfirm(answer); }}
          >
            {t("captcha.modalConfirm")}
          </button>
        </footer>
      </section>
    </div>,
    document.body,
  );
}
