import { useState } from "react";
import type { CaptchaChallenge } from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
import { useI18n } from "../i18n";
import type { CaptchaAnswer } from "./Captcha";
import { captchaImageSrc } from "./captcha-image";

interface RotateCaptchaProps {
  challenge: CaptchaChallenge;
  emit: (answer: CaptchaAnswer) => void;
  onRefresh: () => void;
}

/** 旋转验证码：主图 + 居中的缩略图；滑块控制顺时针旋转角度（0-359）。 */
export function RotateCaptcha({ challenge, emit, onRefresh }: RotateCaptchaProps) {
  const { t } = useI18n();
  const size = challenge.width || 220;
  const [angle, setAngle] = useState(0);
  const [thumbWidth, setThumbWidth] = useState(0);
  const [keyboard, setKeyboard] = useState(false);

  function setAngleValue(raw: number) {
    if (!Number.isFinite(raw)) return;
    const next = Math.max(0, Math.min(359, Math.round(raw)));
    setAngle(next);
    emit({ id: challenge.id, mode: "behavior", angle: next });
  }

  return (
    <Card.Stack>
      <Card.Subtitle style={{ marginBottom: 0 }}>{t("captcha.rotatePrompt")}</Card.Subtitle>
      <Card.CaptchaFigure style={{ height: "auto", minHeight: 120 }}>
        <div style={{ position: "relative", width: "100%", maxWidth: size, margin: "0 auto" }}>
          <img
            src={captchaImageSrc(challenge.image)}
            alt={t("captcha.rotateAlt")}
            style={{ display: "block", width: "100%", height: "auto" }}
          />
          <img
            src={captchaImageSrc(challenge.thumb)}
            alt=""
            aria-hidden="true"
            style={{
              position: "absolute", left: "50%", top: "50%",
              width: thumbWidth || "65%", height: "auto",
              transform: `translate(-50%, -50%) rotate(${angle}deg)`,
              transformOrigin: "center", pointerEvents: "none",
            }}
            onLoad={(e) => {
              const master = e.currentTarget.previousElementSibling as HTMLImageElement | null;
              if (!master || !master.naturalWidth || !e.currentTarget.naturalWidth) return;
              setThumbWidth((master.clientWidth * e.currentTarget.naturalWidth) / master.naturalWidth);
            }}
          />
        </div>
      </Card.CaptchaFigure>
      <Card.Row style={{ padding: 8 }}>
        <input
          type="range"
          min={0}
          max={359}
          value={angle}
          aria-label={t("captcha.angleLabel")}
          style={{ flex: 1 }}
          onChange={(e) => setAngleValue(Number(e.target.value))}
        />
        <span aria-live="polite">{angle}°</span>
      </Card.Row>
      <Card.Meta>
        <span>{t("captcha.rotateHint")}</span>
        <span style={{ display: "flex", gap: 8 }}>
          {keyboard && (
            <Card.Input
              type="number"
              aria-label={t("captcha.angleLabel")}
              value={String(angle)}
              onChange={(e) => setAngleValue(Number(e.target.value))}
            />
          )}
          <Card.Link type="button" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? t("captcha.clickMode") : t("captcha.keyboardMode")}
          </Card.Link>
          <Card.Link type="button" onClick={onRefresh}>{t("captcha.refresh")}</Card.Link>
        </span>
      </Card.Meta>
    </Card.Stack>
  );
}
