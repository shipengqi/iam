import { useRef, useState, type PointerEvent } from "react";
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

/** 旋转验证码：圆形主图 + 居中缩略图，底部滑块控制顺时针角度。 */
export function RotateCaptcha({ challenge, emit, onRefresh }: RotateCaptchaProps) {
  const { t } = useI18n();
  const size = challenge.width || 220;
  const trackRef = useRef<HTMLDivElement>(null);
  const masterRef = useRef<HTMLImageElement>(null);
  const thumbRef = useRef<HTMLImageElement>(null);
  const dragging = useRef(false);
  const angleRef = useRef(0);
  const [angle, setAngle] = useState(0);
  const [thumbWidth, setThumbWidth] = useState(0);
  const [keyboard, setKeyboard] = useState(false);

  function measureThumb() {
    const master = masterRef.current;
    const thumb = thumbRef.current;
    if (master?.naturalWidth && thumb?.naturalWidth) {
      setThumbWidth(thumb.naturalWidth / master.naturalWidth * 100);
    }
  }

  function setAngleValue(raw: number, publish = true) {
    if (!Number.isFinite(raw)) return;
    const next = Math.max(0, Math.min(359, Math.round(raw)));
    angleRef.current = next;
    setAngle(next);
    if (publish) emit({ id: challenge.id, angle: next });
  }

  function fromPointer(event: PointerEvent<HTMLDivElement>) {
    const rect = trackRef.current?.getBoundingClientRect();
    if (!rect || !rect.width) return;
    setAngleValue(((event.clientX - rect.left) / rect.width) * 359, false);
  }

  function onPointerDown(event: PointerEvent<HTMLDivElement>) {
    dragging.current = true;
    event.currentTarget.setPointerCapture(event.pointerId);
    fromPointer(event);
  }

  function onPointerMove(event: PointerEvent<HTMLDivElement>) {
    if (dragging.current) fromPointer(event);
  }

  function onPointerUp() {
    if (!dragging.current) return;
    dragging.current = false;
    emit({ id: challenge.id, angle: angleRef.current });
  }

  return (
    <Card.Stack>
      <Card.Subtitle style={{ marginBottom: 0 }}>{t("captcha.rotatePrompt")}</Card.Subtitle>
      <Card.CaptchaFigure style={{ height: "auto", minHeight: 120 }}>
        <div
          className="captcha-rotate-disc"
          style={{ width: `min(${size}px, 100%)`, aspectRatio: "1 / 1" }}
        >
          <img
            ref={masterRef}
            onLoad={measureThumb}
            src={captchaImageSrc(challenge.image)}
            alt={t("captcha.rotateAlt")}
            style={{ display: "block", width: "100%", height: "100%", objectFit: "cover" }}
          />
          <img
            ref={thumbRef}
            src={captchaImageSrc(challenge.thumb)}
            alt=""
            aria-hidden="true"
            style={{
              position: "absolute",
              left: "50%",
              top: "50%",
              width: thumbWidth ? `${thumbWidth}%` : "65%",
              height: "auto",
              transform: `translate(-50%, -50%) rotate(${angle}deg)`,
              transformOrigin: "center",
              pointerEvents: "none",
            }}
            onLoad={measureThumb}
          />
        </div>
      </Card.CaptchaFigure>
      {keyboard ? (
        <Card.Row style={{ padding: 8 }}>
          <Card.Input
            type="number"
            aria-label={t("captcha.angleLabel")}
            value={String(angle)}
            onChange={(e) => setAngleValue(Number(e.target.value))}
          />
          <span aria-live="polite">{angle}°</span>
        </Card.Row>
      ) : (
        <div
          ref={trackRef}
          className="captcha-slider"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={() => { dragging.current = false; }}
        >
          <span className="captcha-slider-track" />
          <button
            type="button"
            className="captcha-slider-handle"
            aria-label={t("captcha.angleLabel")}
            style={{ left: `${(angle / 359) * 100}%` }}
            onKeyDown={(event) => {
              if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
                event.preventDefault();
                setAngleValue(angleRef.current + (event.key === "ArrowRight" ? 5 : -5));
              }
            }}
          >
            →
          </button>
        </div>
      )}
      <Card.Meta>
        <span>{t("captcha.rotateHint")}</span>
        <span style={{ display: "flex", gap: 8 }}>
          <Card.Link type="button" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? t("captcha.clickMode") : t("captcha.keyboardMode")}
          </Card.Link>
          <Card.Link type="button" onClick={onRefresh}>{t("captcha.refresh")}</Card.Link>
        </span>
      </Card.Meta>
    </Card.Stack>
  );
}
