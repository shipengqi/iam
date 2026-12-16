import { useRef, useState, type PointerEvent } from "react";
import type { CaptchaChallenge } from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
import { useI18n } from "../i18n";
import type { CaptchaAnswer } from "./Captcha";
import { captchaImageSrc } from "./captcha-image";

interface SlideCaptchaProps {
  challenge: CaptchaChallenge;
  emit: (answer: CaptchaAnswer) => void;
  onRefresh: () => void;
}

/** 滑动拼图：主图作背景，缩略图跟随下方滑块移动；坐标按挑战的 width/height 换算。 */
export function SlideCaptcha({ challenge, emit, onRefresh }: SlideCaptchaProps) {
  const { t } = useI18n();
  const width = challenge.width || 300;
  const tileY = challenge.tile_y ?? 0;
  const trackRef = useRef<HTMLDivElement>(null);
  const masterRef = useRef<HTMLImageElement>(null);
  const thumbRef = useRef<HTMLImageElement>(null);
  const dragging = useRef(false);
  const xRef = useRef(5);
  const [x, setX] = useState(5);
  const [tileWidth, setTileWidth] = useState(0);
  const [keyboard, setKeyboard] = useState(false);

  function measureTile() {
    const master = masterRef.current;
    const thumb = thumbRef.current;
    if (master?.naturalWidth && thumb?.naturalWidth) {
      setTileWidth(width * thumb.naturalWidth / master.naturalWidth);
    }
  }

  const clamp = (value: number) => Math.max(0, Math.min(value, Math.max(0, width - tileWidth)));

  function moveTo(value: number) {
    const next = clamp(value);
    xRef.current = next;
    setX(next);
  }

  function fromPointer(event: PointerEvent<HTMLDivElement>) {
    const rect = trackRef.current?.getBoundingClientRect();
    if (!rect || !rect.width) return;
    moveTo(((event.clientX - rect.left) / rect.width) * width);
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
    emit({ id: challenge.id, x: Math.round(xRef.current), y: tileY });
  }

  function onKeyboardX(raw: string) {
    const value = Number(raw);
    if (!Number.isFinite(value)) return;
    moveTo(value);
    emit({ id: challenge.id, x: Math.round(xRef.current), y: tileY });
  }

  const imageWidth = width;
  const thumbLeftPercent = width ? (x / width) * 100 : 0;
  return (
    <Card.Stack>
      <Card.Subtitle style={{ marginBottom: 0 }}>{t("captcha.slidePrompt")}</Card.Subtitle>
      {keyboard ? (
        <Card.Row style={{ padding: 8 }}>
          <Card.Input
            type="number"
            aria-label={t("captcha.xLabel")}
            placeholder="x"
            value={String(Math.round(x))}
            onChange={(e) => onKeyboardX(e.target.value)}
          />
        </Card.Row>
      ) : (
        <Card.CaptchaFigure style={{ height: "auto", minHeight: 120 }}>
          <div style={{ position: "relative", width: "100%", maxWidth: imageWidth, height: "auto", touchAction: "none" }}>
            <img
              ref={masterRef}
              src={captchaImageSrc(challenge.image)}
              alt={t("captcha.slideAlt")}
              style={{ display: "block", width: "100%", height: "auto" }}
              onLoad={measureTile}
            />
            <img
              ref={thumbRef}
              onLoad={measureTile}
              src={captchaImageSrc(challenge.thumb)}
              alt=""
              aria-hidden="true"
              style={{
                position: "absolute",
                left: `${thumbLeftPercent}%`,
                top: `${tileY / (challenge.height || 160) * 100}%`,
                width: tileWidth ? `${tileWidth / width * 100}%` : undefined,
                height: "auto",
                pointerEvents: "none",
              }}
            />
          </div>
        </Card.CaptchaFigure>
      )}
      {!keyboard ? (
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
            aria-label={t("captcha.slidePrompt")}
            style={{ left: `${thumbLeftPercent}%` }}
            onKeyDown={(event) => {
              if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
                event.preventDefault();
                moveTo(xRef.current + (event.key === "ArrowRight" ? 8 : -8));
                emit({ id: challenge.id, x: Math.round(xRef.current), y: tileY });
              }
            }}
          >
            →
          </button>
        </div>
      ) : null}
      <Card.Meta>
        <span>{t("captcha.slideHint")}</span>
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
