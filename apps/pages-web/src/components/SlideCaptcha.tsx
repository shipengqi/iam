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

/** 滑动拼图：主图作背景，缩略图从左侧拖到缺口。坐标按挑战的 width/height 换算。 */
export function SlideCaptcha({ challenge, emit, onRefresh }: SlideCaptchaProps) {
  const { t } = useI18n();
  const width = challenge.width || 300;
  const tileY = challenge.tile_y ?? 0;
  const ref = useRef<HTMLDivElement>(null);
  const drag = useRef<{ pointerX: number; originX: number } | null>(null);
  const [tileWidth, setTileWidth] = useState(0);
  const [x, setX] = useState(5);
  const [keyboard, setKeyboard] = useState(false);

  const clamp = (value: number) => Math.max(0, Math.min(value, Math.max(0, width - tileWidth)));

  function onPointerDown(event: PointerEvent<HTMLDivElement>) {
    if (!tileWidth) return;
    drag.current = { pointerX: event.clientX, originX: x };
    event.currentTarget.setPointerCapture(event.pointerId);
  }

  function onPointerMove(event: PointerEvent<HTMLDivElement>) {
    if (!drag.current) return;
    const rect = ref.current?.getBoundingClientRect();
    if (!rect || !rect.width) return;
    const scale = width / rect.width;
    setX(clamp(drag.current.originX + (event.clientX - drag.current.pointerX) * scale));
  }

  function onPointerUp() {
    if (!drag.current) return;
    drag.current = null;
    emit({ id: challenge.id, mode: "behavior", x: Math.round(x), y: tileY });
  }

  function onKeyboardX(raw: string) {
    const value = Number(raw);
    if (!Number.isFinite(value)) return;
    const next = clamp(value);
    setX(next);
    emit({ id: challenge.id, mode: "behavior", x: Math.round(next), y: tileY });
  }

  // 缩略图的自然尺寸与主图自然尺寸之比，决定它在 CSS 中的显示宽度。
  const imageWidth = width;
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
          <div
            ref={ref}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerUp}
            style={{ position: "relative", width: "100%", maxWidth: imageWidth, height: "auto", touchAction: "none" }}
          >
            <img
              src={captchaImageSrc(challenge.image)}
              alt={t("captcha.slideAlt")}
              style={{ display: "block", width: "100%", height: "auto" }}
              onLoad={(e) => {
                const thumb = e.currentTarget.nextElementSibling as HTMLImageElement | null;
                if (!thumb || !e.currentTarget.naturalWidth) return;
                setTileWidth((width * thumb.naturalWidth) / e.currentTarget.naturalWidth);
              }}
            />
            <img
              src={captchaImageSrc(challenge.thumb)}
              alt=""
              aria-hidden="true"
              style={{ position: "absolute", left: x, top: tileY, width: tileWidth || undefined, height: "auto", pointerEvents: "none" }}
            />
          </div>
        </Card.CaptchaFigure>
      )}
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
