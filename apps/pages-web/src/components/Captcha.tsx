import { useEffect, useId, useRef, useState, type MouseEvent } from "react";
import {
  IAMClient,
  type CaptchaAnswer,
  type CaptchaChallenge,
  type CaptchaBehaviorType,
  type CaptchaKind,
} from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
import { useI18n } from "../i18n";
import { RotateCaptcha } from "./RotateCaptcha";
import { SlideCaptcha } from "./SlideCaptcha";
import { captchaImageSrc } from "./captcha-image";

export type { CaptchaAnswer };

interface CaptchaProps {
  client: IAMClient;
  kind: CaptchaKind;
  onChange?: (answer: CaptchaAnswer | null) => void;
  /** 提交失败后由页面递增，强制换一张未被消费的挑战。 */
  refreshKey?: number;
}

const TEXT_CAPTCHA_WIDTH = 120;
const TEXT_CAPTCHA_HEIGHT = 40;
const MAX_CLICK_POINTS = 6;

export function Captcha({ client, kind, onChange, refreshKey = 0 }: CaptchaProps) {
  const { locale, t } = useI18n();
  const inputId = useId();
  const [challenge, setChallenge] = useState<CaptchaChallenge | null>(null);
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  const [points, setPoints] = useState<Array<{ x: number; y: number }>>([]);
  const [keyboardPoint, setKeyboardPoint] = useState({ x: "", y: "" });
  const [loading, setLoading] = useState(false);
  const [keyboard, setKeyboard] = useState(false);
  const [error, setError] = useState("");
  const generation = useRef(0);

  useEffect(() => {
    setKeyboard(false);
    void load();
    return () => { generation.current++; };
  }, [client, kind, refreshKey]);

  function emit(next: CaptchaAnswer | null) {
    setAnswer(next);
    onChange?.(next);
  }

  async function load() {
    const run = ++generation.current;
    setLoading(true);
    setChallenge(null);
    setError("");
    emit(null);
    setPoints([]);
    setKeyboardPoint({ x: "", y: "" });
    try {
      const next = await client.getCaptcha(kind);
      if (run !== generation.current) return;
      setChallenge(next);
    } catch {
      if (run !== generation.current) return;
      // 服务端 message 永不进 UI（error-code.ts 不变量）：统一本地化兜底，
      // 避免英文原文、内部错误码或未认证端点泄露账号存在性。
      setChallenge(null);
      setError(t("captcha.loadFailed"));
    } finally {
      if (run === generation.current) setLoading(false);
    }
  }

  function emitPoints(next: Array<{ x: number; y: number }>) {
    if (!challenge) return;
    setPoints(next);
    emit({ id: challenge.id, points: next });
  }

  function clickTarget(event: MouseEvent<HTMLImageElement>) {
    if (!challenge || points.length >= MAX_CLICK_POINTS) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const width = challenge.width || 300;
    const height = challenge.height || 160;
    const x = Math.round(((event.clientX - rect.left) / rect.width) * width);
    const y = Math.round(((event.clientY - rect.top) / rect.height) * height);
    emitPoints([...points, { x: Math.max(0, x), y: Math.max(0, y) }]);
  }

  function addKeyboardPoint() {
    const x = Number(keyboardPoint.x);
    const y = Number(keyboardPoint.y);
    if (!Number.isFinite(x) || !Number.isFinite(y) || points.length >= MAX_CLICK_POINTS) return;
    emitPoints([...points, { x: Math.max(0, Math.round(x)), y: Math.max(0, Math.round(y)) }]);
    setKeyboardPoint({ x: "", y: "" });
  }

  if (loading) return <Card.Meta>{t("captcha.loading")}</Card.Meta>;
  if (error) {
    return (
      <Card.Error>
        {error} <Card.Link type="button" onClick={() => void load()}>{t("common.retry")}</Card.Link>
      </Card.Error>
    );
  }
  if (!challenge) return <Card.Meta>{t("captcha.unavailable")}</Card.Meta>;

  if (challenge.kind === "image") {
    return (
      <Card.Stack>
        <Card.Row tone="captcha">
          <Card.Input
            id={inputId}
            tone="captcha"
            placeholder={t("captcha.imagePlaceholder")}
            value={answer?.text ?? ""}
            onChange={(event) => emit({ id: challenge.id, text: event.target.value })}
          />
          <Card.CaptchaImage
            src={captchaImageSrc(challenge.data)}
            alt={t("captcha.imageAlt")}
            width={TEXT_CAPTCHA_WIDTH}
            height={TEXT_CAPTCHA_HEIGHT}
          />
        </Card.Row>
        <Card.Meta>
          <label htmlFor={inputId}>{t("captcha.imageAlt")}</label>
          <Card.Link type="button" onClick={() => void load()}>{t("captcha.refresh")}</Card.Link>
        </Card.Meta>
      </Card.Stack>
    );
  }

  // 行为类型只信挑战携带的 behavior；缺省按 click 兼容旧挑战。
  const behavior: CaptchaBehaviorType = challenge.behavior ?? "click";
  if (behavior === "slide") {
    return <SlideCaptcha key={challenge.id} challenge={challenge} emit={emit} onRefresh={() => void load()} />;
  }
  if (behavior === "rotate") {
    return <RotateCaptcha key={challenge.id} challenge={challenge} emit={emit} onRefresh={() => void load()} />;
  }

  // 中文模式沿用服务端定制 prompt；英文界面统一用本地提示，避免中英混杂。
  const clickPrompt = locale === "zh-CN" ? (challenge.prompt || t("captcha.behaviorPrompt")) : t("captcha.behaviorPrompt");
  const width = challenge.width || 300;
  const height = challenge.height || 160;
  return (
    <Card.Stack>
      <Card.Subtitle style={{ marginBottom: 0 }}>{clickPrompt}</Card.Subtitle>
      <Card.CaptchaFigure style={{ height: "auto", minHeight: 120 }}>
        {keyboard ? (
          <Card.Row style={{ width: "100%", padding: 8 }}>
            <Card.Input
              type="number"
              placeholder="x"
              aria-label={t("captcha.xLabel")}
              value={keyboardPoint.x}
              onChange={(e) => setKeyboardPoint({ ...keyboardPoint, x: e.target.value })}
            />
            <Card.Input
              type="number"
              placeholder="y"
              aria-label={t("captcha.yLabel")}
              value={keyboardPoint.y}
              onChange={(e) => setKeyboardPoint({ ...keyboardPoint, y: e.target.value })}
            />
            <Card.Link type="button" onClick={addKeyboardPoint}>{t("captcha.addPoint")}</Card.Link>
          </Card.Row>
        ) : (
          <div style={{ position: "relative", width: "100%" }}>
            <img
              src={captchaImageSrc(challenge.image)}
              alt={t("captcha.behaviorAlt")}
              onClick={clickTarget}
              style={{ display: "block", width: "100%", height: "auto", cursor: "crosshair" }}
            />
            {points.map((point, index) => (
              <span
                key={index}
                className="captcha-click-point"
                aria-hidden="true"
                style={{ left: `${(point.x / width) * 100}%`, top: `${(point.y / height) * 100}%` }}
              >
                {index + 1}
              </span>
            ))}
          </div>
        )}
      </Card.CaptchaFigure>
      <Card.Meta>
        <span>{t("captcha.pointCount", { count: points.length })}</span>
        <span style={{ display: "flex", gap: 8 }}>
          {points.length ? (
            <Card.Link type="button" onClick={() => emitPoints(points.slice(0, -1))}>
              {t("captcha.undoPoint")}
            </Card.Link>
          ) : null}
          <Card.Link type="button" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? t("captcha.clickMode") : t("captcha.keyboardMode")}
          </Card.Link>
          <Card.Link type="button" onClick={() => void load()}>{t("captcha.refresh")}</Card.Link>
        </span>
      </Card.Meta>
    </Card.Stack>
  );
}
