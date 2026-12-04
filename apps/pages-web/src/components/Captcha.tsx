import { useEffect, useId, useState, type MouseEvent } from "react";
import { IAMClient, type CaptchaChallenge, type CaptchaMode } from "@iam/sdk-js";
import { useI18n } from "../i18n";

export interface CaptchaAnswer {
  id: string;
  mode: CaptchaMode;
  text?: string;
  x?: number;
  y?: number;
}

interface CaptchaProps {
  client: IAMClient;
  mode: CaptchaMode;
  onChange?: (answer: CaptchaAnswer | null) => void;
  /** 提交失败后由页面递增，强制换一张未被消费的挑战。 */
  refreshKey?: number;
}

const IMAGE_WIDTH = 300;
const IMAGE_HEIGHT = 160;

function imageSrc(value?: string): string | undefined {
  if (!value) return undefined;
  return value.startsWith("data:") ? value : `data:image/png;base64,${value}`;
}

export function Captcha({ client, mode, onChange, refreshKey = 0 }: CaptchaProps) {
  const { locale, t } = useI18n();
  const inputId = useId();
  const [challenge, setChallenge] = useState<CaptchaChallenge | null>(null);
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  const [loading, setLoading] = useState(false);
  const [keyboard, setKeyboard] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setKeyboard(false);
    void load();
  }, [client, mode, refreshKey]);

  function emit(next: CaptchaAnswer | null) {
    setAnswer(next);
    onChange?.(next);
  }

  async function load() {
    setLoading(true);
    setError("");
    emit(null);
    try {
      const next = await client.getCaptcha(mode);
      setChallenge(next);
    } catch (err) {
      setChallenge(null);
      setError(err instanceof Error ? err.message : t("captcha.loadFailed"));
    } finally {
      setLoading(false);
    }
  }

  function clickTarget(event: MouseEvent<HTMLImageElement>) {
    if (!challenge) return;
    const rect = event.currentTarget.getBoundingClientRect();
    const x = Math.round(((event.clientX - rect.left) / rect.width) * IMAGE_WIDTH);
    const y = Math.round(((event.clientY - rect.top) / rect.height) * IMAGE_HEIGHT);
    emit({ id: challenge.id, mode, x: Math.max(0, x), y: Math.max(0, y) });
  }

  function setCoordinate(axis: "x" | "y", raw: string) {
    if (!challenge) return;
    const value = Number(raw);
    const next = { id: challenge.id, mode, ...answer, [axis]: Number.isFinite(value) ? value : 0 };
    emit(next);
  }

  if (loading) return <div className="iam-meta">{t("captcha.loading")}</div>;
  if (error) {
    return (
      <div className="iam-error">
        {error} <button type="button" className="iam-link" onClick={() => void load()}>{t("common.retry")}</button>
      </div>
    );
  }
  if (!challenge) return <div className="iam-meta">{t("captcha.unavailable")}</div>;

  // 服务端 prompt 可能是租户配置的中文文案；英文界面统一用本地提示，避免中英混杂。
  const behaviorPrompt = locale === "zh-CN" ? (challenge.prompt || t("captcha.behaviorPrompt")) : t("captcha.behaviorPrompt");

  if (mode === "image") {
    return (
      <div className="iam-stack">
        <div className="iam-row iam-captcha-row">
          <input
            id={inputId}
            className="iam-input iam-captcha-input"
            placeholder={t("captcha.imagePlaceholder")}
            value={answer?.text ?? ""}
            onChange={(event) => emit({ id: challenge.id, mode, text: event.target.value })}
          />
          <img
            className="iam-captcha-image"
            src={imageSrc(challenge.data)}
            alt={t("captcha.imageAlt")}
            width={120}
            height={40}
          />
        </div>
        <div className="iam-meta">
          <label htmlFor={inputId}>{t("captcha.imageAlt")}</label>
          <button type="button" className="iam-link" onClick={() => void load()}>{t("captcha.refresh")}</button>
        </div>
      </div>
    );
  }

  return (
    <div className="iam-stack">
      <p className="iam-subtitle" style={{ marginBottom: 0 }}>{behaviorPrompt}</p>
      <div className="iam-captcha-figure" style={{ height: "auto", minHeight: 120 }}>
        {keyboard ? (
          <div className="iam-row" style={{ width: "100%", padding: 8 }}>
            <input className="iam-input" type="number" placeholder="x" aria-label={t("captcha.xLabel")} onChange={(e) => setCoordinate("x", e.target.value)} />
            <input className="iam-input" type="number" placeholder="y" aria-label={t("captcha.yLabel")} onChange={(e) => setCoordinate("y", e.target.value)} />
          </div>
        ) : (
          <img src={imageSrc(challenge.image)} alt={behaviorPrompt || t("captcha.behaviorAlt")} onClick={clickTarget} />
        )}
      </div>
      <div className="iam-meta">
        <span>{t("captcha.coordinate", { x: answer?.x ?? "--", y: answer?.y ?? "--" })}</span>
        <span style={{ display: "flex", gap: 8 }}>
          <button type="button" className="iam-link" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? t("captcha.clickMode") : t("captcha.keyboardMode")}
          </button>
          <button type="button" className="iam-link" onClick={() => void load()}>{t("captcha.refresh")}</button>
        </span>
      </div>
    </div>
  );
}
