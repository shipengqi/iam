import { useEffect, useId, useState, type MouseEvent } from "react";
import { IAMClient, type CaptchaChallenge, type CaptchaMode } from "@iam/sdk-js";
import { Card } from "@iam/ui/card-view";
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
const TEXT_CAPTCHA_WIDTH = 120;
const TEXT_CAPTCHA_HEIGHT = 40;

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

  if (loading) return <Card.Meta>{t("captcha.loading")}</Card.Meta>;
  if (error) {
    return (
      <Card.Error>
        {error} <Card.Link type="button" onClick={() => void load()}>{t("common.retry")}</Card.Link>
      </Card.Error>
    );
  }
  if (!challenge) return <Card.Meta>{t("captcha.unavailable")}</Card.Meta>;

  // 服务端 prompt 可能是租户配置的中文文案；英文界面统一用本地提示，避免中英混杂。
  const behaviorPrompt = locale === "zh-CN" ? (challenge.prompt || t("captcha.behaviorPrompt")) : t("captcha.behaviorPrompt");

  if (mode === "image") {
    return (
      <Card.Stack>
        <Card.Row tone="captcha">
          <Card.Input
            id={inputId}
            tone="captcha"
            placeholder={t("captcha.imagePlaceholder")}
            value={answer?.text ?? ""}
            onChange={(event) => emit({ id: challenge.id, mode, text: event.target.value })}
          />
          <Card.CaptchaImage
            src={imageSrc(challenge.data)}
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

  return (
    <Card.Stack>
      <Card.Subtitle style={{ marginBottom: 0 }}>{behaviorPrompt}</Card.Subtitle>
      <Card.CaptchaFigure style={{ height: "auto", minHeight: 120 }}>
        {keyboard ? (
          <Card.Row style={{ width: "100%", padding: 8 }}>
            <Card.Input type="number" placeholder="x" aria-label={t("captcha.xLabel")} onChange={(e) => setCoordinate("x", e.target.value)} />
            <Card.Input type="number" placeholder="y" aria-label={t("captcha.yLabel")} onChange={(e) => setCoordinate("y", e.target.value)} />
          </Card.Row>
        ) : (
          <img src={imageSrc(challenge.image)} alt={behaviorPrompt || t("captcha.behaviorAlt")} onClick={clickTarget} />
        )}
      </Card.CaptchaFigure>
      <Card.Meta>
        <span>{t("captcha.coordinate", { x: answer?.x ?? "--", y: answer?.y ?? "--" })}</span>
        <span style={{ display: "flex", gap: 8 }}>
          <Card.Link type="button" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? t("captcha.clickMode") : t("captcha.keyboardMode")}
          </Card.Link>
          <Card.Link type="button" onClick={() => void load()}>{t("captcha.refresh")}</Card.Link>
        </span>
      </Card.Meta>
    </Card.Stack>
  );
}
