import { useEffect, useState, type MouseEvent } from "react";
import { IAMClient, type CaptchaChallenge, type CaptchaMode } from "@iam/sdk-js";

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
}

const IMAGE_WIDTH = 300;
const IMAGE_HEIGHT = 160;

function imageSrc(value?: string): string | undefined {
  if (!value) return undefined;
  return value.startsWith("data:") ? value : `data:image/png;base64,${value}`;
}

export function Captcha({ client, mode, onChange }: CaptchaProps) {
  const [challenge, setChallenge] = useState<CaptchaChallenge | null>(null);
  const [answer, setAnswer] = useState<CaptchaAnswer | null>(null);
  const [loading, setLoading] = useState(false);
  const [keyboard, setKeyboard] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setKeyboard(false);
    void load();
  }, [client, mode]);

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
      setError(err instanceof Error ? err.message : "验证码加载失败");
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

  if (loading) return <div className="iam-meta">正在准备验证码…</div>;
  if (error) {
    return (
      <div className="iam-error">
        {error} <button type="button" className="iam-link" onClick={() => void load()}>重试</button>
      </div>
    );
  }
  if (!challenge) return <div className="iam-meta">验证码不可用</div>;

  if (mode === "image") {
    return (
      <div className="iam-stack">
        <img className="iam-captcha-image" src={imageSrc(challenge.data)} alt="字符验证码" />
        <input
          className="iam-input"
          placeholder="输入图中字符"
          value={answer?.text ?? ""}
          onChange={(event) => emit({ id: challenge.id, mode, text: event.target.value })}
        />
        <div className="iam-meta">
          <span>字符验证码</span>
          <button type="button" className="iam-link" onClick={() => void load()}>换一张</button>
        </div>
      </div>
    );
  }

  return (
    <div className="iam-stack">
      <p className="iam-subtitle" style={{ marginBottom: 0 }}>{challenge.prompt || "请点击图片中的目标"}</p>
      <div className="iam-captcha-figure" style={{ height: "auto", minHeight: 120 }}>
        {keyboard ? (
          <div className="iam-row" style={{ width: "100%", padding: 8 }}>
            <input className="iam-input" type="number" placeholder="x" aria-label="目标 x 坐标" onChange={(e) => setCoordinate("x", e.target.value)} />
            <input className="iam-input" type="number" placeholder="y" aria-label="目标 y 坐标" onChange={(e) => setCoordinate("y", e.target.value)} />
          </div>
        ) : (
          <img src={imageSrc(challenge.image)} alt={challenge.prompt || "点选验证码"} onClick={clickTarget} />
        )}
      </div>
      <div className="iam-meta">
        <span>点选目标 · x:{answer?.x ?? "--"} y:{answer?.y ?? "--"}</span>
        <span style={{ display: "flex", gap: 8 }}>
          <button type="button" className="iam-link" onClick={() => setKeyboard(!keyboard)}>
            {keyboard ? "点击模式" : "键盘输入"}
          </button>
          <button type="button" className="iam-link" onClick={() => void load()}>换一张</button>
        </span>
      </div>
    </div>
  );
}
