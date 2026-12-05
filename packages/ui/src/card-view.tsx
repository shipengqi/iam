// 共享卡片的语义原语：托管页与品牌登录卡片都经此渲染，类名不进入调用方的 interface。
// 这是 @iam/ui 的 TSX 子路径，主入口保持纯 TS；新增样式先改 view-classes 声明，
// 再由同包漂移测试核对样式表，调用方无需（也不应）写 .iam-* 字符串。

import type { ComponentProps, CSSProperties } from "react";
import { VIEW_CLASS } from "./view-classes.ts";

function cx(...values: Array<string | false | undefined>): string {
  return values.filter((value): value is string => Boolean(value)).join(" ");
}

type DivProps = Omit<ComponentProps<"div">, "className">;
type ParagraphProps = Omit<ComponentProps<"p">, "className">;
type LabelProps = Omit<ComponentProps<"label">, "className">;
type SpanProps = Omit<ComponentProps<"span">, "className">;
type ButtonProps = Omit<ComponentProps<"button">, "className">;
type InputProps = Omit<ComponentProps<"input">, "className">;
type ImageProps = Omit<ComponentProps<"img">, "className">;
type CodeProps = Omit<ComponentProps<"code">, "className">;

function Form({ children, ...props }: Omit<ComponentProps<"form">, "className">) {
  return <form className={VIEW_CLASS.card} {...props}>{children}</form>;
}

function Section({ children, ...props }: Omit<ComponentProps<"section">, "className">) {
  return <section className={VIEW_CLASS.card} {...props}>{children}</section>;
}

function Title({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.title} {...props}>{children}</div>;
}

function Subtitle({ children, ...props }: ParagraphProps) {
  return <p className={VIEW_CLASS.subtitle} {...props}>{children}</p>;
}

function Stack({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.stack} {...props}>{children}</div>;
}

function Field({ children, ...props }: LabelProps) {
  return <label className={VIEW_CLASS.label} {...props}>{children}</label>;
}

function Input({ tone = "plain", ...props }: InputProps & { tone?: "plain" | "code" | "captcha" }) {
  return (
    <input
      className={cx(VIEW_CLASS.input, tone === "code" && VIEW_CLASS.code, tone === "captcha" && VIEW_CLASS.captchaInput)}
      {...props}
    />
  );
}

function Code({ children, ...props }: CodeProps) {
  return <code className={VIEW_CLASS.code} {...props}>{children}</code>;
}

function Row({ children, tone = "plain", ...props }: DivProps & { tone?: "plain" | "captcha" }) {
  return <div className={cx(VIEW_CLASS.row, tone === "captcha" && VIEW_CLASS.captchaRow)} {...props}>{children}</div>;
}

function Button({ children, ...props }: ButtonProps) {
  return <button className={VIEW_CLASS.button} {...props}>{children}</button>;
}

function Links({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.links} {...props}>{children}</div>;
}

function Link({ children, ...props }: ButtonProps) {
  return <button className={VIEW_CLASS.link} {...props}>{children}</button>;
}

function StaticLink({ children, ...props }: SpanProps) {
  return <span className={cx(VIEW_CLASS.link, VIEW_CLASS.linkStatic)} {...props}>{children}</span>;
}

function Error({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.error} {...props}>{children}</div>;
}

function Notice({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.notice} {...props}>{children}</div>;
}

function Success({ children, ...props }: ParagraphProps) {
  return <p className={VIEW_CLASS.success} {...props}>{children}</p>;
}

function Meta({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.meta} {...props}>{children}</div>;
}

/** 强度条自己拥有填充比例与 aria 文案，调用方只交出 0–100 与标签。 */
function Meter({ value, label, style }: { value: number; label: string; style?: CSSProperties }) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div className={VIEW_CLASS.meter} aria-label={label} style={style}>
      <div style={{ width: `${pct}%` }} />
    </div>
  );
}

function CaptchaImage(props: ImageProps) {
  return <img className={VIEW_CLASS.captchaImage} {...props} />;
}

function CaptchaFigure({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.captchaFigure} {...props}>{children}</div>;
}

function CaptchaPlaceholder({ children, ...props }: DivProps) {
  return <div className={VIEW_CLASS.captchaPlaceholder} {...props}>{children}</div>;
}

/** 唯一对外 seam：语义标签，不暴露任何类名。 */
export const Card = {
  Form,
  Section,
  Title,
  Subtitle,
  Stack,
  Field,
  Input,
  Code,
  Row,
  Button,
  Links,
  Link,
  StaticLink,
  Error,
  Notice,
  Success,
  Meta,
  Meter,
  CaptchaImage,
  CaptchaFigure,
  CaptchaPlaceholder,
} as const;

export type CardPrimitives = typeof Card;
