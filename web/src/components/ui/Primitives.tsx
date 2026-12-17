import * as Tooltip from "@radix-ui/react-tooltip";
import { HelpCircle } from "lucide-react";
import {
  forwardRef,
  useState,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
} from "react";

type ButtonVariant = "primary" | "secondary" | "ghost" | "danger";

export const Button = forwardRef<
  HTMLButtonElement,
  ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant }
>(function Button({ variant = "primary", className = "", type = "button", ...props }, ref) {
  const base =
    "inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2 text-sm font-medium transition disabled:cursor-not-allowed disabled:opacity-50";
  const variants: Record<ButtonVariant, string> = {
    primary:
      "bg-syz-cyan text-white hover:brightness-110 dark:text-slate-950",
    secondary:
      "border border-syz-border bg-syz-surface2 text-syz-text hover:border-syz-cyan/60",
    ghost: "text-syz-muted hover:bg-syz-surface2 hover:text-syz-text",
    danger:
      "border border-syz-magenta/60 bg-syz-magenta/15 text-syz-magentaInk hover:bg-syz-magenta/25",
  };
  return <button ref={ref} type={type} className={`${base} ${variants[variant]} ${className}`} {...props} />;
});

export function Card({
  className = "",
  children,
}: {
  className?: string;
  children: ReactNode;
}) {
  return (
    <div
      className={`rounded-xl border border-syz-border bg-syz-surface/90 p-5 shadow-sm backdrop-blur ${className}`}
    >
      {children}
    </div>
  );
}

type BadgeTone = "neutral" | "cyan" | "amber" | "magenta" | "emerald";

export function Badge({
  tone = "neutral",
  className = "",
  children,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
}) {
  const tones: Record<BadgeTone, string> = {
    neutral: "border-syz-border bg-syz-surface2 text-syz-muted",
    cyan: "border-syz-cyan/50 bg-syz-cyan/15 text-syz-cyanInk",
    amber: "border-syz-amber/50 bg-syz-amber/15 text-syz-amberInk",
    magenta: "border-syz-magenta/50 bg-syz-magenta/15 text-syz-magentaInk",
    emerald: "border-syz-emerald/50 bg-syz-emerald/15 text-syz-emeraldInk",
  };
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${tones[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className = "", ...props }, ref) {
    const widthCls = /(?:^|\s)w-/.test(className) ? "" : "w-full";
    return (
      <input
        ref={ref}
        className={`${widthCls} rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-sm text-syz-text placeholder:text-syz-muted/70 focus:border-syz-cyan focus:outline-none ${className}`}
        {...props}
      />
    );
  }
);

export function InfoTip({
  content,
  children,
}: {
  content: string;
  children: ReactNode;
}) {
  return (
    <Tooltip.Root delayDuration={250}>
      <Tooltip.Trigger asChild>{children}</Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={6}
          className="z-50 max-w-xs rounded-lg border border-syz-border bg-syz-surface px-3 py-2 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-syz-text shadow-lg"
        >
          {content}
          <Tooltip.Arrow className="fill-syz-border" />
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}

/**
 * Compact inline `(?)` tooltip trigger. Opens on hover, keyboard focus, and
 * tap/click (for touch devices) without activating surrounding buttons/labels.
 */
export function HelpTip({
  content,
  label = "More info",
  className = "",
}: {
  content: string;
  label?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <Tooltip.Root open={open} onOpenChange={setOpen} delayDuration={200}>
      <Tooltip.Trigger asChild>
        <button
          type="button"
          aria-label={label}
          onClick={(e) => {
            e.preventDefault();
            e.stopPropagation();
            setOpen((prev) => !prev);
          }}
          className={`inline-flex shrink-0 items-center justify-center rounded-full text-syz-muted/80 transition hover:text-syz-cyan focus-visible:text-syz-cyan ${className}`}
        >
          <HelpCircle className="h-3.5 w-3.5" />
        </button>
      </Tooltip.Trigger>
      <Tooltip.Portal>
        <Tooltip.Content
          sideOffset={6}
          collisionPadding={12}
          className="z-50 max-w-xs rounded-lg border border-syz-border bg-syz-surface px-3 py-2 text-left text-xs font-normal normal-case leading-relaxed tracking-normal text-syz-text shadow-lg"
        >
          {content}
          <Tooltip.Arrow className="fill-syz-border" />
        </Tooltip.Content>
      </Tooltip.Portal>
    </Tooltip.Root>
  );
}
