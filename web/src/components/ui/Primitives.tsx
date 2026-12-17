import * as Dialog from "@radix-ui/react-dialog";
import * as Tooltip from "@radix-ui/react-tooltip";
import { HelpCircle, X } from "lucide-react";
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
  const pxCls = /(?:^|\s)p[x]?-/.test(className) ? "" : "px-4";
  const pyCls = /(?:^|\s)p[y]?-/.test(className) ? "" : "py-2";
  const textCls = /(?:^|\s)text-(?:xs|sm|base|lg|xl|\[)/.test(className) ? "" : "text-sm";
  const base =
    `inline-flex items-center justify-center gap-2 rounded-lg ${pxCls} ${pyCls} ${textCls} font-medium transition disabled:cursor-not-allowed disabled:opacity-50`;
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
        className={`${widthCls} rounded-lg border border-syz-border-strong bg-syz-bg px-3 py-2 text-sm text-syz-text placeholder:text-syz-muted focus:border-syz-cyan focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-syz-cyan ${className}`}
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
 * Uses a 24×24px minimum target for WCAG 2.2 AA touch/pointer ergonomics.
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
          className={`inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-syz-muted transition hover:bg-syz-surface2 hover:text-syz-cyan focus-visible:text-syz-cyan ${className}`}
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

/**
 * Accessible modal dialog or slide-over drawer built on `@radix-ui/react-dialog`
 * (focus trap, focus restoration, Escape key, backdrop click, `aria-modal`).
 */
export function ModalDialog({
  open,
  onOpenChange,
  title,
  description,
  children,
  footer,
  placement = "center",
  className = "max-w-lg",
  hideCloseButton = false,
  headerActions,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  placement?: "center" | "right";
  className?: string;
  hideCloseButton?: boolean;
  headerActions?: ReactNode;
}) {
  const positionCls =
    placement === "right"
      ? `fixed inset-y-0 right-0 z-50 flex h-full w-full flex-col border-l border-syz-border bg-syz-surface text-syz-text shadow-2xl focus:outline-none ${className}`
      : `fixed left-1/2 top-1/2 z-50 flex max-h-[88vh] w-[calc(100%-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-xl border border-syz-border bg-syz-surface text-syz-text shadow-2xl focus:outline-none ${className}`;

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-sm" />
        <Dialog.Content
          {...(description ? {} : { "aria-describedby": undefined })}
          className={positionCls}
        >
          <div className="flex items-start justify-between gap-3 border-b border-syz-border px-4 py-3">
            <div className="min-w-0">
              <Dialog.Title className="text-sm font-semibold text-syz-text">
                {title}
              </Dialog.Title>
              {description ? (
                <Dialog.Description className="mt-0.5 text-xs text-syz-muted">
                  {description}
                </Dialog.Description>
              ) : null}
            </div>
            <div className="flex shrink-0 items-center gap-1">
              {headerActions}
              {!hideCloseButton && (
                <Dialog.Close asChild>
                  <button
                    type="button"
                    aria-label="Close dialog"
                    className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-syz-muted transition hover:bg-syz-surface2 hover:text-syz-text"
                  >
                    <X className="h-4 w-4" />
                  </button>
                </Dialog.Close>
              )}
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto p-4">{children}</div>
          {footer ? (
            <div className="flex items-center justify-end gap-2 border-t border-syz-border px-4 py-3">
              {footer}
            </div>
          ) : null}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

/** Accessible replacement for `window.confirm` on destructive or sensitive actions. */
export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  variant = "danger",
  busy = false,
  onConfirm,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: "danger" | "primary";
  busy?: boolean;
  onConfirm: () => void | Promise<void>;
}) {
  return (
    <ModalDialog
      open={open}
      onOpenChange={(next) => {
        if (!busy) onOpenChange(next);
      }}
      title={title}
      className="max-w-md"
      footer={
        <>
          <Button variant="secondary" className="px-3 py-1.5 text-xs" disabled={busy} onClick={() => onOpenChange(false)}>
            {cancelLabel}
          </Button>
          <Button
            variant={variant}
            className="px-3 py-1.5 text-xs"
            disabled={busy}
            onClick={() => void onConfirm()}
          >
            {busy ? "Working…" : confirmLabel}
          </Button>
        </>
      }
    >
      <div className="text-xs leading-relaxed text-syz-muted">{description}</div>
    </ModalDialog>
  );
}
