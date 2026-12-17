import { Undo2, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "../ui/Primitives.tsx";

export interface UndoAction {
  label: string;
  onUndo: () => Promise<void>;
}

export function UndoToast({
  action,
  onDismiss,
}: {
  action: UndoAction | null;
  onDismiss: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    setBusy(false);
    if (!action) return;
    const t = window.setTimeout(onDismiss, 30_000);
    return () => window.clearTimeout(t);
  }, [action, onDismiss]);

  if (!action) return null;
  return (
    <div
      role="status"
      className="fixed bottom-4 left-1/2 z-50 flex w-[calc(100%-2rem)] max-w-md -translate-x-1/2 items-center justify-between gap-3 rounded-xl border border-syz-cyan/50 bg-syz-surface px-4 py-2.5 text-xs shadow-xl"
    >
      <div>
        <span>{action.label}</span>
        {error && <p className="mt-0.5 text-[11px] text-syz-magenta">{error}</p>}
      </div>
      <Button
        variant="secondary"
        className="px-2.5 py-1 text-xs"
        disabled={busy}
        onClick={async () => {
          setBusy(true);
          setError(null);
          try {
            await action.onUndo();
            onDismiss();
          } catch (err) {
            setError(err instanceof Error ? err.message : "Could not undo");
            setBusy(false);
          }
        }}
      >
        <Undo2 className="h-3.5 w-3.5" />
        {busy ? "Restoring..." : "Undo"}
      </Button>
      <button
        type="button"
        onClick={onDismiss}
        aria-label="Dismiss"
        className="text-syz-muted hover:text-syz-text"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}
