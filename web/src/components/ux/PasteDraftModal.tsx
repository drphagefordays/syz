import { ClipboardPaste, X } from "lucide-react";
import { useMemo, useState } from "react";
import { parseNotesToDraftTriad, type ParsedDraftTriad } from "../../lib/paste-to-draft.ts";
import { detectPossibleSecret } from "../../lib/secret-guard.ts";
import { Badge, Button } from "../ui/Primitives.tsx";

export function PasteDraftModal({
  onClose,
  onCreateDraft,
}: {
  onClose: () => void;
  onCreateDraft: (parsed: ParsedDraftTriad) => Promise<void>;
}) {
  const [raw, setRaw] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const parsed = useMemo(() => parseNotesToDraftTriad(raw), [raw]);
  const secretHit = useMemo(() => detectPossibleSecret(raw), [raw]);

  async function handleSubmit() {
    if (!parsed.goalTitle) return;
    setError(null);
    setBusy(true);
    try {
      await onCreateDraft(parsed);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create draft");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-40 flex items-center justify-center bg-black/60 p-4 backdrop-blur-sm"
      role="dialog"
      aria-label="Paste notes to draft"
    >
      <div className="w-full max-w-lg rounded-xl border border-syz-border bg-syz-surface">
        <div className="flex items-center justify-between border-b border-syz-border px-4 py-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <ClipboardPaste className="h-4 w-4 text-syz-cyan" />
            Paste notes → draft TO / BY / USING
          </h2>
          <Button variant="ghost" className="px-2" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" />
          </Button>
        </div>
        <div className="space-y-3 p-4 text-xs">
          <p className="text-syz-muted">
            Parsed 100% locally in your browser (no AI or server sees your text). Use optional{" "}
            <code className="font-mono">TO:</code>, <code className="font-mono">BY:</code>,{" "}
            <code className="font-mono">USING:</code> prefixes or plain bullet lines.
          </p>
          <textarea
            rows={5}
            value={raw}
            onChange={(e) => setRaw(e.target.value)}
            placeholder={"TO: set up garden shed\nBY: print action log\nBY: purchase supplies\nUSING: shared template, lobby printer"}
            className="w-full rounded-lg border border-syz-border bg-syz-bg p-3 font-mono text-xs text-syz-text focus:border-syz-cyan focus:outline-none"
          />
          {error && (
            <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk">
              {error}
            </div>
          )}
          {secretHit && (
            <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk">
              Heads up: looks like a <strong>{secretHit}</strong>. Avoid pasting live credentials —
              use a <code className="font-mono">permission_ref</code> resource pointing to an
              external vault instead.
            </div>
          )}
          {parsed.goalTitle && (
            <div className="space-y-1.5 rounded-lg border border-syz-border bg-syz-bg p-3">
              <p>
                <Badge tone="cyan">TO</Badge> <strong className="ml-1">{parsed.goalTitle}</strong>
              </p>
              {parsed.methods.length > 0 && (
                <p className="text-syz-muted">
                  <Badge tone="neutral">BY ×{parsed.methods.length}</Badge>{" "}
                  <span className="ml-1">{parsed.methods.join(" · ")}</span>
                </p>
              )}
              {parsed.resources.length > 0 && (
                <p className="text-syz-muted">
                  <Badge tone="amber">USING ×{parsed.resources.length}</Badge>{" "}
                  <span className="ml-1">{parsed.resources.join(" · ")}</span>
                </p>
              )}
            </div>
          )}
        </div>
        <div className="flex justify-end gap-2 border-t border-syz-border px-4 py-3">
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!parsed.goalTitle || busy} onClick={handleSubmit}>
            {busy ? "Creating..." : "Create Exploring draft"}
          </Button>
        </div>
      </div>
    </div>
  );
}
