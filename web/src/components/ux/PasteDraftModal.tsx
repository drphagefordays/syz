import { ClipboardPaste } from "lucide-react";
import { useMemo, useState } from "react";
import { parseNotesToDraftTriad, type ParsedDraftTriad } from "../../lib/paste-to-draft.ts";
import { detectPossibleSecret } from "../../lib/secret-guard.ts";
import { Badge, Button, ModalDialog } from "../ui/Primitives.tsx";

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
  const orphanResources = parsed.resources.length > 0 && parsed.methods.length === 0;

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
    <ModalDialog
      open
      onOpenChange={(next) => {
        if (!next && !busy) onClose();
      }}
      className="max-w-lg"
      title={
        <span className="flex items-center gap-2">
          <ClipboardPaste className="h-4 w-4 text-syz-cyan" />
          Paste notes → draft TO / BY / USING
        </span>
      }
      footer={
        <>
          <Button variant="ghost" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={!parsed.goalTitle || busy} onClick={handleSubmit}>
            {busy ? "Creating..." : "Create Exploring draft"}
          </Button>
        </>
      }
    >
      <div className="space-y-3 text-xs">
        <p className="text-syz-muted">
          Parsed 100% locally in your browser (no AI or server sees your text). Use optional{" "}
          <code className="font-mono">TO:</code>, <code className="font-mono">BY:</code>,{" "}
          <code className="font-mono">USING:</code> prefixes or plain bullet/numbered lines.
        </p>
        <textarea
          rows={5}
          value={raw}
          onChange={(e) => setRaw(e.target.value)}
          aria-label="Paste chat notes or bullet list"
          placeholder={
            "TO: set up garden shed\nBY: print action log\nBY: purchase supplies\nUSING: shared template, lobby printer"
          }
          className="w-full rounded-lg border border-syz-border-strong bg-syz-bg p-3 font-mono text-xs text-syz-text placeholder:text-syz-muted focus:border-syz-cyan focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-syz-cyan"
        />
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk"
          >
            {error}
          </div>
        )}
        {secretHit && (
          <div
            role="alert"
            className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk"
          >
            Heads up: looks like a <strong>{secretHit}</strong>. Avoid pasting live credentials —
            use a <code className="font-mono">permission_ref</code> resource pointing to an
            external vault instead.
          </div>
        )}
        {orphanResources && (
          <div className="rounded-lg border border-syz-amber/60 bg-syz-amber/10 px-3 py-2 text-syz-amberInk">
            Add at least one <code className="font-mono">BY:</code> step line so your{" "}
            {parsed.resources.length} <code className="font-mono">USING</code> item(s) can be
            attached to it; otherwise only the <code className="font-mono">TO</code> goal will be
            created.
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
    </ModalDialog>
  );
}
