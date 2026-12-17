import { fromBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery } from "@tanstack/react-query";
import { Copy, Lock } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../api/client.ts";
import type { DecryptedGoalPayload } from "../../api/types.ts";
import {
  buildCloneChecklist,
  buildEncryptedCloneBatch,
  type CloneChecklistItem,
} from "../../domain/clone.ts";
import { Badge, Button, Input, ModalDialog } from "../ui/Primitives.tsx";

export function CloneModal({
  spaceId,
  goalId,
  keyring,
  circleKeyrings,
  onClose,
  onCloned,
}: {
  spaceId: string;
  goalId: string;
  keyring: ScopeKeyring;
  circleKeyrings: ReadonlyMap<string, ScopeKeyring>;
  onClose: () => void;
  onCloned: (newRootId: string) => void;
}) {
  const [checklist, setChecklist] = useState<CloneChecklistItem[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [titles, setTitles] = useState<Record<string, string>>({});
  const [titlesReady, setTitlesReady] = useState(false);
  const [startExecuting, setStartExecuting] = useState(true);
  const [suffix, setSuffix] = useState(" (next)");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const query = useQuery({
    queryKey: ["upstream-skeleton", spaceId, goalId],
    queryFn: () => api.clone.getUpstreamSkeleton(spaceId, goalId),
  });

  useEffect(() => {
    const sk = query.data;
    if (!sk) return;
    let cancelled = false;
    setTitlesReady(false);
    const items = buildCloneChecklist(sk);
    setChecklist(items);
    setSelected(new Set(items.filter((i) => i.defaultSelected).map((i) => i.goalId)));

    (async () => {
      const nextTitles: Record<string, string> = {};
      await Promise.all(
        sk.goals.map(async (g) => {
          const ring =
            g.visibility === "space" || !g.circle_id
              ? keyring
              : circleKeyrings.get(g.circle_id) ?? null;
          if (!ring) {
            nextTitles[g.id] = "(Missing circle key)";
            return;
          }
          if (!ring.hasEpoch(g.key_epoch)) {
            nextTitles[g.id] = "(Missing epoch key)";
            return;
          }
          try {
            const dec = await ring.decryptEpoch<DecryptedGoalPayload>(
              "goal",
              g.id,
              g.key_epoch,
              fromBase64(g.payload_ct_b64)
            );
            nextTitles[g.id] = dec.title;
          } catch {
            nextTitles[g.id] = "(Unable to decrypt)";
          }
        })
      );
      if (!cancelled) {
        setTitles(nextTitles);
        setTitlesReady(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [query.data, keyring, circleKeyrings]);

  async function handleConfirm() {
    if (!query.data) return;
    setError(null);
    setBusy(true);
    try {
      const { batch, newRootGoalId } = await buildEncryptedCloneBatch({
        skeleton: query.data,
        selectedGoalIds: selected,
        startValidAsExecuting: startExecuting,
        spaceKeyring: keyring,
        circleKeyrings,
        rootTitleSuffix: suffix,
      });
      await api.clone.submitBatch(spaceId, batch);
      onCloned(newRootGoalId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Clone failed");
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
          <Copy className="h-4 w-4 text-syz-cyan" />
          Clone upstream subgraph
        </span>
      }
      footer={
        <>
          <Button variant="ghost" disabled={busy} onClick={onClose}>
            Cancel
          </Button>
          <Button disabled={busy || selected.size === 0 || !query.data} onClick={handleConfirm}>
            {busy ? "Cloning..." : `Clone ${selected.size} goal(s)`}
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-xs">
        {query.isLoading && (
          <p className="py-6 text-center text-syz-muted">Loading upstream dependency graph…</p>
        )}
        {query.isError && (
          <div
            role="alert"
            className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk"
          >
            {query.error instanceof Error ? query.error.message : "Could not load clone preview."}
          </div>
        )}
        {error && (
          <div
            role="alert"
            className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-syz-magentaInk"
          >
            {error}
          </div>
        )}
        {query.data?.has_unreadable_upstream && (
          <div className="flex items-start gap-2 rounded-lg border border-syz-amber/60 bg-syz-amber/10 p-3 text-syz-amberInk">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-syz-amber" />
            <span>
              One or more restricted upstream goals are hidden from you and will{" "}
              <strong>not</strong> be cloned.
            </span>
          </div>
        )}

        <div className="space-y-1">
          <label className="block font-medium text-syz-muted" htmlFor="clone-suffix">
            Root title suffix (optional)
          </label>
          <Input
            id="clone-suffix"
            value={suffix}
            onChange={(e) => setSuffix(e.target.value)}
            placeholder="e.g. (Next Sunday)"
          />
        </div>

        <label className="flex cursor-pointer items-start gap-2 text-syz-text">
          <input
            type="checkbox"
            checked={startExecuting}
            onChange={(e) => setStartExecuting(e.target.checked)}
            className="mt-0.5 accent-syz-cyan"
          />
          <span>
            <strong>Start valid cloned goals as Executing</strong> (goals missing BY/USING stay in
            Exploring). Old objections and claims are reset; shared durable tools are reused.
          </span>
        </label>

        {query.data && (
          <div className="space-y-1.5">
            <p className="font-medium text-syz-muted">
              Goals to include ({selected.size} / {checklist.length}):
            </p>
            {checklist.map((item) => {
              const checked = selected.has(item.goalId);
              return (
                <label
                  key={item.goalId}
                  className="flex cursor-pointer items-start justify-between gap-2 rounded-lg border border-syz-border bg-syz-bg p-2.5"
                >
                  <div className="flex items-start gap-2">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={item.isRoot}
                      onChange={(e) => {
                        const next = new Set(selected);
                        if (e.target.checked) next.add(item.goalId);
                        else next.delete(item.goalId);
                        setSelected(next);
                      }}
                      className="mt-0.5 accent-syz-cyan"
                    />
                    <div>
                      <p className="font-medium text-syz-text">
                        {titles[item.goalId] ?? (titlesReady ? "(Unable to decrypt)" : "Decrypting…")}
                      </p>
                      <p className="text-[11px] text-syz-muted">{item.reason}</p>
                    </div>
                  </div>
                  {item.isRoot && <Badge tone="cyan">Root</Badge>}
                </label>
              );
            })}
          </div>
        )}
      </div>
    </ModalDialog>
  );
}
