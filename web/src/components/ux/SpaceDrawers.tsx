import { fromBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { History, RotateCcw, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../../api/client.ts";
import type { TrashItemDto } from "../../api/types.ts";
import { Badge, Button, ConfirmDialog, ModalDialog } from "../ui/Primitives.tsx";

const EVENT_LABELS: Record<string, string> = {
  "goal.created": "Created a TO goal",
  "goal.updated": "Updated a TO goal",
  "goal.published": "Published goal to Executing",
  "goal.status_changed": "Changed goal status",
  "goal.deleted": "Moved goal to trash",
  "goal.shredded": "Permanently shredded goal",
  "goal.subgraph_cloned": "Cloned upstream subgraph",
  "goal.visibility_changed": "Changed goal visibility",
  "method.created": "Added a BY method",
  "method.updated": "Updated a BY method",
  "method.deleted": "Moved method to trash",
  "method.shredded": "Shredded method",
  "resource.created": "Added a USING resource",
  "resource.updated": "Updated a USING resource",
  "resource.shared": "Shared resource with space",
  "resource.promoted": "Turned USING resource into TO goal",
  "resource.deleted": "Moved resource to trash",
  "resource.shredded": "Shredded resource",
  "contribution.updated": "Updated step commitment",
  "edge.created": "Linked upstream dependency",
  "edge.deleted": "Removed dependency link",
  "objection.created": "Raised question or objection",
  "objection.updated": "Updated objection",
  "objection.proceeded_under_dissent": "Proceeded under recorded dissent",
  "circle.created": "Created a circle",
  "circle.member_added": "Added member to circle",
  "circle.member_removed": "Removed member from circle",
  "circle.shredded": "Shredded a circle",
  "membership.approved": "Approved member join request",
  "membership.revoked": "Removed member",
  "membership.role_changed": "Changed member role",
  "keys.rotated": "Rotated encryption key epoch",
  "keys.reencrypted_space": "Re-encrypted space metadata",
  "invite.created": "Created invite link",
  "invite.claimed": "Claimed invite link",
  "invite.revoked": "Revoked invite link",
  "trash.restored": "Restored item from trash",
  "trash.purged": "Permanently purged item from trash",
};

function formatEventLabel(eventType: string): string {
  return EVENT_LABELS[eventType] ?? eventType.replace(/[._]/g, " ");
}

export function ActivityDrawer({
  open,
  onOpenChange,
  spaceId,
  aliases,
  onOpenGoal,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  spaceId: string;
  aliases: Readonly<Record<string, string>>;
  onOpenGoal: (goalId: string) => void;
}) {
  const query = useQuery({
    queryKey: ["activity", spaceId],
    queryFn: () => api.activity.list(spaceId, { limit: 100 }),
    enabled: open,
  });

  const events = query.data ?? [];

  return (
    <ModalDialog
      open={open}
      onOpenChange={onOpenChange}
      placement="right"
      className="max-w-md"
      title={
        <span className="flex items-center gap-2">
          <History className="h-4 w-4 text-syz-cyan" />
          Activity log
        </span>
      }
      description="Metadata-only audit trail (titles and notes stay encrypted)."
    >
      {query.isLoading && (
        <p className="py-8 text-center text-xs text-syz-muted">Loading recent activity…</p>
      )}
      {query.isError && (
        <p role="alert" className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-xs text-syz-magentaInk">
          {query.error instanceof Error ? query.error.message : "Could not load activity log."}
        </p>
      )}
      {!query.isLoading && !query.isError && events.length === 0 && (
        <p className="py-8 text-center text-xs text-syz-muted">No activity recorded yet.</p>
      )}
      <ul className="space-y-2">
        {events.map((ev) => {
          const actor = ev.actor_id
            ? aliases[ev.actor_id] ?? `Member ${ev.actor_id.slice(0, 8)}`
            : "System";
          const isGoal = ev.entity_type === "goal" && ev.event_type !== "goal.shredded";
          return (
            <li
              key={ev.id}
              className="rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <p className="text-syz-text">
                  <strong className="font-medium">{actor}</strong>{" "}
                  <span className="text-syz-muted">{formatEventLabel(ev.event_type)}</span>
                </p>
                {isGoal && (
                  <button
                    type="button"
                    onClick={() => {
                      onOpenGoal(ev.entity_id);
                      onOpenChange(false);
                    }}
                    className="shrink-0 text-[11px] text-syz-cyan hover:underline"
                  >
                    Open
                  </button>
                )}
              </div>
              <p className="mt-0.5 text-[10px] text-syz-muted">
                {new Date(ev.created_at).toLocaleString()}
              </p>
            </li>
          );
        })}
      </ul>
      {events.length >= 100 && (
        <p className="mt-3 text-center text-[11px] text-syz-muted">
          Showing the latest 100 events.
        </p>
      )}
    </ModalDialog>
  );
}

export function TrashDrawer({
  open,
  onOpenChange,
  spaceId,
  keyring,
  circleKeyrings,
  isSteward,
  isOffline,
  onChanged,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  spaceId: string;
  keyring: ScopeKeyring;
  circleKeyrings: ReadonlyMap<string, ScopeKeyring>;
  isSteward: boolean;
  isOffline: boolean;
  onChanged: () => Promise<void>;
}) {
  const qc = useQueryClient();
  const [titles, setTitles] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [confirmPurge, setConfirmPurge] = useState<TrashItemDto | null>(null);

  const query = useQuery({
    queryKey: ["trash", spaceId],
    queryFn: () => api.trash.list(spaceId),
    enabled: open && !isOffline,
  });

  useEffect(() => {
    const items = query.data;
    if (!items) return;
    let cancelled = false;
    (async () => {
      const next: Record<string, string> = {};
      await Promise.all(
        items.map(async (item) => {
          const ct = fromBase64(item.payload_ct_b64);
          // The server reports which key scope the ciphertext uses; never try other keys.
          const scoped: ScopeKeyring | undefined =
            item.payload_scope === "space" ? keyring : circleKeyrings.get(item.payload_scope_id);
          const rings: ScopeKeyring[] = scoped ? [scoped] : [];
          let found = false;
          for (const ring of rings) {
            if (!ring.hasEpoch(item.key_epoch)) continue;
            try {
              const dec = await ring.decryptEpoch<{ title?: string }>(
                item.entity_type,
                item.id,
                item.key_epoch,
                ct
              );
              next[item.id] = dec.title?.trim() || `(Untitled ${item.entity_type})`;
              found = true;
              break;
            } catch {
              // Try next ring (e.g. circle-scoped item)
            }
          }
          if (!found) {
            next[item.id] = "(Encrypted — missing key)";
          }
        })
      );
      if (!cancelled) setTitles(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [query.data, keyring, circleKeyrings]);

  async function handleRestore(item: TrashItemDto) {
    setError(null);
    setBusyId(item.id);
    try {
      await api.trash.restore(spaceId, item.entity_type, item.id);
      await qc.invalidateQueries({ queryKey: ["trash", spaceId] });
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not restore item");
    } finally {
      setBusyId(null);
    }
  }

  async function handlePurge(item: TrashItemDto) {
    setError(null);
    setBusyId(item.id);
    try {
      await api.trash.purge(spaceId, item.entity_type, item.id);
      setConfirmPurge(null);
      await qc.invalidateQueries({ queryKey: ["trash", spaceId] });
      await onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not permanently purge item");
    } finally {
      setBusyId(null);
    }
  }

  const items = query.data ?? [];

  return (
    <>
      <ModalDialog
        open={open}
        onOpenChange={onOpenChange}
        placement="right"
        className="max-w-md"
        title={
          <span className="flex items-center gap-2">
            <Trash2 className="h-4 w-4 text-syz-muted" />
            Trash ({items.length})
          </span>
        }
        description="Soft-deleted goals, methods, and resources can be restored here."
      >
        {isOffline && (
          <p className="rounded-lg border border-syz-amber/60 bg-syz-amber/10 px-3 py-2 text-xs text-syz-amberInk">
            Reconnect to view or restore items from trash.
          </p>
        )}
        {error && (
          <p role="alert" className="mb-3 rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-xs text-syz-magentaInk">
            {error}
          </p>
        )}
        {!isOffline && query.isLoading && (
          <p className="py-8 text-center text-xs text-syz-muted">Loading trash…</p>
        )}
        {!isOffline && query.isError && (
          <p role="alert" className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-xs text-syz-magentaInk">
            {query.error instanceof Error ? query.error.message : "Could not load trash."}
          </p>
        )}
        {!isOffline && !query.isLoading && !query.isError && items.length === 0 && (
          <p className="py-8 text-center text-xs text-syz-muted">Trash is empty.</p>
        )}
        <ul className="space-y-2">
          {items.map((item) => (
            <li
              key={`${item.entity_type}:${item.id}`}
              className="flex flex-col gap-2 rounded-lg border border-syz-border bg-syz-bg p-3 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-1.5">
                    <Badge tone="neutral">{item.entity_type}</Badge>
                    <span className="truncate font-medium text-syz-text">
                      {titles[item.id] ?? "Decrypting…"}
                    </span>
                  </div>
                  <p className="mt-1 text-[10px] text-syz-muted">
                    Deleted {new Date(item.deleted_at).toLocaleString()}
                  </p>
                </div>
              </div>
              <div className="flex justify-end gap-1.5">
                <Button
                  variant="secondary"
                  className="px-2.5 py-1 text-[11px]"
                  disabled={busyId === item.id || isOffline}
                  onClick={() => void handleRestore(item)}
                >
                  <RotateCcw className="h-3 w-3" />
                  Restore
                </Button>
                {isSteward && (
                  <Button
                    variant="ghost"
                    className="px-2.5 py-1 text-[11px] text-syz-magenta"
                    disabled={busyId === item.id || isOffline}
                    onClick={() => setConfirmPurge(item)}
                  >
                    <Trash2 className="h-3 w-3" />
                    Purge
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      </ModalDialog>

      <ConfirmDialog
        open={confirmPurge !== null}
        onOpenChange={(next) => {
          if (!next) setConfirmPurge(null);
        }}
        title="Permanently purge item?"
        description={
          confirmPurge
            ? `Permanently delete "${titles[confirmPurge.id] ?? confirmPurge.entity_type}"? This cannot be undone.`
            : ""
        }
        confirmLabel="Purge permanently"
        busy={confirmPurge !== null && busyId === confirmPurge.id}
        onConfirm={() => {
          if (confirmPurge) return handlePurge(confirmPurge);
        }}
      />
    </>
  );
}
