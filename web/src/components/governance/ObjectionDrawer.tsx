import { fromBase64, toBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertOctagon,
  ArrowUpRight,
  CheckCircle2,
  HelpCircle,
  Lock,
  MessageCircle,
  MessageSquareWarning,
  Trash2,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  DecryptedObjectionPayload,
  ObjectionCategory,
  ObjectionDto,
  ObjectionSeverity,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, ConfirmDialog, HelpTip, Input, ModalDialog } from "../ui/Primitives.tsx";

export function ObjectionDrawer({
  space,
  goalId,
  goalTitle,
  isNonSpaceGoal,
  isOffline,
  aliases,
  keyring,
  onClose,
}: {
  space: SpaceSummaryDto;
  goalId: string;
  goalTitle: string;
  isNonSpaceGoal: boolean;
  isOffline: boolean;
  aliases: Readonly<Record<string, string>>;
  keyring: ScopeKeyring;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const isSteward = space.role === "steward";
  const isCoordinator = space.role === "coordinator";
  const canRaise = space.role !== "observer";

  const [severity, setSeverity] = useState<ObjectionSeverity>("question");
  const [category, setCategory] = useState<ObjectionCategory>("local");
  const [rationale, setRationale] = useState("");
  const [amendment, setAmendment] = useState("");
  const [dissentReasons, setDissentReasons] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<Record<string, DecryptedObjectionPayload>>({});
  const [decodedReady, setDecodedReady] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<ObjectionDto | null>(null);

  const query = useQuery({
    queryKey: ["objections", space.space_id, "goal", goalId],
    queryFn: () =>
      api.objections.list(space.space_id, { target_type: "goal", target_id: goalId }),
    enabled: !isOffline,
  });

  useEffect(() => {
    const list = query.data;
    if (!list) return;
    let cancelled = false;
    setDecodedReady(false);
    (async () => {
      const next: Record<string, DecryptedObjectionPayload> = {};
      await Promise.all(
        list.map(async (o) => {
          if (!keyring.hasEpoch(o.key_epoch)) {
            next[o.id] = { rationale: "(Missing epoch key)", proposed_amendment: "" };
            return;
          }
          try {
            next[o.id] = await keyring.decryptEpoch<DecryptedObjectionPayload>(
              "objection",
              o.id,
              o.key_epoch,
              fromBase64(o.payload_ct_b64)
            );
          } catch {
            next[o.id] = { rationale: "(Unable to decrypt)", proposed_amendment: "" };
          }
        })
      );
      if (!cancelled) {
        setDecoded(next);
        setDecodedReady(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [query.data, keyring]);

  async function refresh() {
    await qc.invalidateQueries({ queryKey: ["objections", space.space_id] });
    await qc.invalidateQueries({ queryKey: ["graph", space.space_id] });
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (isOffline) return;
    if (rationale.trim().length < 5) {
      setError("Please add a brief rationale so the group can engage constructively.");
      return;
    }
    setError(null);
    setBusy(true);
    try {
      const id = crypto.randomUUID();
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent("objection", id, {
        rationale: rationale.trim(),
        proposed_amendment: amendment.trim(),
      });
      await api.objections.create(space.space_id, {
        objection_id: id,
        target_type: "goal",
        target_id: goalId,
        severity,
        category,
        key_epoch: keyEpoch,
        payload_ct_b64: toBase64(ciphertext),
      });
      setRationale("");
      setAmendment("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not raise item");
    } finally {
      setBusy(false);
    }
  }

  async function handleStatus(
    id: string,
    status: "in_discussion" | "resolved" | "withdrawn" | "escalated"
  ) {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      await api.objections.update(space.space_id, id, { status });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Update failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(id: string) {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      await api.objections.softDelete(space.space_id, id);
      setConfirmDelete(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleProceedUnderDissent(id: string) {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      const reason = (dissentReasons[id] ?? "").trim() || "Proceeding under recorded dissent";
      // Context binds the rationale to this action and approver (no cross-approval replay).
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        id,
        { reason },
        `proceed_under_dissent:${space.membership_id}`
      );
      await api.approvals.cast(space.space_id, {
        action_type: "proceed_under_dissent",
        target_id: id,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setDissentReasons((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cast dissent approval");
    } finally {
      setBusy(false);
    }
  }

  const list = query.data ?? [];

  return (
    <>
      <ModalDialog
        open
        onOpenChange={(next) => {
          if (!next) onClose();
        }}
        placement="right"
        className="max-w-md"
        title={
          <span className="flex items-center gap-1.5">
            <span className="truncate">Questions & Objections</span>
            <HelpTip content={SYZ_GLOSSARY.objections} label="About Questions and Objections" />
          </span>
        }
        description={<span className="block truncate">TO: {goalTitle}</span>}
      >
        <div className="space-y-4">
          {isNonSpaceGoal && (
            <div className="flex items-start gap-2 rounded-lg border border-syz-amber/60 bg-syz-amber/10 px-3 py-2 text-[11px] text-syz-amberInk">
              <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-syz-amber" />
              <span>
                Note: objection text is encrypted with the shared <strong>Space Key</strong> (not
                the circle key). Avoid repeating restricted circle details here.
              </span>
            </div>
          )}

          {isOffline && (
            <p className="rounded-lg border border-syz-amber/60 bg-syz-amber/10 px-3 py-2 text-xs text-syz-amberInk">
              Offline read-only mode. Reconnect to load or post questions and objections.
            </p>
          )}

          {error && (
            <div
              role="alert"
              className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-xs text-syz-magentaInk"
            >
              {error}
            </div>
          )}

          {canRaise && (
            <form
              onSubmit={handleCreate}
              className="space-y-2.5 rounded-xl border border-syz-border bg-syz-bg p-3"
            >
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as ObjectionSeverity)}
                  disabled={busy || isOffline}
                  className="rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs"
                  aria-label="Severity"
                >
                  <option value="question">Question (non-blocking)</option>
                  <option value="concern">Concern (non-blocking)</option>
                  <option value="paramount_blocking">Paramount Objection (blocks)</option>
                </select>
                <div className="flex items-center gap-1">
                  <select
                    value={category}
                    onChange={(e) => setCategory(e.target.value as ObjectionCategory)}
                    disabled={busy || isOffline}
                    className="min-w-0 flex-1 rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs"
                    aria-label="Category"
                  >
                    <option value="local">Local → Crew</option>
                    <option value="technical">Technical → CoP</option>
                    <option value="strategic">Strategic → Council</option>
                  </select>
                  <HelpTip content={SYZ_GLOSSARY.objectionCategory} label="About category routing" />
                </div>
              </div>
              <textarea
                value={rationale}
                onChange={(e) => setRationale(e.target.value)}
                rows={3}
                required
                disabled={busy || isOffline}
                aria-label="Rationale"
                placeholder={
                  severity === "paramount_blocking"
                    ? "What concrete harm or risk prevents this from being safe enough to try?"
                    : "Share your question or concern (encrypted)..."
                }
                className="w-full rounded-lg border border-syz-border-strong bg-syz-surface px-3 py-2 text-xs text-syz-text placeholder:text-syz-muted focus:border-syz-cyan focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-syz-cyan"
              />
              <Input
                value={amendment}
                onChange={(e) => setAmendment(e.target.value)}
                disabled={busy || isOffline}
                aria-label="Proposed amendment"
                placeholder="Optional proposed amendment (encrypted)"
                className="text-xs"
              />
              <Button type="submit" className="w-full py-1.5 text-xs" disabled={busy || isOffline}>
                Post {severity === "paramount_blocking" ? "Paramount Objection" : severity}
              </Button>
            </form>
          )}

          <div className="space-y-3">
            {!isOffline && query.isLoading && (
              <p className="py-6 text-center text-xs text-syz-muted">Loading items…</p>
            )}
            {list.map((o) => {
              const dec = decoded[o.id];
              const isOpen = !["resolved", "withdrawn", "proceeded_under_dissent"].includes(
                o.status
              );
              const isAuthor = o.raised_by_membership_id === space.membership_id;
              const canResolveOrEscalate = canRaise && (isAuthor || isSteward || isCoordinator);
              const canWithdraw = canRaise && (isAuthor || (isSteward && o.raised_by_is_revoked));
              const canDelete = canRaise && (isAuthor || isSteward || isCoordinator);
              const canDissent =
                isSteward &&
                isOpen &&
                o.severity === "paramount_blocking" &&
                (o.status === "overdue" || o.target_urgency === "urgent");
              const authorLabel =
                aliases[o.raised_by_membership_id] ??
                `Member ${o.raised_by_membership_id.slice(0, 8)}`;
              const Icon =
                o.severity === "paramount_blocking"
                  ? AlertOctagon
                  : o.severity === "concern"
                    ? MessageSquareWarning
                    : HelpCircle;
              const tone =
                o.severity === "paramount_blocking"
                  ? "magenta"
                  : o.severity === "concern"
                    ? "amber"
                    : "cyan";

              return (
                <div
                  key={o.id}
                  className="space-y-2 rounded-xl border border-syz-border bg-syz-bg p-3 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={tone}>
                        <Icon className="h-3 w-3" />
                        {o.severity === "paramount_blocking" ? "Paramount" : o.severity}
                      </Badge>
                      <Badge tone="neutral">{o.category}</Badge>
                      <Badge tone={isOpen ? "amber" : "emerald"}>{o.status}</Badge>
                      {o.raised_by_is_revoked && <Badge tone="neutral">Author left</Badge>}
                    </div>
                    {canDelete && (
                      <button
                        type="button"
                        disabled={busy || isOffline}
                        onClick={() => setConfirmDelete(o)}
                        aria-label="Delete item"
                        className="inline-flex h-6 w-6 items-center justify-center rounded text-syz-muted hover:bg-syz-surface2 hover:text-syz-magenta disabled:opacity-50"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                  <p className="text-[11px] text-syz-muted">
                    {authorLabel} · {new Date(o.created_at).toLocaleString()}
                  </p>
                  <p className="leading-relaxed text-syz-text">
                    {dec?.rationale ?? (decodedReady ? "(Unable to decrypt)" : "(Decrypting…)")}
                  </p>
                  {dec?.proposed_amendment && (
                    <p className="rounded bg-syz-surface2 px-2 py-1 text-[11px] text-syz-cyanInk">
                      Suggested amendment: {dec.proposed_amendment}
                    </p>
                  )}
                  {o.review_due_at && isOpen && (
                    <p className="text-[11px] text-syz-muted">
                      Review due: {new Date(o.review_due_at).toLocaleString()}
                    </p>
                  )}
                  {isOpen && (canRaise || canResolveOrEscalate || canWithdraw) && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {canRaise && o.status === "open" && (
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-[11px]"
                          disabled={busy || isOffline}
                          onClick={() => handleStatus(o.id, "in_discussion")}
                        >
                          <MessageCircle className="h-3 w-3" />
                          In discussion
                        </Button>
                      )}
                      {canResolveOrEscalate && (
                        <Button
                          variant="secondary"
                          className="px-2 py-1 text-[11px]"
                          disabled={busy || isOffline}
                          onClick={() => handleStatus(o.id, "resolved")}
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          Resolve
                        </Button>
                      )}
                      {canResolveOrEscalate && o.status !== "escalated" && (
                        <Button
                          variant="secondary"
                          className="px-2 py-1 text-[11px]"
                          disabled={busy || isOffline}
                          onClick={() => handleStatus(o.id, "escalated")}
                        >
                          <ArrowUpRight className="h-3 w-3" />
                          Escalate
                        </Button>
                      )}
                      {canWithdraw && (
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-[11px]"
                          disabled={busy || isOffline}
                          onClick={() => handleStatus(o.id, "withdrawn")}
                        >
                          Withdraw
                        </Button>
                      )}
                    </div>
                  )}
                  {canDissent && (
                    <div className="space-y-1.5 border-t border-syz-border pt-2">
                      <p className="text-[11px] text-syz-magenta">
                        Recorded dissent ({o.dissent_approvals_count}/
                        {o.required_dissent_approvals} steward cosigns):
                      </p>
                      <div className="flex gap-1.5">
                        <Input
                          value={dissentReasons[o.id] ?? ""}
                          onChange={(e) =>
                            setDissentReasons((prev) => ({ ...prev, [o.id]: e.target.value }))
                          }
                          disabled={busy || isOffline}
                          aria-label="Recorded dissent reason"
                          placeholder="Mandatory audit reason"
                          className="py-1 text-xs"
                        />
                        <Button
                          variant="danger"
                          className="shrink-0 px-2.5 py-1 text-[11px]"
                          disabled={busy || isOffline}
                          onClick={() => handleProceedUnderDissent(o.id)}
                        >
                          Cosign
                        </Button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
            {!isOffline && !query.isLoading && list.length === 0 && (
              <p className="py-8 text-center text-xs text-syz-muted">
                No questions, concerns, or objections on this goal yet.
              </p>
            )}
          </div>
        </div>
      </ModalDialog>

      <ConfirmDialog
        open={confirmDelete !== null}
        onOpenChange={(next) => {
          if (!next) setConfirmDelete(null);
        }}
        title="Delete this item?"
        description="Remove this question or objection from the goal? Readiness will be recalculated."
        confirmLabel="Delete"
        busy={busy}
        onConfirm={() => {
          if (confirmDelete) return handleDelete(confirmDelete.id);
        }}
      />
    </>
  );
}
