import { fromBase64, toBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertOctagon, ArrowUpRight, CheckCircle2, HelpCircle, MessageSquareWarning, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  DecryptedObjectionPayload,
  ObjectionCategory,
  ObjectionSeverity,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, HelpTip, Input } from "../ui/Primitives.tsx";

export function ObjectionDrawer({
  space,
  goalId,
  goalTitle,
  keyring,
  onClose,
}: {
  space: SpaceSummaryDto;
  goalId: string;
  goalTitle: string;
  keyring: ScopeKeyring;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const isSteward = space.role === "steward";

  const [severity, setSeverity] = useState<ObjectionSeverity>("question");
  const [category, setCategory] = useState<ObjectionCategory>("local");
  const [rationale, setRationale] = useState("");
  const [amendment, setAmendment] = useState("");
  const [dissentReason, setDissentReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [decoded, setDecoded] = useState<Record<string, DecryptedObjectionPayload>>({});

  const query = useQuery({
    queryKey: ["objections", space.space_id, "goal", goalId],
    queryFn: () =>
      api.objections.list(space.space_id, { target_type: "goal", target_id: goalId }),
  });

  useEffect(() => {
    const list = query.data;
    if (!list) return;
    let cancelled = false;
    (async () => {
      const next: Record<string, DecryptedObjectionPayload> = {};
      for (const o of list) {
        if (keyring.hasEpoch(o.key_epoch)) {
          try {
            next[o.id] = await keyring.decryptEpoch<DecryptedObjectionPayload>(
              "objection",
              o.id,
              o.key_epoch,
              fromBase64(o.payload_ct_b64)
            );
          } catch {
            // Ignore
          }
        }
      }
      if (!cancelled) setDecoded(next);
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

  async function handleProceedUnderDissent(id: string) {
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent("steward_approval", id, {
        reason: dissentReason.trim() || "Proceeding under recorded dissent",
      });
      await api.approvals.cast(space.space_id, {
        action_type: "proceed_under_dissent",
        target_id: id,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setDissentReason("");
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cast dissent approval");
    } finally {
      setBusy(false);
    }
  }

  const list = query.data ?? [];

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-black/50 backdrop-blur-sm"
      role="dialog"
      aria-label="Objections and questions"
    >
      <div className="flex h-full w-full max-w-md flex-col border-l border-syz-border bg-syz-surface">
        <div className="flex items-center justify-between border-b border-syz-border px-4 py-3">
          <div className="min-w-0">
            <h2 className="flex items-center gap-1.5 text-sm font-semibold">
              <span className="truncate">Questions & Objections</span>
              <HelpTip content={SYZ_GLOSSARY.objections} label="About Questions and Objections" />
            </h2>
            <p className="truncate text-xs text-syz-muted">TO: {goalTitle}</p>
          </div>
          <Button variant="ghost" className="px-2" onClick={onClose} aria-label="Close drawer">
            <X className="h-4 w-4" />
          </Button>
        </div>

        <div className="flex-1 space-y-4 overflow-y-auto p-4">
          {error && (
            <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-3 py-2 text-xs text-syz-magentaInk">
              {error}
            </div>
          )}

          {space.role !== "observer" && (
            <form
              onSubmit={handleCreate}
              className="space-y-2.5 rounded-xl border border-syz-border bg-syz-bg p-3"
            >
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value as ObjectionSeverity)}
                  className="rounded-lg border border-syz-border bg-syz-surface px-2.5 py-1.5 text-xs"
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
                    className="min-w-0 flex-1 rounded-lg border border-syz-border bg-syz-surface px-2.5 py-1.5 text-xs"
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
                disabled={busy}
                placeholder={
                  severity === "paramount_blocking"
                    ? "What concrete harm or risk prevents this from being safe enough to try?"
                    : "Share your question or concern (encrypted)..."
                }
                className="w-full rounded-lg border border-syz-border bg-syz-surface px-3 py-2 text-xs text-syz-text placeholder:text-syz-muted/70 focus:border-syz-cyan focus:outline-none"
              />
              <Input
                value={amendment}
                onChange={(e) => setAmendment(e.target.value)}
                disabled={busy}
                placeholder="Optional proposed amendment (encrypted)"
                className="text-xs"
              />
              <Button type="submit" className="w-full py-1.5 text-xs" disabled={busy}>
                Post {severity === "paramount_blocking" ? "Paramount Objection" : severity}
              </Button>
            </form>
          )}

          <div className="space-y-3">
            {list.map((o) => {
              const dec = decoded[o.id];
              const isOpen = !["resolved", "withdrawn", "proceeded_under_dissent"].includes(
                o.status
              );
              const canDissent =
                isSteward &&
                isOpen &&
                o.severity === "paramount_blocking" &&
                (o.status === "overdue" || o.target_urgency === "urgent");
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
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={tone}>
                      <Icon className="h-3 w-3" />
                      {o.severity === "paramount_blocking" ? "Paramount" : o.severity}
                    </Badge>
                    <Badge tone="neutral">{o.category}</Badge>
                    <Badge tone={isOpen ? "amber" : "emerald"}>{o.status}</Badge>
                    {o.raised_by_is_revoked && <Badge tone="neutral">Author left</Badge>}
                  </div>
                  <p className="leading-relaxed text-syz-text">
                    {dec?.rationale ?? "(Decrypting...)"}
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
                  {isOpen && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      <Button
                        variant="secondary"
                        className="px-2 py-1 text-[11px]"
                        disabled={busy}
                        onClick={() => handleStatus(o.id, "resolved")}
                      >
                        <CheckCircle2 className="h-3 w-3" />
                        Resolve
                      </Button>
                      <Button
                        variant="secondary"
                        className="px-2 py-1 text-[11px]"
                        disabled={busy}
                        onClick={() => handleStatus(o.id, "escalated")}
                      >
                        <ArrowUpRight className="h-3 w-3" />
                        Escalate
                      </Button>
                      {(o.raised_by_membership_id === space.membership_id ||
                        (isSteward && o.raised_by_is_revoked)) && (
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-[11px]"
                          disabled={busy}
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
                          value={dissentReason}
                          onChange={(e) => setDissentReason(e.target.value)}
                          placeholder="Mandatory audit reason"
                          className="py-1 text-xs"
                        />
                        <Button
                          variant="danger"
                          className="shrink-0 px-2.5 py-1 text-[11px]"
                          disabled={busy}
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
            {list.length === 0 && (
              <p className="py-8 text-center text-xs text-syz-muted">
                No questions, concerns, or objections on this goal yet.
              </p>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
