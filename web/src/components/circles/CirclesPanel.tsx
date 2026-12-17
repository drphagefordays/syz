import {
  encryptPayload,
  fromBase64,
  generateScopeKey,
  toBase64,
  wrapScopeKeyEnvelope,
  type ScopeKeyring,
} from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Lock, Plus, Sparkles, Trash2, Users } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  CircleKind,
  DecryptedCirclePayload,
  DecryptedObjectionPayload,
  KeyEnvelopeDto,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { useVault } from "../../crypto/session.tsx";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, Card, HelpTip, InfoTip, Input } from "../ui/Primitives.tsx";

const KIND_LABELS: Record<CircleKind, { label: string; tip: string; tone: "cyan" | "amber" | "magenta" }> = {
  project_crew: { label: "Crew", tip: SYZ_GLOSSARY.crew, tone: "cyan" },
  community_of_practice: { label: "Community of Practice", tip: SYZ_GLOSSARY.cop, tone: "amber" },
  strategic_circle: { label: "Council", tip: SYZ_GLOSSARY.council, tone: "magenta" },
};

export function CirclesPanel({
  space,
  keyring,
  circleKeyrings,
  rawEnvelopes,
  onKeysChanged,
  onOpenGoal,
}: {
  space: SpaceSummaryDto;
  keyring: ScopeKeyring;
  circleKeyrings: Map<string, ScopeKeyring>;
  rawEnvelopes: readonly KeyEnvelopeDto[];
  onKeysChanged: () => Promise<void>;
  onOpenGoal: (goalId: string) => void;
}) {
  const { identity, unwrapSpaceEnvelopesForSteward } = useVault();
  const qc = useQueryClient();
  const isSteward = space.role === "steward";

  const [name, setName] = useState("");
  const [mandate, setMandate] = useState("");
  const [kind, setKind] = useState<CircleKind>("project_crew");
  const [isRestricted, setIsRestricted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decodedCircles, setDecodedCircles] = useState<Record<string, DecryptedCirclePayload>>({});
  const [decodedEscalations, setDecodedEscalations] = useState<
    Record<string, DecryptedObjectionPayload>
  >({});

  const circlesQuery = useQuery({
    queryKey: ["circles", space.space_id],
    queryFn: () => api.circles.list(space.space_id),
  });

  const membersQuery = useQuery({
    queryKey: ["memberships", space.space_id],
    queryFn: () => api.memberships.list(space.space_id),
  });

  const escalationsQuery = useQuery({
    queryKey: ["objections", space.space_id, "escalated"],
    queryFn: () => api.objections.list(space.space_id, { escalated_only: true }),
  });

  useEffect(() => {
    const list = circlesQuery.data;
    if (!list) return;
    let cancelled = false;
    (async () => {
      const next: Record<string, DecryptedCirclePayload> = {};
      for (const c of list) {
        const ring = c.payload_scope === "circle" ? circleKeyrings.get(c.id) : keyring;
        if (ring && ring.hasEpoch(c.key_epoch)) {
          try {
            next[c.id] = await ring.decryptEpoch<DecryptedCirclePayload>(
              "circle",
              c.id,
              c.key_epoch,
              fromBase64(c.payload_ct_b64)
            );
          } catch {
            next[c.id] = { name: "(Unable to decrypt)", mandate: "" };
          }
        }
      }
      if (!cancelled) setDecodedCircles(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [circlesQuery.data, keyring, circleKeyrings]);

  useEffect(() => {
    const list = escalationsQuery.data;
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
            // Skip undecryptable
          }
        }
      }
      if (!cancelled) setDecodedEscalations(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [escalationsQuery.data, keyring]);

  async function handleCreateCircle(e: FormEvent) {
    e.preventDefault();
    if (!identity) return;
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      const circleId = crypto.randomUUID();
      const volatileCircleKey = await generateScopeKey({ extractable: true });

      const payload: DecryptedCirclePayload = { name: name.trim(), mandate: mandate.trim() };
      let keyEpoch: number;
      let payloadCt: Uint8Array;
      if (isRestricted) {
        keyEpoch = 1;
        payloadCt = await encryptPayload(volatileCircleKey, payload, {
          spaceId: space.space_id,
          entityType: "circle",
          entityId: circleId,
          keyEpoch: 1,
        });
      } else {
        const enc = await keyring.encryptCurrent("circle", circleId, payload);
        keyEpoch = enc.keyEpoch;
        payloadCt = enc.ciphertext;
      }

      const founderEnv = await wrapScopeKeyEnvelope({
        scopeKey: volatileCircleKey,
        spaceId: space.space_id,
        scopeType: "circle",
        scopeId: circleId,
        keyEpoch: 1,
        recipientMembershipId: space.membership_id,
        recipientEncPubSpki: identity.encPubSpki,
        wrappedByMembershipId: space.membership_id,
        stewardSigPriv: identity.sig.privateKey,
      });

      await api.circles.create(space.space_id, {
        circle_id: circleId,
        kind,
        is_restricted: isRestricted,
        key_epoch: keyEpoch,
        payload_ct_b64: toBase64(payloadCt),
        envelopes: [
          {
            scope_type: "circle",
            scope_id: circleId,
            key_epoch: 1,
            cipher_suite: founderEnv.cipherSuite,
            recipient_membership_id: founderEnv.recipientMembershipId,
            wrapped_key_b64: toBase64(founderEnv.wrappedKey),
            signature_b64: toBase64(founderEnv.signature),
          },
        ],
      });

      setName("");
      setMandate("");
      setIsRestricted(false);
      await onKeysChanged();
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      setMsg("Circle created.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create circle");
    } finally {
      setBusy(false);
    }
  }

  async function handleAddMember(circleId: string, membershipId: string) {
    if (!identity || !membersQuery.data) return;
    const member = membersQuery.data.find((m) => m.id === membershipId);
    if (!member) return;
    setError(null);
    setBusy(true);
    try {
      const circleEnvs = rawEnvelopes.filter(
        (e) => e.scope_type === "circle" && e.scope_id === circleId
      );
      const volatileKeys = await unwrapSpaceEnvelopesForSteward(circleEnvs);
      const envelopes = await Promise.all(
        volatileKeys.map(async (vk) => {
          const env = await wrapScopeKeyEnvelope({
            scopeKey: vk.key,
            spaceId: space.space_id,
            scopeType: "circle",
            scopeId: circleId,
            keyEpoch: vk.keyEpoch,
            recipientMembershipId: membershipId,
            recipientEncPubSpki: fromBase64(member.identity_enc_pub_b64),
            wrappedByMembershipId: space.membership_id,
            stewardSigPriv: identity.sig.privateKey,
          });
          return {
            scope_type: "circle" as const,
            scope_id: circleId,
            key_epoch: env.keyEpoch,
            cipher_suite: env.cipherSuite,
            recipient_membership_id: env.recipientMembershipId,
            wrapped_key_b64: toBase64(env.wrappedKey),
            signature_b64: toBase64(env.signature),
          };
        })
      );
      await api.circles.addMember(space.space_id, circleId, {
        membership_id: membershipId,
        envelopes,
      });
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      setMsg("Wrapped circle keys and added member.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add member to circle");
    } finally {
      setBusy(false);
    }
  }

  async function handleShredCircle(circleId: string) {
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        circleId,
        { reason: "Shred circle requested" }
      );
      const res = await api.approvals.cast(space.space_id, {
        action_type: "shred_circle",
        target_id: circleId,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setMsg(
        res.executed
          ? "Circle permanently shredded (quorum met)."
          : `Shred cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
      );
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["graph", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cast shred cosign");
    } finally {
      setBusy(false);
    }
  }

  const activeMembers = (membersQuery.data ?? []).filter(
    (m) => m.status === "active" && m.id !== space.membership_id
  );
  const escalations = escalationsQuery.data ?? [];

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2.5 text-xs text-syz-magentaInk">
          {error}
        </div>
      )}
      {msg && (
        <div className="rounded-lg border border-syz-emerald/50 bg-syz-emerald/10 px-4 py-2.5 text-xs text-syz-emeraldInk">
          {msg}
        </div>
      )}

      {escalations.length > 0 && (
        <Card className="space-y-3 border-syz-magenta/60">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-syz-magentaInk">
            <AlertTriangle className="h-4 w-4 text-syz-magenta" />
            Escalation & overdue queue ({escalations.length})
          </h2>
          {escalations.map((o) => {
            const dec = decodedEscalations[o.id];
            const assignedName = o.assigned_circle_id
              ? decodedCircles[o.assigned_circle_id]?.name
              : "Unassigned";
            return (
              <div
                key={o.id}
                className="flex flex-col gap-2 rounded-lg border border-syz-border bg-syz-bg p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone="magenta">{o.status}</Badge>
                    <Badge tone="amber">{o.category}</Badge>
                    <span className="text-[11px] text-syz-muted">→ {assignedName}</span>
                    {o.raised_by_is_revoked && (
                      <Badge tone="neutral">Author left space</Badge>
                    )}
                  </div>
                  <p className="text-xs text-syz-text">
                    {dec?.rationale ?? "(Encrypted objection)"}
                  </p>
                </div>
                {o.target_type === "goal" && (
                  <Button
                    variant="secondary"
                    className="px-3 py-1.5 text-xs"
                    onClick={() => onOpenGoal(o.target_id)}
                  >
                    Open goal
                  </Button>
                )}
              </div>
            );
          })}
        </Card>
      )}

      {isSteward && (
        <Card className="space-y-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <Plus className="h-4 w-4 text-syz-cyan" />
            Create sociocratic circle
            <HelpTip content={SYZ_GLOSSARY.createCircle} label="About sociocratic circles" />
          </h2>
          <form onSubmit={handleCreateCircle} className="space-y-3">
            <div className="grid gap-3 sm:grid-cols-2">
              <Input
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Circle name (encrypted)"
                required
              />
              <select
                value={kind}
                onChange={(e) => setKind(e.target.value as CircleKind)}
                className="rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-sm text-syz-text"
                aria-label="Circle type"
              >
                <option value="project_crew">Crew (Local execution)</option>
                <option value="community_of_practice">Community of Practice (Standards / Technical)</option>
                <option value="strategic_circle">Council (Strategic alignment)</option>
              </select>
            </div>
            <Input
              value={mandate}
              onChange={(e) => setMandate(e.target.value)}
              placeholder="Mandate / domain (optional, encrypted)"
            />
            <label className="flex cursor-pointer items-start gap-2 text-xs text-syz-muted">
              <input
                type="checkbox"
                checked={isRestricted}
                onChange={(e) => setIsRestricted(e.target.checked)}
                className="mt-0.5 accent-syz-magenta"
              />
              <span className="flex items-start gap-1.5">
                <span>
                  <strong>Restricted circle (need-to-know):</strong> encrypts the circle name and
                  goals under a dedicated Circle Key. Non-members only see{" "}
                  <em>&ldquo;Blocked by a restricted dependency&rdquo;</em> when it blocks a visible
                  goal.
                </span>
                <HelpTip
                  content={SYZ_GLOSSARY.restrictedCircle}
                  label="About restricted circles"
                  className="mt-0.5"
                />
              </span>
            </label>
            <Button type="submit" disabled={busy}>
              <Sparkles className="h-4 w-4" />
              Create circle
            </Button>
          </form>
        </Card>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        {(circlesQuery.data ?? []).map((c) => {
          const dec = decodedCircles[c.id];
          const meta = KIND_LABELS[c.kind];
          return (
            <Card key={c.id} className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-semibold">{dec?.name ?? "Decrypting..."}</h3>
                    {c.is_restricted && (
                      <Lock className="h-3.5 w-3.5 text-syz-magenta" aria-label="Restricted circle" />
                    )}
                  </div>
                  {dec?.mandate && <p className="mt-0.5 text-xs text-syz-muted">{dec.mandate}</p>}
                </div>
                <InfoTip content={meta.tip}>
                  <span>
                    <Badge tone={meta.tone}>{meta.label}</Badge>
                  </span>
                </InfoTip>
              </div>
              <div className="flex items-center justify-between text-xs text-syz-muted">
                <span className="inline-flex items-center gap-1">
                  <Users className="h-3.5 w-3.5" />
                  {c.member_count} member(s) · Epoch {c.current_key_epoch}
                </span>
                {isSteward && (
                  <Button
                    variant="ghost"
                    className="px-2 py-1 text-xs text-syz-magenta"
                    disabled={busy}
                    onClick={() => handleShredCircle(c.id)}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                    Shred
                  </Button>
                )}
              </div>
              {isSteward && activeMembers.length > 0 && (
                <div className="flex items-center gap-2 border-t border-syz-border pt-2">
                  <select
                    defaultValue=""
                    onChange={(e) => {
                      if (e.target.value) {
                        void handleAddMember(c.id, e.target.value);
                        e.target.value = "";
                      }
                    }}
                    className="flex-1 rounded-lg border border-syz-border bg-syz-bg px-2.5 py-1.5 text-xs text-syz-text"
                    aria-label="Add member to circle"
                  >
                    <option value="">+ Add member & wrap circle keys…</option>
                    {activeMembers.map((m) => (
                      <option key={m.id} value={m.id}>
                        Member {m.id.slice(0, 8)} ({m.role})
                      </option>
                    ))}
                  </select>
                </div>
              )}
            </Card>
          );
        })}
        {(circlesQuery.data?.length ?? 0) === 0 && (
          <Card className="md:col-span-2 py-10 text-center text-xs text-syz-muted">
            No circles yet. Create a <strong>Crew</strong>, <strong>Community of Practice</strong>,
            or <strong>Council</strong> when your group wants dedicated domains or automatic
            objection escalation routing.
          </Card>
        )}
      </div>
    </div>
  );
}
