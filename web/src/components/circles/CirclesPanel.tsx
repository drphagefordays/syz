import {
  encryptPayload,
  fromBase64,
  generateScopeKey,
  rotateScopeEpoch,
  toBase64,
  wrapScopeKeyEnvelope,
  type ScopeKeyring,
} from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  Lock,
  Plus,
  RefreshCw,
  Sparkles,
  Trash2,
  UserMinus,
  Users,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  CircleKind,
  CircleMemberDto,
  DecryptedCirclePayload,
  DecryptedObjectionPayload,
  KeyEnvelopeDto,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { useVault } from "../../crypto/session.tsx";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, Card, ConfirmDialog, HelpTip, InfoTip, Input } from "../ui/Primitives.tsx";

const KIND_LABELS: Record<
  CircleKind,
  { label: string; tip: string; tone: "cyan" | "amber" | "magenta" }
> = {
  project_crew: { label: "Crew", tip: SYZ_GLOSSARY.crew, tone: "cyan" },
  community_of_practice: { label: "Community of Practice", tip: SYZ_GLOSSARY.cop, tone: "amber" },
  strategic_circle: { label: "Council", tip: SYZ_GLOSSARY.council, tone: "magenta" },
};

export function CirclesPanel({
  space,
  keyring,
  circleKeyrings,
  rawEnvelopes,
  aliases,
  isOffline,
  onKeysChanged,
  onOpenGoal,
}: {
  space: SpaceSummaryDto;
  keyring: ScopeKeyring;
  circleKeyrings: ReadonlyMap<string, ScopeKeyring>;
  rawEnvelopes: readonly KeyEnvelopeDto[];
  aliases: Readonly<Record<string, string>>;
  isOffline: boolean;
  onKeysChanged: () => Promise<void>;
  onOpenGoal: (goalId: string) => void;
}) {
  const { identity, unwrapSpaceEnvelopesForSteward, checkMemberKeys } = useVault();
  const qc = useQueryClient();
  const isSteward = space.role === "steward";
  // H-8: circles whose roster shrank since the last rotation (M-6: the server's
  // rotation_required_since keeps this across reloads and for every steward).
  const [rotationDueCircles, setRotationDueCircles] = useState<Set<string>>(new Set());

  const [name, setName] = useState("");
  const [mandate, setMandate] = useState("");
  const [kind, setKind] = useState<CircleKind>("project_crew");
  const [parentCircleId, setParentCircleId] = useState<string>("");
  const [isRestricted, setIsRestricted] = useState(false);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [decodedCircles, setDecodedCircles] = useState<Record<string, DecryptedCirclePayload>>({});
  const [circlesDecoded, setCirclesDecoded] = useState(false);
  const [decodedEscalations, setDecodedEscalations] = useState<
    Record<string, DecryptedObjectionPayload>
  >({});
  const [expandedCircles, setExpandedCircles] = useState<Set<string>>(new Set());
  const [circleMembers, setCircleMembers] = useState<Record<string, CircleMemberDto[]>>({});
  const [confirmShred, setConfirmShred] = useState<{ id: string; name: string } | null>(null);

  const circlesQuery = useQuery({
    queryKey: ["circles", space.space_id],
    queryFn: () => api.circles.list(space.space_id),
    enabled: !isOffline,
  });

  const membersQuery = useQuery({
    queryKey: ["memberships", space.space_id],
    queryFn: () => api.memberships.list(space.space_id),
    enabled: !isOffline,
  });

  const escalationsQuery = useQuery({
    queryKey: ["objections", space.space_id, "escalated"],
    queryFn: () => api.objections.list(space.space_id, { escalated_only: true }),
    enabled: !isOffline,
  });

  useEffect(() => {
    const list = circlesQuery.data;
    if (!list) return;
    let cancelled = false;
    setCirclesDecoded(false);
    (async () => {
      const next: Record<string, DecryptedCirclePayload> = {};
      await Promise.all(
        list.map(async (c) => {
          const ring = c.payload_scope === "circle" ? circleKeyrings.get(c.id) : keyring;
          if (!ring) {
            next[c.id] = { name: "(Missing circle key)", mandate: "" };
            return;
          }
          if (!ring.hasEpoch(c.key_epoch)) {
            next[c.id] = { name: "(Missing epoch key)", mandate: "" };
            return;
          }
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
        })
      );
      if (!cancelled) {
        setDecodedCircles(next);
        setCirclesDecoded(true);
      }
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
      if (!cancelled) setDecodedEscalations(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [escalationsQuery.data, keyring]);

  async function loadCircleMembers(circleId: string) {
    try {
      const list = await api.circles.listMembers(space.space_id, circleId);
      setCircleMembers((prev) => ({ ...prev, [circleId]: list }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load circle members");
    }
  }

  function toggleExpand(circleId: string) {
    setExpandedCircles((prev) => {
      const next = new Set(prev);
      if (next.has(circleId)) {
        next.delete(circleId);
      } else {
        next.add(circleId);
        if (!isOffline) void loadCircleMembers(circleId);
      }
      return next;
    });
  }

  async function handleCreateCircle(e: FormEvent) {
    e.preventDefault();
    if (!identity || isOffline) return;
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
          scopeType: "circle",
          scopeId: circleId,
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
        parent_circle_id: parentCircleId || null,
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
      setParentCircleId("");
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
    if (!identity || !membersQuery.data || isOffline) return;
    const member = membersQuery.data.find((m) => m.id === membershipId);
    if (!member) return;
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      const circleEnvs = rawEnvelopes.filter(
        (e) => e.scope_type === "circle" && e.scope_id === circleId
      );
      if (circleEnvs.length === 0) {
        throw new Error(
          "You do not hold key envelopes for this circle. Ask a current circle steward/member to add them."
        );
      }
      // H-1: the member's keys must match this device's pins before we wrap for them.
      const changed = await checkMemberKeys(space.space_id, [
        {
          membershipId,
          encPubB64: member.identity_enc_pub_b64,
          sigPubB64: member.identity_sig_pub_b64,
        },
      ]);
      if (changed.length > 0) {
        throw new Error(
          "This member's keys changed since this device first saw them. Compare safety codes before adding them."
        );
      }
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
      await loadCircleMembers(circleId);
      setMsg("Wrapped circle keys and added member.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add member to circle");
    } finally {
      setBusy(false);
    }
  }

  async function handleRemoveMember(circleId: string, membershipId: string) {
    if (isOffline) return;
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      await api.circles.removeMember(space.space_id, circleId, membershipId);
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      await loadCircleMembers(circleId);
      setRotationDueCircles((prev) => new Set(prev).add(circleId));
      setMsg(
        "Removed member from circle. Rotate the circle key so they cannot read anything written from now on."
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove member from circle");
    } finally {
      setBusy(false);
    }
  }

  /** H-8: new circle epoch wrapped only for the circle's current (freshly fetched) roster. */
  async function handleRotateCircleKey(circleId: string, currentEpoch: number) {
    if (!identity || isOffline) return;
    setError(null);
    setMsg(null);
    setBusy(true);
    try {
      const roster = await api.circles.listMembers(space.space_id, circleId);
      if (roster.length === 0) throw new Error("This circle has no members to rotate for.");
      const changed = await checkMemberKeys(
        space.space_id,
        roster.map((r) => ({
          membershipId: r.membership_id,
          encPubB64: r.identity_enc_pub_b64,
          sigPubB64: r.identity_sig_pub_b64,
        }))
      );
      if (changed.length > 0) {
        throw new Error(
          `Rotation stopped: ${changed.length} member key(s) changed since this device first saw them.`
        );
      }
      const nextEpoch = currentEpoch + 1;
      const { envelopes } = await rotateScopeEpoch({
        spaceId: space.space_id,
        scopeType: "circle",
        scopeId: circleId,
        nextEpoch,
        recipients: roster.map((r) => ({
          membershipId: r.membership_id,
          encPubSpki: fromBase64(r.identity_enc_pub_b64),
        })),
        stewardMembershipId: space.membership_id,
        stewardSigPriv: identity.sig.privateKey,
      });
      await api.keys.rotate(space.space_id, {
        scope_type: "circle",
        scope_id: circleId,
        expected_current_epoch: currentEpoch,
        envelopes: envelopes.map((env) => ({
          scope_type: env.scopeType,
          scope_id: env.scopeId,
          key_epoch: env.keyEpoch,
          cipher_suite: env.cipherSuite,
          recipient_membership_id: env.recipientMembershipId,
          wrapped_key_b64: toBase64(env.wrappedKey),
          signature_b64: toBase64(env.signature),
        })),
      });
      await onKeysChanged();
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      await loadCircleMembers(circleId);
      setRotationDueCircles((prev) => {
        const next = new Set(prev);
        next.delete(circleId);
        return next;
      });
      setMsg(`Rotated circle key to epoch ${nextEpoch} for ${roster.length} member(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Circle key rotation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleShredCircle(circleId: string) {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        circleId,
        { reason: "Shred circle requested" },
        `shred_circle:${space.membership_id}`
      );
      const res = await api.approvals.cast(space.space_id, {
        action_type: "shred_circle",
        target_id: circleId,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setConfirmShred(null);
      setMsg(
        res.executed
          ? "Circle permanently shredded (quorum met)."
          : `Shred cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
      );
      await qc.invalidateQueries({ queryKey: ["circles", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["graph", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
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
  const circles = circlesQuery.data ?? [];

  return (
    <div className="space-y-6">
      {error && (
        <div
          role="alert"
          className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2.5 text-xs text-syz-magentaInk"
        >
          {error}
        </div>
      )}
      {msg && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-lg border border-syz-emerald/50 bg-syz-emerald/10 px-4 py-2.5 text-xs text-syz-emeraldInk"
        >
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
              ? decodedCircles[o.assigned_circle_id]?.name ??
                `Circle ${o.assigned_circle_id.slice(0, 8)}`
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
                disabled={busy || isOffline}
                aria-label="Circle name"
                placeholder="Circle name (encrypted)"
                required
              />
              <select
                value={kind}
                onChange={(e) => setKind(e.target.value as CircleKind)}
                disabled={busy || isOffline}
                className="rounded-lg border border-syz-border-strong bg-syz-bg px-3 py-2 text-sm text-syz-text"
                aria-label="Circle type"
              >
                <option value="project_crew">Crew (Local execution)</option>
                <option value="community_of_practice">Community of Practice (Standards / Technical)</option>
                <option value="strategic_circle">Council (Strategic alignment)</option>
              </select>
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <Input
                value={mandate}
                onChange={(e) => setMandate(e.target.value)}
                disabled={busy || isOffline}
                aria-label="Circle mandate"
                placeholder="Mandate / domain (optional, encrypted)"
              />
              {circles.length > 0 && (
                <select
                  value={parentCircleId}
                  onChange={(e) => setParentCircleId(e.target.value)}
                  disabled={busy || isOffline}
                  className="rounded-lg border border-syz-border-strong bg-syz-bg px-3 py-2 text-sm text-syz-text"
                  aria-label="Parent circle (optional)"
                >
                  <option value="">No parent circle (top-level)</option>
                  {circles.map((pc) => (
                    <option key={pc.id} value={pc.id}>
                      Parent: {decodedCircles[pc.id]?.name ?? pc.id.slice(0, 8)}
                    </option>
                  ))}
                </select>
              )}
            </div>
            <div className="flex items-start gap-1.5 text-xs text-syz-muted">
              <label className="flex cursor-pointer items-start gap-2">
                <input
                  type="checkbox"
                  checked={isRestricted}
                  onChange={(e) => setIsRestricted(e.target.checked)}
                  disabled={busy || isOffline}
                  className="mt-0.5 accent-syz-magenta"
                />
                <span>
                  <strong>Restricted circle (need-to-know):</strong> encrypts the circle name and
                  goals under a dedicated Circle Key. Non-members only see{" "}
                  <em>&ldquo;Blocked by a restricted dependency&rdquo;</em> when it blocks a visible
                  goal.
                </span>
              </label>
              <HelpTip
                content={SYZ_GLOSSARY.restrictedCircle}
                label="About restricted circles"
                className="mt-0.5"
              />
            </div>
            <Button type="submit" disabled={busy || isOffline}>
              <Sparkles className="h-4 w-4" />
              Create circle
            </Button>
          </form>
        </Card>
      )}

      {isOffline && (
        <Card className="py-8 text-center text-xs text-syz-muted">
          Reconnect to view or manage circles.
        </Card>
      )}

      {!isOffline && circlesQuery.isLoading && (
        <Card className="py-10 text-center text-xs text-syz-muted">Loading circles…</Card>
      )}

      {!isOffline && circlesQuery.isError && (
        <Card className="border-syz-magenta/60 py-6 text-center text-xs text-syz-magentaInk">
          {circlesQuery.error instanceof Error
            ? circlesQuery.error.message
            : "Could not load circles."}
        </Card>
      )}

      {!isOffline && !circlesQuery.isLoading && !circlesQuery.isError && (
        <div className="grid gap-4 md:grid-cols-2">
          {circles.map((c) => {
            const dec = decodedCircles[c.id];
            const meta = KIND_LABELS[c.kind];
            const displayName = dec?.name ?? (circlesDecoded ? "(Unable to decrypt)" : "Decrypting…");
            const isExpanded = expandedCircles.has(c.id);
            const roster = circleMembers[c.id];
            const existingIds = new Set((roster ?? []).map((rm) => rm.membership_id));
            const addableMembers = activeMembers.filter((m) => !existingIds.has(m.id));
            const hasCircleKey = rawEnvelopes.some(
              (e) => e.scope_type === "circle" && e.scope_id === c.id
            );
            const parentName = c.parent_circle_id
              ? decodedCircles[c.parent_circle_id]?.name
              : null;

            return (
              <Card key={c.id} className="space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <h3 className="truncate text-sm font-semibold">{displayName}</h3>
                      {c.is_restricted && (
                        <Lock
                          className="h-3.5 w-3.5 shrink-0 text-syz-magenta"
                          aria-label="Restricted circle"
                        />
                      )}
                    </div>
                    {parentName && (
                      <p className="text-[11px] text-syz-muted">Sub-circle of {parentName}</p>
                    )}
                    {dec?.mandate && <p className="mt-0.5 text-xs text-syz-muted">{dec.mandate}</p>}
                  </div>
                  <InfoTip content={meta.tip}>
                    <span tabIndex={0} className="inline-flex rounded-full">
                      <Badge tone={meta.tone}>{meta.label}</Badge>
                    </span>
                  </InfoTip>
                </div>

                <div className="flex items-center justify-between text-xs text-syz-muted">
                  <button
                    type="button"
                    onClick={() => toggleExpand(c.id)}
                    aria-expanded={isExpanded}
                    className="inline-flex items-center gap-1 rounded hover:text-syz-text"
                  >
                    <Users className="h-3.5 w-3.5" />
                    {c.member_count} member(s) · Epoch {c.current_key_epoch}
                    {isExpanded ? (
                      <ChevronUp className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5" />
                    )}
                  </button>
                  <div className="flex items-center gap-1">
                    {(isSteward || c.is_steward) && hasCircleKey && (
                      <Button
                        variant="ghost"
                        className={`px-2 py-1 text-xs ${rotationDueCircles.has(c.id) || c.rotation_required_since ? "text-syz-amberInk" : ""}`}
                        disabled={busy || isOffline}
                        onClick={() => void handleRotateCircleKey(c.id, c.current_key_epoch)}
                        aria-label={`Rotate key for ${displayName}`}
                      >
                        <RefreshCw className="h-3.5 w-3.5" />
                        {rotationDueCircles.has(c.id) || c.rotation_required_since ? "Rotate key now" : "Rotate key"}
                      </Button>
                    )}
                    {isSteward && (
                      <Button
                        variant="ghost"
                        className="px-2 py-1 text-xs text-syz-magenta"
                        disabled={busy || isOffline}
                        onClick={() => setConfirmShred({ id: c.id, name: displayName })}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Shred
                      </Button>
                    )}
                  </div>
                </div>

                {isExpanded && (
                  <div className="space-y-1.5 rounded-lg border border-syz-border bg-syz-bg p-2.5 text-xs">
                    {!roster ? (
                      <p className="text-syz-muted">Loading members…</p>
                    ) : roster.length === 0 ? (
                      <p className="text-syz-muted">No members listed.</p>
                    ) : (
                      roster.map((rm) => (
                        <div
                          key={rm.membership_id}
                          className="flex items-center justify-between gap-2"
                        >
                          <span className="truncate text-syz-text">
                            {aliases[rm.membership_id] ??
                              `Member ${rm.membership_id.slice(0, 8)}`}
                            {rm.membership_id === space.membership_id ? " (you)" : ""}
                            {rm.is_steward ? " · circle steward" : ""}
                          </span>
                          {(isSteward || c.is_steward) &&
                            rm.membership_id !== space.membership_id && (
                              <button
                                type="button"
                                disabled={busy || isOffline}
                                onClick={() => void handleRemoveMember(c.id, rm.membership_id)}
                                className="inline-flex items-center gap-0.5 text-[11px] text-syz-magenta hover:underline disabled:opacity-50"
                              >
                                <UserMinus className="h-3 w-3" />
                                Remove
                              </button>
                            )}
                        </div>
                      ))
                    )}
                  </div>
                )}

                {(isSteward || c.is_steward) && hasCircleKey && addableMembers.length > 0 && (
                  <div className="flex items-center gap-2 border-t border-syz-border pt-2">
                    <select
                      defaultValue=""
                      disabled={busy || isOffline}
                      onFocus={() => {
                        if (!roster && !isOffline) void loadCircleMembers(c.id);
                      }}
                      onChange={(e) => {
                        if (e.target.value) {
                          void handleAddMember(c.id, e.target.value);
                          e.target.value = "";
                        }
                      }}
                      className="flex-1 rounded-lg border border-syz-border-strong bg-syz-bg px-2.5 py-1.5 text-xs text-syz-text"
                      aria-label={`Add member to ${displayName}`}
                    >
                      <option value="">+ Add member & wrap circle keys…</option>
                      {addableMembers.map((m) => (
                        <option key={m.id} value={m.id}>
                          {aliases[m.id] ?? `Member ${m.id.slice(0, 8)}`} ({m.role})
                        </option>
                      ))}
                    </select>
                  </div>
                )}
              </Card>
            );
          })}
          {circles.length === 0 && (
            <Card className="md:col-span-2 py-10 text-center text-xs text-syz-muted">
              No circles yet. Create a <strong>Crew</strong>, <strong>Community of Practice</strong>,
              or <strong>Council</strong> when your group wants dedicated domains or automatic
              objection escalation routing.
            </Card>
          )}
        </div>
      )}

      <ConfirmDialog
        open={confirmShred !== null}
        onOpenChange={(next) => {
          if (!next) setConfirmShred(null);
        }}
        title="Shred this circle?"
        description={
          confirmShred
            ? `Permanently shred "${confirmShred.name}" and its restricted circle data?${
                space.active_steward_count >= 2
                  ? " This casts your cosign; a second steward must confirm."
                  : " This cannot be undone."
              }`
            : ""
        }
        confirmLabel={space.active_steward_count >= 2 ? "Cosign shred" : "Shred circle"}
        busy={busy}
        onConfirm={() => {
          if (confirmShred) return handleShredCircle(confirmShred.id);
        }}
      />
    </div>
  );
}
