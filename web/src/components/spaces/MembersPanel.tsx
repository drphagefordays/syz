import {
  computeMutualSafetyCode,
  computeSafetyCode,
  exportSpaceRecoveryBundle,
  fromBase64,
  generateRecoveryKey,
  rotateScopeEpoch,
  toBase64,
  wrapScopeKeyEnvelope,
  type ScopeKeyring,
} from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Copy,
  Download,
  RefreshCw,
  ShieldAlert,
  Trash2,
  UserCheck,
  UserMinus,
  UserPlus,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  DecryptedAliasPayload,
  DecryptedInviteLabel,
  DecryptedSpacePayload,
  KeyEnvelopeDto,
  MemberRole,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { useVault } from "../../crypto/session.tsx";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, Card, HelpTip, Input } from "../ui/Primitives.tsx";

export function MembersPanel({
  space,
  spaceInfo,
  keyring,
  rawEnvelopes,
  onKeysRotated,
  onSpaceDeleted,
  onRecoveryKeyExported,
}: {
  space: SpaceSummaryDto;
  spaceInfo: DecryptedSpacePayload | null;
  keyring: ScopeKeyring;
  rawEnvelopes: readonly KeyEnvelopeDto[];
  onKeysRotated: () => Promise<void>;
  onSpaceDeleted: () => void;
  onRecoveryKeyExported?: () => void;
}) {
  const { identity, unwrapSpaceEnvelopesForSteward } = useVault();
  const qc = useQueryClient();
  const isSteward = space.role === "steward";

  const [inviteLabel, setInviteLabel] = useState("");
  const [inviteRole, setInviteRole] = useState<MemberRole>("member");
  const [createdUrl, setCreatedUrl] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [historyFromToday, setHistoryFromToday] = useState(false);
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deleteReason, setDeleteReason] = useState("");
  const [exportedRecoveryKey, setExportedRecoveryKey] = useState<string | null>(null);

  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [inviteLabels, setInviteLabels] = useState<Record<string, string>>({});
  const [mutualCodes, setMutualCodes] = useState<Record<string, string>>({});

  const membersQuery = useQuery({
    queryKey: ["memberships", space.space_id],
    queryFn: () => api.memberships.list(space.space_id),
  });

  const approvalsQuery = useQuery({
    queryKey: ["approvals", space.space_id],
    queryFn: () => api.approvals.list(space.space_id),
  });

  useEffect(() => {
    const members = membersQuery.data;
    if (!members || !identity) return;
    let cancelled = false;

    (async () => {
      const nextAliases: Record<string, string> = {};
      const nextLabels: Record<string, string> = {};
      const nextCodes: Record<string, string> = {};

      for (const m of members) {
        if (m.alias_ct_b64 && m.key_epoch && keyring.hasEpoch(m.key_epoch)) {
          try {
            const dec = await keyring.decryptEpoch<DecryptedAliasPayload>(
              "membership_alias",
              m.id,
              m.key_epoch,
              fromBase64(m.alias_ct_b64)
            );
            nextAliases[m.id] = dec.display_alias;
          } catch {
            nextAliases[m.id] = "(Unable to decrypt)";
          }
        }
        if (
          m.invite_id &&
          m.invite_label_ct_b64 &&
          m.invite_label_epoch &&
          keyring.hasEpoch(m.invite_label_epoch)
        ) {
          try {
            const dec = await keyring.decryptEpoch<DecryptedInviteLabel>(
              "invite_label",
              m.invite_id,
              m.invite_label_epoch,
              fromBase64(m.invite_label_ct_b64)
            );
            nextLabels[m.id] = dec.label;
          } catch {
            nextLabels[m.id] = "(Unable to decrypt label)";
          }
        }
        const memberEncPub = fromBase64(m.identity_enc_pub_b64);
        const memberSigPub = fromBase64(m.identity_sig_pub_b64);
        // Pending joiners do not yet hold steward public keys, so SpacesHome shows their
        // single-party safety code; match it here so steward and joiner compare the same digits.
        nextCodes[m.id] =
          m.status === "pending_approval"
            ? await computeSafetyCode({
                spaceId: space.space_id,
                encPubSpki: memberEncPub,
                sigPubSpki: memberSigPub,
              })
            : await computeMutualSafetyCode({
                spaceId: space.space_id,
                aEncPubSpki: identity.encPubSpki,
                aSigPubSpki: identity.sigPubSpki,
                bEncPubSpki: memberEncPub,
                bSigPubSpki: memberSigPub,
              });
      }

      if (!cancelled) {
        setAliases(nextAliases);
        setInviteLabels(nextLabels);
        setMutualCodes(nextCodes);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [membersQuery.data, identity, keyring, space.space_id]);

  async function handleCreateInvite(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const inviteId = crypto.randomUUID();
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent("invite_label", inviteId, {
        label: inviteLabel.trim(),
      });
      const res = await api.invites.create(space.space_id, {
        invite_id: inviteId,
        role: inviteRole,
        key_epoch: keyEpoch,
        label_ct_b64: toBase64(ciphertext),
      });
      setCreatedUrl(`${window.location.origin}${res.invite_path}`);
      setInviteLabel("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create invite");
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(membershipId: string, encPubB64: string) {
    if (!identity) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const spaceEnvs = rawEnvelopes.filter(
        (e) => e.scope_type === "space" && e.scope_id === space.space_id
      );
      const epochsToWrap = historyFromToday ? [keyring.currentEpoch] : undefined;
      const volatileKeys = await unwrapSpaceEnvelopesForSteward(spaceEnvs, epochsToWrap);
      const recipientPub = fromBase64(encPubB64);

      const envelopes = await Promise.all(
        volatileKeys.map(async (vk) => {
          const env = await wrapScopeKeyEnvelope({
            scopeKey: vk.key,
            spaceId: space.space_id,
            scopeType: vk.scopeType,
            scopeId: vk.scopeId,
            keyEpoch: vk.keyEpoch,
            recipientMembershipId: membershipId,
            recipientEncPubSpki: recipientPub,
            wrappedByMembershipId: space.membership_id,
            stewardSigPriv: identity.sig.privateKey,
          });
          return {
            scope_type: env.scopeType,
            scope_id: env.scopeId,
            key_epoch: env.keyEpoch,
            cipher_suite: env.cipherSuite,
            recipient_membership_id: env.recipientMembershipId,
            wrapped_key_b64: toBase64(env.wrappedKey),
            signature_b64: toBase64(env.signature),
          };
        })
      );

      await api.memberships.approve(space.space_id, membershipId, { envelopes });
      setStatusMsg(
        `Approved member with ${envelopes.length} signed epoch envelope(s). Let them know they can refresh.`
      );
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateEpoch() {
    if (!identity || !membersQuery.data) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const activeRecipients = membersQuery.data
        .filter((m) => m.status === "active")
        .map((m) => ({
          membershipId: m.id,
          encPubSpki: fromBase64(m.identity_enc_pub_b64),
        }));
      const nextEpoch = keyring.currentEpoch + 1;
      const { envelopes } = await rotateScopeEpoch({
        spaceId: space.space_id,
        scopeType: "space",
        scopeId: space.space_id,
        nextEpoch,
        recipients: activeRecipients,
        stewardMembershipId: space.membership_id,
        stewardSigPriv: identity.sig.privateKey,
      });

      await api.keys.rotate(space.space_id, {
        scope_type: "space",
        scope_id: space.space_id,
        expected_current_epoch: keyring.currentEpoch,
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
      await onKeysRotated();
      setStatusMsg(`Rotated Space Key to epoch ${nextEpoch} for ${activeRecipients.length} active member(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Epoch rotation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleReencryptSpace() {
    if (!spaceInfo) return;
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "space",
        space.space_id,
        spaceInfo
      );
      const res = await api.keys.reencryptSpace(space.space_id, {
        key_epoch: keyEpoch,
        payload_ct_b64: toBase64(ciphertext),
        prune_unused_epochs: true,
      });
      await onKeysRotated();
      setStatusMsg(`Re-encrypted space metadata to epoch ${keyEpoch}. Pruned ${res.pruned_envelopes} unused envelope(s).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Re-encryption failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(membershipId: string, role: MemberRole) {
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      if (role === "steward") {
        const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
          "steward_approval",
          membershipId,
          { reason: "Steward removal requested" }
        );
        const res = await api.approvals.cast(space.space_id, {
          action_type: "remove_steward",
          target_id: membershipId,
          key_epoch: keyEpoch,
          reason_ct_b64: toBase64(ciphertext),
        });
        setStatusMsg(
          res.executed
            ? "Steward removed (quorum met). Rotate the Space Key epoch now."
            : `Removal cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
        );
      } else {
        const res = await api.memberships.revoke(space.space_id, membershipId);
        const orphanNote =
          res.orphaned_paramount_objections > 0
            ? ` Warning: ${res.orphaned_paramount_objections} open paramount objection(s) were held by this member.`
            : "";
        setStatusMsg(`Member removed. Rotate the Space Key epoch to block future reads.${orphanNote}`);
      }
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to remove member");
    } finally {
      setBusy(false);
    }
  }

  async function handleExportRecoveryKey() {
    setError(null);
    setBusy(true);
    try {
      const volatileKeys = await unwrapSpaceEnvelopesForSteward(rawEnvelopes);
      const { raw, formatted } = await generateRecoveryKey();
      const bundle = await exportSpaceRecoveryBundle(space.space_id, volatileKeys, raw);
      raw.fill(0);

      const blob = new Blob([toBase64(bundle)], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `syz-space-recovery-${space.space_id.slice(0, 8)}.txt`;
      a.click();
      URL.revokeObjectURL(url);
      setExportedRecoveryKey(formatted);
      onRecoveryKeyExported?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to export recovery bundle");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteSpaceCosign(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        space.space_id,
        { reason: deleteReason.trim() || "Space deletion requested" }
      );
      const res = await api.approvals.cast(space.space_id, {
        action_type: "delete_space",
        target_id: space.space_id,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      if (res.executed) {
        onSpaceDeleted();
      } else {
        setStatusMsg(
          `Space deletion cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
        );
        setDeleteReason("");
        await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not cast deletion approval");
    } finally {
      setBusy(false);
    }
  }

  const pending = (membersQuery.data ?? []).filter((m) => m.status === "pending_approval");
  const active = (membersQuery.data ?? []).filter((m) => m.status === "active");
  const deleteApprovals = (approvalsQuery.data ?? []).filter(
    (a) => a.action_type === "delete_space"
  );

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2.5 text-xs text-syz-magentaInk">
          {error}
        </div>
      )}
      {statusMsg && (
        <div className="rounded-lg border border-syz-emerald/50 bg-syz-emerald/10 px-4 py-2.5 text-xs text-syz-emeraldInk">
          {statusMsg}
        </div>
      )}

      {isSteward && (
        <Card className="space-y-4">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <UserPlus className="h-4 w-4 text-syz-cyan" />
            Create one-time invite
            <HelpTip content={SYZ_GLOSSARY.oneTimeInvite} label="About one-time invites" />
          </h2>
          <form onSubmit={handleCreateInvite} className="grid gap-3 sm:grid-cols-3">
            <Input
              className="sm:col-span-1"
              value={inviteLabel}
              onChange={(e) => setInviteLabel(e.target.value)}
              placeholder="Steward label (e.g. Alex from garden)"
              required
            />
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as MemberRole)}
              className="rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-sm text-syz-text"
              aria-label="Invited role"
            >
              <option value="member">Member</option>
              <option value="coordinator">Coordinator</option>
              <option value="observer">Observer</option>
              <option value="steward">Steward</option>
            </select>
            <Button type="submit" disabled={busy}>
              Generate link
            </Button>
          </form>
          {createdUrl && (
            <div className="flex items-center gap-2 rounded-lg border border-syz-cyan/40 bg-syz-bg p-2.5">
              <code className="flex-1 truncate font-mono text-xs text-syz-cyanInk">
                {createdUrl}
              </code>
              <Button
                variant="secondary"
                className="px-3 py-1.5 text-xs"
                onClick={async () => {
                  await navigator.clipboard.writeText(createdUrl);
                  setCopiedUrl(true);
                  window.setTimeout(() => setCopiedUrl(false), 2000);
                }}
              >
                {copiedUrl ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedUrl ? "Copied" : "Copy"}
              </Button>
            </div>
          )}
        </Card>
      )}

      {isSteward && pending.length > 0 && (
        <Card className="space-y-3 border-syz-amber/50">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-syz-amberInk">
              <UserCheck className="h-4 w-4 text-syz-amber" />
              Pending approval ({pending.length})
            </h2>
            <label className="flex items-center gap-2 text-xs text-syz-muted">
              <input
                type="checkbox"
                checked={historyFromToday}
                onChange={(e) => setHistoryFromToday(e.target.checked)}
                className="accent-syz-cyan"
              />
              History from today only (wrap only epoch {keyring.currentEpoch})
              <HelpTip content={SYZ_GLOSSARY.historyFromToday} label="About History from today only" />
            </label>
          </div>
          {pending.map((m) => (
            <div
              key={m.id}
              className="flex flex-col gap-2 rounded-lg border border-syz-border bg-syz-bg p-3 sm:flex-row sm:items-center sm:justify-between"
            >
              <div className="space-y-0.5">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">
                    {inviteLabels[m.id] ?? "Labeled invite"}
                  </span>
                  <Badge tone="amber">{m.role}</Badge>
                </div>
                <p className="flex items-center gap-1.5 font-mono text-[11px] text-syz-muted">
                  <span>Safety code: {mutualCodes[m.id] ?? "..."}</span>
                  <HelpTip content={SYZ_GLOSSARY.safetyCode} label="About safety code" />
                </p>
              </div>
              <div className="flex gap-2">
                <Button
                  className="px-3 py-1.5 text-xs"
                  disabled={busy}
                  onClick={() => handleApprove(m.id, m.identity_enc_pub_b64)}
                >
                  Approve & wrap keys
                </Button>
                <Button
                  variant="ghost"
                  className="px-2 py-1.5 text-xs text-syz-magenta"
                  disabled={busy}
                  onClick={() => handleRevoke(m.id, m.role)}
                >
                  Reject
                </Button>
              </div>
            </div>
          ))}
        </Card>
      )}

      <Card className="space-y-3">
        <h2 className="text-sm font-semibold">Active members ({active.length})</h2>
        <div className="divide-y divide-syz-border">
          {active.map((m) => (
            <div key={m.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">
                    {aliases[m.id] ?? "Pending alias setup"}
                    {m.id === space.membership_id ? " (you)" : ""}
                  </span>
                  <Badge tone={m.role === "steward" ? "cyan" : "neutral"}>{m.role}</Badge>
                </div>
                <p className="flex flex-wrap items-center gap-1 text-[11px] text-syz-muted">
                  <span>
                    Last active: {m.last_seen_day} · Mutual code:{" "}
                    <span className="font-mono">{mutualCodes[m.id]?.slice(0, 14) ?? "..."}…</span>
                  </span>
                  <HelpTip content={SYZ_GLOSSARY.mutualCode} label="About mutual safety code" />
                </p>
              </div>
              {isSteward && m.id !== space.membership_id && (
                <div className="flex items-center gap-2">
                  {m.role !== "steward" && (
                    <Button
                      variant="secondary"
                      className="px-2.5 py-1 text-xs"
                      disabled={busy}
                      onClick={async () => {
                        await api.memberships.updateRole(space.space_id, m.id, "steward");
                        await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
                        await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
                      }}
                    >
                      Make steward
                    </Button>
                  )}
                  <Button
                    variant="ghost"
                    className="px-2.5 py-1 text-xs text-syz-magenta"
                    disabled={busy}
                    onClick={() => handleRevoke(m.id, m.role)}
                  >
                    <UserMinus className="h-3.5 w-3.5" />
                    Remove
                  </Button>
                </div>
              )}
            </div>
          ))}
        </div>
      </Card>

      {isSteward && (
        <Card className="space-y-4 border-syz-border">
          <h2 className="text-sm font-semibold">Encryption keys & stewardship</h2>
          <p className="text-xs text-syz-muted">
            Current Space Key epoch: <strong>{keyring.currentEpoch}</strong> (epochs held locally:{" "}
            {keyring.listEpochs().join(", ")}). Rotate after removing a member so they cannot
            decrypt future edits.
          </p>
          <div className="flex flex-wrap gap-2">
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy} onClick={handleRotateEpoch}>
                <RefreshCw className="h-4 w-4" />
                Rotate Space Key epoch
              </Button>
              <HelpTip content={SYZ_GLOSSARY.rotateEpoch} label="About rotating Space Key epoch" />
            </div>
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy} onClick={handleReencryptSpace}>
                Re-encrypt metadata & prune unused epochs
              </Button>
              <HelpTip content={SYZ_GLOSSARY.pruneEpochs} label="About pruning unused epochs" />
            </div>
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy} onClick={handleExportRecoveryKey}>
                <Download className="h-4 w-4" />
                Export offline Space Recovery Key
              </Button>
              <HelpTip content={SYZ_GLOSSARY.spaceRecoveryKey} label="About offline Space Recovery Key" />
            </div>
          </div>
          {exportedRecoveryKey && (
            <div className="rounded-lg border border-syz-amber/50 bg-syz-amber/10 p-3 text-xs text-syz-amberInk">
              <p className="font-semibold">Store this decryption key separately from the downloaded file:</p>
              <p className="mt-1 font-mono select-all break-all">{exportedRecoveryKey}</p>
              <p className="mt-1 opacity-85">
                Rotate and re-export if anyone holding a copy is ever removed from the space.
              </p>
            </div>
          )}

          <div className="border-t border-syz-border pt-4">
            <h3 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-syz-magenta">
              <ShieldAlert className="h-4 w-4" />
              <span>
                Irreversible space deletion (
                {space.active_steward_count >= 2 ? "2-steward quorum" : "sole steward"})
              </span>
              <HelpTip content={SYZ_GLOSSARY.deleteSpace} label="About space deletion quorum" />
            </h3>
            {deleteApprovals.length > 0 && (
              <p className="mt-1 text-xs text-syz-amber">
                Pending deletion cosigns: {deleteApprovals.length} /{" "}
                {Math.min(2, space.active_steward_count)}
              </p>
            )}
            <form onSubmit={handleDeleteSpaceCosign} className="mt-2 flex flex-col gap-2 sm:flex-row">
              <Input
                value={deleteReason}
                onChange={(e) => setDeleteReason(e.target.value)}
                placeholder="Reason for deleting space (encrypted)"
                required
              />
              <Button type="submit" variant="danger" disabled={busy}>
                <Trash2 className="h-4 w-4" />
                {space.active_steward_count >= 2 ? "Cosign delete space" : "Delete space"}
              </Button>
            </form>
          </div>
        </Card>
      )}
    </div>
  );
}
