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
  Pencil,
  RefreshCw,
  ShieldAlert,
  Ticket,
  Trash2,
  UserCheck,
  UserMinus,
  UserPlus,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { api, ApiClientError } from "../../api/client.ts";
import type {
  DecryptedAliasPayload,
  DecryptedInviteLabel,
  DecryptedSpacePayload,
  KeyEnvelopeDto,
  MemberRole,
  MembershipStatus,
  SpaceSummaryDto,
} from "../../api/types.ts";
import { computeKeyFingerprint, useVault } from "../../crypto/session.tsx";
import { copyToClipboard } from "../../lib/clipboard.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { Badge, Button, Card, ConfirmDialog, HelpTip, Input } from "../ui/Primitives.tsx";

export function MembersPanel({
  space,
  spaceInfo,
  keyring,
  rawEnvelopes,
  isOffline,
  onKeysRotated,
  onSpaceDeleted,
  onRecoveryKeyExported,
}: {
  space: SpaceSummaryDto;
  spaceInfo: DecryptedSpacePayload | null;
  keyring: ScopeKeyring;
  rawEnvelopes: readonly KeyEnvelopeDto[];
  isOffline: boolean;
  onKeysRotated: () => Promise<void>;
  onSpaceDeleted: () => void;
  onRecoveryKeyExported?: () => void;
}) {
  const { identity, unwrapSpaceEnvelopesForSteward, checkMemberKeys, markPinVerified } = useVault();
  const qc = useQueryClient();
  const isSteward = space.role === "steward";
  // H-8: after removing an active member the old epoch key is still in their hands;
  // keep a rotation prompt up until the steward rotates.
  // M-6: the server remembers a pending rotation (rotation_required_since) so the prompt
  // survives reloads and reaches every steward; the local flag covers the moment before
  // the space query refetches.
  const [rotationDueLocal, setRotationDue] = useState(false);
  const rotationDue = rotationDueLocal || Boolean(space.rotation_required_since);

  const [inviteLabel, setInviteLabel] = useState("");
  const [inviteRole, setInviteRole] = useState<MemberRole>("member");
  const [createdUrl, setCreatedUrl] = useState<string | null>(null);
  const [copiedUrl, setCopiedUrl] = useState(false);
  const [copiedCodeId, setCopiedCodeId] = useState<string | null>(null);
  const [expandedCodeIds, setExpandedCodeIds] = useState<Set<string>>(new Set());
  const [historyFromTodayById, setHistoryFromTodayById] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [deleteReason, setDeleteReason] = useState("");
  const [exportedRecoveryKey, setExportedRecoveryKey] = useState<string | null>(null);

  const [editingSpace, setEditingSpace] = useState(false);
  const [spaceNameDraft, setSpaceNameDraft] = useState("");
  const [spaceDescDraft, setSpaceDescDraft] = useState("");

  const [confirmAction, setConfirmAction] = useState<
    | { kind: "revoke"; membershipId: string; role: MemberRole; status: MembershipStatus; label: string }
    | { kind: "demote"; membershipId: string; nextRole: MemberRole; label: string }
    | { kind: "delete_space" }
    | null
  >(null);

  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [inviteLabels, setInviteLabels] = useState<Record<string, string>>({});
  const [unclaimedLabels, setUnclaimedLabels] = useState<Record<string, string>>({});
  const [mutualCodes, setMutualCodes] = useState<Record<string, string>>({});

  const membersQuery = useQuery({
    queryKey: ["memberships", space.space_id],
    queryFn: () => api.memberships.list(space.space_id),
    enabled: !isOffline,
    refetchOnMount: "always",
    refetchInterval: isSteward && !isOffline ? 15_000 : false,
  });

  const approvalsQuery = useQuery({
    queryKey: ["approvals", space.space_id],
    queryFn: () => api.approvals.list(space.space_id),
    enabled: !isOffline,
  });

  const invitesQuery = useQuery({
    queryKey: ["invites", space.space_id],
    queryFn: () => api.invites.list(space.space_id),
    enabled: isSteward && !isOffline,
  });

  useEffect(() => {
    const members = membersQuery.data;
    if (!members || !identity) return;
    let cancelled = false;

    (async () => {
      const nextAliases: Record<string, string> = {};
      const nextLabels: Record<string, string> = {};
      const nextCodes: Record<string, string> = {};

      await Promise.all(
        members.map(async (m) => {
          if (m.alias_ct_b64) {
            if (m.key_epoch && keyring.hasEpoch(m.key_epoch)) {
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
            } else {
              nextAliases[m.id] = "(Encrypted — older epoch)";
            }
          }
          if (m.invite_id && m.invite_label_ct_b64) {
            if (m.invite_label_epoch && keyring.hasEpoch(m.invite_label_epoch)) {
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
            } else {
              nextLabels[m.id] = "(Encrypted — older epoch)";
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
        })
      );

      if (!cancelled) {
        setAliases(nextAliases);
        setInviteLabels(nextLabels);
        setMutualCodes(nextCodes);
      }
      // C-1/H-1: pin active members' keys on first sight; changes raise a warning banner.
      await checkMemberKeys(
        space.space_id,
        members
          .filter((m) => m.status === "active")
          .map((m) => ({
            membershipId: m.id,
            encPubB64: m.identity_enc_pub_b64,
            sigPubB64: m.identity_sig_pub_b64,
          }))
      ).catch(() => undefined);
    })();

    return () => {
      cancelled = true;
    };
  }, [membersQuery.data, identity, keyring, space.space_id, checkMemberKeys]);

  useEffect(() => {
    const invites = invitesQuery.data;
    if (!invites) return;
    let cancelled = false;
    (async () => {
      const next: Record<string, string> = {};
      await Promise.all(
        invites.map(async (inv) => {
          if (!keyring.hasEpoch(inv.key_epoch)) {
            next[inv.id] = "(Encrypted — older epoch)";
            return;
          }
          try {
            const dec = await keyring.decryptEpoch<DecryptedInviteLabel>(
              "invite_label",
              inv.id,
              inv.key_epoch,
              fromBase64(inv.label_ct_b64)
            );
            next[inv.id] = dec.label;
          } catch {
            next[inv.id] = "(Unable to decrypt label)";
          }
        })
      );
      if (!cancelled) setUnclaimedLabels(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [invitesQuery.data, keyring]);

  async function handleCreateInvite(e: FormEvent) {
    e.preventDefault();
    if (isOffline) return;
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
      const fp = identity ? await computeKeyFingerprint(identity.sigPubSpki) : null;
      setCreatedUrl(`${window.location.origin}${res.invite_path}${fp ? `.${fp}` : ""}`);
      setInviteLabel("");
      await qc.invalidateQueries({ queryKey: ["invites", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create invite");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeInvite(inviteId: string) {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      await api.invites.revoke(space.space_id, inviteId);
      await qc.invalidateQueries({ queryKey: ["invites", space.space_id] });
      setStatusMsg("Invite revoked.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke invite");
    } finally {
      setBusy(false);
    }
  }

  async function handleApprove(membershipId: string, encPubB64: string) {
    if (!identity || isOffline) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const spaceEnvs = rawEnvelopes.filter(
        (e) => e.scope_type === "space" && e.scope_id === space.space_id
      );
      const onlyCurrent = Boolean(historyFromTodayById[membershipId]);
      const epochsToWrap = onlyCurrent ? [keyring.currentEpoch] : undefined;
      const pending = membersQuery.data?.find((m) => m.id === membershipId);
      if (pending) {
        // H-1: pin the joiner's keys at approval (after the safety-code comparison) so a
        // later server-side key swap is detected on every future wrap.
        const changed = await checkMemberKeys(space.space_id, [
          {
            membershipId,
            encPubB64: pending.identity_enc_pub_b64,
            sigPubB64: pending.identity_sig_pub_b64,
          },
        ]);
        if (changed.length > 0 || pending.identity_enc_pub_b64 !== encPubB64) {
          throw new Error(
            "This member's keys changed since this device first saw them. Compare safety codes again before approving."
          );
        }
      }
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
      await markPinVerified(space.space_id, membershipId);
      setStatusMsg(
        `Approved member with ${envelopes.length} signed epoch envelope(s). Let them know they can refresh.`
      );
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["invites", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Approval failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleChangeRole(membershipId: string, currentRole: MemberRole, nextRole: MemberRole) {
    if (isOffline || currentRole === nextRole) return;
    if (currentRole === "steward" && nextRole !== "steward") {
      setConfirmAction({
        kind: "demote",
        membershipId,
        nextRole,
        label: aliases[membershipId] ?? `Member ${membershipId.slice(0, 8)}`,
      });
      return;
    }
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      try {
        await api.memberships.updateRole(space.space_id, membershipId, nextRole);
        setStatusMsg(`Updated role to ${nextRole}.`);
      } catch (err) {
        // With two or more stewards, adding another steward needs a second steward's
        // cosign (the server refuses a unilateral promotion).
        if (
          nextRole === "steward" &&
          err instanceof ApiClientError &&
          err.code === "QUORUM_REQUIRED"
        ) {
          const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
            "steward_approval",
            membershipId,
            { reason: "Promote to steward" },
            `promote_steward:${space.membership_id}`
          );
          const res = await api.approvals.cast(space.space_id, {
            action_type: "promote_steward",
            target_id: membershipId,
            new_role: "steward",
            key_epoch: keyEpoch,
            reason_ct_b64: toBase64(ciphertext),
          });
          setStatusMsg(
            res.executed
              ? "Promoted to steward (quorum met)."
              : `Promotion cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm by making the same change.`
          );
          await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
        } else {
          throw err;
        }
      }
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role");
    } finally {
      setBusy(false);
    }
  }

  async function executeDemoteSteward(membershipId: string, nextRole: MemberRole) {
    if (isOffline) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        membershipId,
        { reason: `Demote steward to ${nextRole}` },
        `demote_steward:${space.membership_id}`
      );
      const res = await api.approvals.cast(space.space_id, {
        action_type: "demote_steward",
        target_id: membershipId,
        new_role: nextRole,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setConfirmAction(null);
      setStatusMsg(
        res.executed
          ? `Steward demoted to ${nextRole} (quorum met).`
          : `Demotion cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
      );
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit demotion approval");
    } finally {
      setBusy(false);
    }
  }

  async function handleRotateEpoch(statusPrefix?: string) {
    if (!identity || isOffline) return;
    setError(null);
    setStatusMsg(statusPrefix ?? null);
    setBusy(true);
    try {
      // H-8: never rotate from a cached roster: a member revoked moments ago in another
      // tab must not receive the new key.
      const freshMembers = await api.memberships.list(space.space_id);
      const active = freshMembers.filter((m) => m.status === "active");
      // H-1: every recipient key must match this device's pins.
      const changed = await checkMemberKeys(
        space.space_id,
        active.map((m) => ({
          membershipId: m.id,
          encPubB64: m.identity_enc_pub_b64,
          sigPubB64: m.identity_sig_pub_b64,
        }))
      );
      if (changed.length > 0) {
        throw new Error(
          `Rotation stopped: ${changed.length} member key(s) changed since this device first saw them. Compare safety codes with those members first.`
        );
      }
      const activeRecipients = active.map((m) => ({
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
      setRotationDue(false);
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
      setStatusMsg(
        `${statusPrefix ? `${statusPrefix} ` : ""}Rotated Space Key to epoch ${nextEpoch} for ${activeRecipients.length} active member(s).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Epoch rotation failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleReencryptSpace() {
    if (!spaceInfo || isOffline) return;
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
      setStatusMsg(
        `Re-encrypted space metadata to epoch ${keyEpoch}. Pruned ${res.pruned_envelopes} unused envelope(s).`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Re-encryption failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveSpaceInfo(e: FormEvent) {
    e.preventDefault();
    if (!spaceNameDraft.trim() || isOffline) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent("space", space.space_id, {
        name: spaceNameDraft.trim(),
        description: spaceDescDraft.trim(),
      });
      await api.keys.reencryptSpace(space.space_id, {
        key_epoch: keyEpoch,
        payload_ct_b64: toBase64(ciphertext),
        prune_unused_epochs: false,
      });
      setEditingSpace(false);
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["spaces"] });
      setStatusMsg("Space name and description updated.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update space details");
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(membershipId: string, role: MemberRole, status: MembershipStatus) {
    if (isOffline) return;
    setError(null);
    setStatusMsg(null);
    setBusy(true);
    // M-6: an active member held the current Space Key, so rotate straight after the
    // removal. If that fails, the server-side flag keeps the "Rotate now" prompt up.
    let rotateWithPrefix: string | null = null;
    try {
      if (role === "steward" && status === "active") {
        const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
          "steward_approval",
          membershipId,
          { reason: "Steward removal requested" },
          `remove_steward:${space.membership_id}`
        );
        const res = await api.approvals.cast(space.space_id, {
          action_type: "remove_steward",
          target_id: membershipId,
          key_epoch: keyEpoch,
          reason_ct_b64: toBase64(ciphertext),
        });
        if (res.executed) {
          setRotationDue(true);
          rotateWithPrefix = "Steward removed (quorum met).";
        }
        setStatusMsg(
          res.executed
            ? "Steward removed (quorum met). Rotating the Space Key\u2026"
            : `Removal cosign recorded (${res.approvals_count}/${res.required_count}). A second steward must confirm.`
        );
      } else {
        const res = await api.memberships.revoke(space.space_id, membershipId);
        const orphanNote =
          res.orphaned_paramount_objections > 0
            ? ` Warning: ${res.orphaned_paramount_objections} open paramount objection(s) were held by this member.`
            : "";
        if (status === "active") {
          setRotationDue(true);
          rotateWithPrefix = `Member removed.${orphanNote}`;
        }
        setStatusMsg(
          status === "pending_approval"
            ? "Pending join request rejected."
            : `Member removed.${orphanNote} Rotating the Space Key\u2026`
        );
      }
      setConfirmAction(null);
      await qc.invalidateQueries({ queryKey: ["memberships", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["approvals", space.space_id] });
      await qc.invalidateQueries({ queryKey: ["space", space.space_id] });
    } catch (err) {
      rotateWithPrefix = null;
      setError(err instanceof Error ? err.message : "Failed to remove member");
    } finally {
      setBusy(false);
    }
    if (rotateWithPrefix !== null) await handleRotateEpoch(rotateWithPrefix);
  }

  async function handleExportRecoveryKey() {
    setError(null);
    setBusy(true);
    let rawKey: Uint8Array | null = null;
    try {
      const volatileKeys = await unwrapSpaceEnvelopesForSteward(rawEnvelopes);
      const { raw, formatted } = await generateRecoveryKey();
      rawKey = raw;
      const bundle = await exportSpaceRecoveryBundle(space.space_id, volatileKeys, raw);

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
      rawKey?.fill(0);
      setBusy(false);
    }
  }

  async function executeDeleteSpaceCosign() {
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "steward_approval",
        space.space_id,
        { reason: deleteReason.trim() || "Space deletion requested" },
        `delete_space:${space.membership_id}`
      );
      const res = await api.approvals.cast(space.space_id, {
        action_type: "delete_space",
        target_id: space.space_id,
        key_epoch: keyEpoch,
        reason_ct_b64: toBase64(ciphertext),
      });
      setConfirmAction(null);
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
  const allApprovals = approvalsQuery.data ?? [];
  const deleteApprovals = allApprovals.filter((a) => a.action_type === "delete_space");
  const otherApprovals = allApprovals.filter(
    (a) =>
      a.action_type === "remove_steward" ||
      a.action_type === "demote_steward" ||
      a.action_type === "promote_steward" ||
      a.action_type === "shred_circle"
  );
  const nowMs = Date.now();
  const activeInvites = (invitesQuery.data ?? []).filter(
    (inv) => !inv.claimed_at && !inv.revoked_at && Date.parse(inv.expires_at) > nowMs
  );

  return (
    <div className="space-y-6">
      {isOffline && (
        <Card className="border-syz-amber/60 bg-syz-amber/10 py-4 text-xs text-syz-amberInk">
          Offline read-only mode. Reconnect to manage members, invites, or key rotations.
        </Card>
      )}
      {error && (
        <div
          role="alert"
          className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2.5 text-xs text-syz-magentaInk"
        >
          {error}
        </div>
      )}
      {statusMsg && (
        <div
          role="status"
          aria-live="polite"
          className="rounded-lg border border-syz-emerald/50 bg-syz-emerald/10 px-4 py-2.5 text-xs text-syz-emeraldInk"
        >
          {statusMsg}
        </div>
      )}
      {isSteward && rotationDue && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-syz-amber/60 bg-syz-amber/10 px-4 py-2.5 text-xs text-syz-amberInk"
        >
          <span>
            A member was removed but still holds the current Space Key. Rotate now so they cannot
            read anything written from here on.
          </span>
          <Button variant="secondary" disabled={busy || isOffline} onClick={() => void handleRotateEpoch()}>
            <RefreshCw className="h-4 w-4" />
            Rotate now
          </Button>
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
              disabled={busy || isOffline}
              aria-label="Steward invite label"
              placeholder="Steward label (e.g. Alex from garden)"
              required
            />
            <select
              value={inviteRole}
              onChange={(e) => setInviteRole(e.target.value as MemberRole)}
              disabled={busy || isOffline}
              className="rounded-lg border border-syz-border-strong bg-syz-bg px-3 py-2 text-sm text-syz-text"
              aria-label="Invited role"
            >
              <option value="member">Member</option>
              <option value="coordinator">Coordinator</option>
              <option value="observer">Observer</option>
              <option value="steward">Steward</option>
            </select>
            <Button type="submit" disabled={busy || isOffline}>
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
                  const ok = await copyToClipboard(createdUrl);
                  if (ok) {
                    setCopiedUrl(true);
                    window.setTimeout(() => setCopiedUrl(false), 2000);
                  } else {
                    setError("Clipboard blocked — please select and copy the link manually.");
                  }
                }}
              >
                {copiedUrl ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedUrl ? "Copied" : "Copy"}
              </Button>
            </div>
          )}

          {activeInvites.length > 0 && (
            <div className="space-y-2 border-t border-syz-border pt-3">
              <h3 className="flex items-center gap-1.5 text-xs font-semibold text-syz-muted">
                <Ticket className="h-3.5 w-3.5 text-syz-amber" />
                Active unclaimed invites ({activeInvites.length})
              </h3>
              <div className="space-y-1.5">
                {activeInvites.map((inv) => (
                  <div
                    key={inv.id}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-syz-text">
                        {unclaimedLabels[inv.id] ?? "Decrypting…"}
                      </span>
                      <Badge tone="neutral">{inv.role}</Badge>
                      <span className="text-[11px] text-syz-muted">
                        Expires {new Date(inv.expires_at).toLocaleString()}
                      </span>
                    </div>
                    <Button
                      variant="ghost"
                      className="px-2 py-1 text-[11px] text-syz-magenta"
                      disabled={busy || isOffline}
                      onClick={() => void handleRevokeInvite(inv.id)}
                    >
                      Revoke
                    </Button>
                  </div>
                ))}
              </div>
            </div>
          )}
        </Card>
      )}

      {isSteward && pending.length > 0 && (
        <Card className="space-y-3 border-syz-amber/50">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="flex items-center gap-2 text-sm font-semibold text-syz-amberInk">
              <UserCheck className="h-4 w-4 text-syz-amber" />
              Pending approval ({pending.length})
            </h2>
            <HelpTip content={SYZ_GLOSSARY.historyFromToday} label="About History from today only" />
          </div>
          {pending.map((m) => {
            const label = inviteLabels[m.id] ?? "Labeled invite";
            const onlyToday = Boolean(historyFromTodayById[m.id]);
            return (
              <div
                key={m.id}
                className="flex flex-col gap-3 rounded-lg border border-syz-border bg-syz-bg p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium">{label}</span>
                    <Badge tone="amber">{m.role}</Badge>
                  </div>
                  <p className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] text-syz-muted">
                    <span className="select-all">Safety code: {mutualCodes[m.id] ?? "…"}</span>
                    <HelpTip content={SYZ_GLOSSARY.safetyCode} label="About safety code" />
                  </p>
                  <label className="inline-flex cursor-pointer items-center gap-1.5 text-[11px] text-syz-muted">
                    <input
                      type="checkbox"
                      checked={onlyToday}
                      onChange={(e) =>
                        setHistoryFromTodayById((prev) => ({
                          ...prev,
                          [m.id]: e.target.checked,
                        }))
                      }
                      className="accent-syz-cyan"
                    />
                    History from today only (epoch {keyring.currentEpoch} only)
                  </label>
                </div>
                <div className="flex shrink-0 gap-2">
                  <Button
                    className="px-3 py-1.5 text-xs"
                    disabled={busy || isOffline}
                    onClick={() => handleApprove(m.id, m.identity_enc_pub_b64)}
                  >
                    Approve & wrap keys
                  </Button>
                  <Button
                    variant="ghost"
                    className="px-2 py-1.5 text-xs text-syz-magenta"
                    disabled={busy || isOffline}
                    onClick={() =>
                      setConfirmAction({
                        kind: "revoke",
                        membershipId: m.id,
                        role: m.role,
                        status: m.status,
                        label,
                      })
                    }
                  >
                    Reject
                  </Button>
                </div>
              </div>
            );
          })}
        </Card>
      )}

      {isSteward && otherApprovals.length > 0 && (
        <Card className="space-y-2 border-syz-amber/50 text-xs">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-syz-amberInk">
            <ShieldAlert className="h-4 w-4 text-syz-amber" />
            Pending steward quorum approvals ({otherApprovals.length})
          </h2>
          {otherApprovals.map((a) => (
            <div
              key={a.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-syz-border bg-syz-bg px-3 py-2"
            >
              <div className="flex flex-wrap items-center gap-2">
                <Badge tone="amber">{a.action_type.replace(/_/g, " ")}</Badge>
                <span className="text-syz-text">
                  Target: {aliases[a.target_id] ?? a.target_id.slice(0, 8)}
                </span>
                <span className="text-syz-muted">
                  cosigned by {aliases[a.steward_membership_id] ?? a.steward_membership_id.slice(0, 8)}
                </span>
              </div>
              <span className="text-[11px] text-syz-muted">
                Expires {new Date(a.expires_at).toLocaleString()}
              </span>
            </div>
          ))}
        </Card>
      )}

      <Card className="space-y-3">
        <h2 className="text-sm font-semibold">Active members ({active.length})</h2>
        <div className="divide-y divide-syz-border">
          {active.map((m) => {
            const displayAlias = aliases[m.id] ?? "Pending alias setup";
            const fullCode = mutualCodes[m.id] ?? "";
            const isExpanded = expandedCodeIds.has(m.id);
            return (
              <div key={m.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-medium">
                      {displayAlias}
                      {m.id === space.membership_id ? " (you)" : ""}
                    </span>
                    <Badge tone={m.role === "steward" ? "cyan" : "neutral"}>{m.role}</Badge>
                  </div>
                  <p className="flex flex-wrap items-center gap-1 text-[11px] text-syz-muted">
                    <span>Last active: {m.last_seen_day} · Mutual code:</span>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedCodeIds((prev) => {
                          const next = new Set(prev);
                          if (next.has(m.id)) next.delete(m.id);
                          else next.add(m.id);
                          return next;
                        })
                      }
                      className="break-all font-mono text-left hover:text-syz-cyan"
                      title={isExpanded ? "Collapse mutual safety code" : "Show full mutual safety code"}
                    >
                      {fullCode
                        ? isExpanded
                          ? fullCode
                          : `${fullCode.slice(0, 14)}…`
                        : "…"}
                    </button>
                    {fullCode && isExpanded && (
                      <button
                        type="button"
                        onClick={async () => {
                          const ok = await copyToClipboard(fullCode);
                          if (ok) {
                            setCopiedCodeId(m.id);
                            window.setTimeout(() => setCopiedCodeId(null), 2000);
                          }
                        }}
                        className="inline-flex items-center gap-0.5 text-syz-cyan hover:underline"
                      >
                        {copiedCodeId === m.id ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        {copiedCodeId === m.id ? "Copied" : "Copy"}
                      </button>
                    )}
                    <HelpTip content={SYZ_GLOSSARY.mutualCode} label="About mutual safety code" />
                  </p>
                </div>
                {isSteward && m.id !== space.membership_id && (
                  <div className="flex items-center gap-2">
                    <select
                      value={m.role}
                      disabled={busy || isOffline}
                      aria-label={`Role for ${displayAlias}`}
                      onChange={(e) =>
                        void handleChangeRole(m.id, m.role, e.target.value as MemberRole)
                      }
                      className="rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-xs text-syz-text"
                    >
                      <option value="member">member</option>
                      <option value="coordinator">coordinator</option>
                      <option value="observer">observer</option>
                      <option value="steward">steward</option>
                    </select>
                    <Button
                      variant="ghost"
                      className="px-2.5 py-1 text-xs text-syz-magenta"
                      disabled={busy || isOffline}
                      onClick={() =>
                        setConfirmAction({
                          kind: "revoke",
                          membershipId: m.id,
                          role: m.role,
                          status: m.status,
                          label: displayAlias,
                        })
                      }
                    >
                      <UserMinus className="h-3.5 w-3.5" />
                      Remove
                    </Button>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </Card>

      {isSteward && (
        <Card className="space-y-4 border-syz-border">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold">Encryption keys & stewardship</h2>
            {spaceInfo && !editingSpace && (
              <Button
                variant="ghost"
                className="px-2 py-1 text-xs"
                disabled={busy || isOffline}
                onClick={() => {
                  setSpaceNameDraft(spaceInfo.name);
                  setSpaceDescDraft(spaceInfo.description);
                  setEditingSpace(true);
                }}
              >
                <Pencil className="h-3.5 w-3.5" />
                Rename space
              </Button>
            )}
          </div>

          {editingSpace && (
            <form
              onSubmit={handleSaveSpaceInfo}
              className="space-y-2 rounded-lg border border-syz-border bg-syz-bg p-3"
            >
              <Input
                value={spaceNameDraft}
                onChange={(e) => setSpaceNameDraft(e.target.value)}
                aria-label="Space name"
                placeholder="Space name (encrypted)"
                required
              />
              <Input
                value={spaceDescDraft}
                onChange={(e) => setSpaceDescDraft(e.target.value)}
                aria-label="Space description"
                placeholder="Short description (optional)"
              />
              <div className="flex justify-end gap-2">
                <Button
                  variant="ghost"
                  className="px-2.5 py-1 text-xs"
                  onClick={() => setEditingSpace(false)}
                >
                  Cancel
                </Button>
                <Button type="submit" className="px-3 py-1 text-xs" disabled={busy || isOffline}>
                  Save space details
                </Button>
              </div>
            </form>
          )}

          <p className="text-xs text-syz-muted">
            Current Space Key epoch: <strong>{keyring.currentEpoch}</strong> (epochs held locally:{" "}
            {keyring.listEpochs().join(", ")}). Rotate after removing a member so they cannot
            decrypt future edits.
          </p>
          <div className="flex flex-wrap gap-2">
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy || isOffline} onClick={() => void handleRotateEpoch()}>
                <RefreshCw className="h-4 w-4" />
                Rotate Space Key epoch
              </Button>
              <HelpTip content={SYZ_GLOSSARY.rotateEpoch} label="About rotating Space Key epoch" />
            </div>
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy || isOffline} onClick={handleReencryptSpace}>
                Re-encrypt metadata & prune unused epochs
              </Button>
              <HelpTip content={SYZ_GLOSSARY.pruneEpochs} label="About pruning unused epochs" />
            </div>
            <div className="inline-flex items-center gap-1">
              <Button variant="secondary" disabled={busy} onClick={handleExportRecoveryKey}>
                <Download className="h-4 w-4" />
                Export offline Space Recovery Key
              </Button>
              <HelpTip
                content={SYZ_GLOSSARY.spaceRecoveryKey}
                label="About offline Space Recovery Key"
              />
            </div>
          </div>
          {exportedRecoveryKey && (
            <div className="rounded-lg border border-syz-amber/50 bg-syz-amber/10 p-3 text-xs text-syz-amberInk">
              <p className="font-semibold">
                Store this decryption key separately from the downloaded file:
              </p>
              <p className="mt-1 select-all break-all font-mono">{exportedRecoveryKey}</p>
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
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!deleteReason.trim() || isOffline) return;
                setConfirmAction({ kind: "delete_space" });
              }}
              className="mt-2 flex flex-col gap-2 sm:flex-row"
            >
              <Input
                value={deleteReason}
                onChange={(e) => setDeleteReason(e.target.value)}
                disabled={busy || isOffline}
                aria-label="Reason for deleting space"
                placeholder="Reason for deleting space (encrypted)"
                required
              />
              <Button type="submit" variant="danger" disabled={busy || isOffline}>
                <Trash2 className="h-4 w-4" />
                {space.active_steward_count >= 2 ? "Cosign delete space" : "Delete space"}
              </Button>
            </form>
          </div>
        </Card>
      )}

      <ConfirmDialog
        open={confirmAction !== null}
        onOpenChange={(next) => {
          if (!next) setConfirmAction(null);
        }}
        title={
          confirmAction?.kind === "delete_space"
            ? "Delete this space?"
            : confirmAction?.kind === "demote"
              ? "Demote steward?"
              : confirmAction?.status === "pending_approval"
                ? "Reject join request?"
                : "Remove member?"
        }
        description={
          confirmAction?.kind === "delete_space"
            ? space.active_steward_count >= 2
              ? `Cast your cosign to permanently delete "${spaceInfo?.name ?? "this space"}"? Once a second steward confirms, all data is erased.`
              : `Permanently delete "${spaceInfo?.name ?? "this space"}" and all encrypted goals, methods, and resources? This cannot be undone.`
            : confirmAction?.kind === "demote"
              ? `Submit a quorum approval to demote "${confirmAction.label}" from steward to ${confirmAction.nextRole}?`
              : confirmAction?.status === "pending_approval"
                ? `Reject the pending join request for "${confirmAction.label}"? They will not receive any space keys.`
                : confirmAction?.role === "steward"
                  ? `Submit a steward-removal cosign for "${confirmAction.label}"? Rotate the Space Key epoch after removal.`
                  : `Remove "${confirmAction?.label ?? "this member"}" from the space? Syz rotates the Space Key straight after, so they cannot read anything written from then on.`
        }
        confirmLabel={
          confirmAction?.kind === "delete_space"
            ? space.active_steward_count >= 2
              ? "Cosign deletion"
              : "Delete permanently"
            : confirmAction?.kind === "demote"
              ? "Submit demotion"
              : confirmAction?.status === "pending_approval"
                ? "Reject"
                : "Remove"
        }
        busy={busy}
        onConfirm={() => {
          if (!confirmAction) return;
          if (confirmAction.kind === "revoke") {
            return handleRevoke(
              confirmAction.membershipId,
              confirmAction.role,
              confirmAction.status
            );
          }
          if (confirmAction.kind === "demote") {
            return executeDemoteSteward(confirmAction.membershipId, confirmAction.nextRole);
          }
          return executeDeleteSpaceCosign();
        }}
      />
    </div>
  );
}
