import {
  CIPHER_SUITE_V1,
  computeSafetyCode,
  encryptPayload,
  fromBase64,
  generateScopeKey,
  toBase64,
  wrapScopeKeyEnvelope,
} from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Check,
  Clock,
  Copy,
  Lock,
  LogOut,
  Moon,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sun,
  Ticket,
  WifiOff,
} from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type { DecryptedSpacePayload, SpaceSummaryDto } from "../../api/types.ts";
import { PENDING_INVITE_KEY, parseInviteInput, useVault } from "../../crypto/session.tsx";
import { copyToClipboard } from "../../lib/clipboard.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import type { SyzTheme } from "../../lib/theme.ts";
import { Badge, Button, Card, HelpTip, Input } from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";

export function SpacesHome({
  initialInviteToken,
  onOpenSpace,
  theme,
  onToggleTheme,
}: {
  initialInviteToken?: string | null;
  onOpenSpace: (spaceId: string) => void;
  theme: SyzTheme;
  onToggleTheme: () => void;
}) {
  const {
    identity,
    loadSpaceKeyring,
    cacheSpacesList,
    readCachedSpacesList,
    lockVault,
    signOut,
    pinInviterFingerprint,
  } = useVault();
  const qc = useQueryClient();

  const [spaceName, setSpaceName] = useState("");
  const [spaceDesc, setSpaceDesc] = useState("");
  const [alias, setAlias] = useState("");
  const [inviteInput, setInviteInput] = useState(initialInviteToken ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [names, setNames] = useState<Record<string, DecryptedSpacePayload>>({});
  const [namesReady, setNamesReady] = useState(false);
  const [safetyCodes, setSafetyCodes] = useState<Record<string, string>>({});
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [cachedSpaces, setCachedSpaces] = useState<SpaceSummaryDto[] | null>(null);
  const [isOffline, setIsOffline] = useState(!navigator.onLine);

  useEffect(() => {
    const onOnline = () => setIsOffline(false);
    const onOffline = () => setIsOffline(true);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, []);

  useEffect(() => {
    if (initialInviteToken) setInviteInput(initialInviteToken);
  }, [initialInviteToken]);

  const spacesQuery = useQuery({
    queryKey: ["spaces"],
    queryFn: api.spaces.list,
    enabled: !isOffline,
    refetchInterval: (q) => {
      if (isOffline) return false;
      const hasPending = (q.state.data ?? []).some(
        (s) => s.membership_status === "pending_approval"
      );
      return hasPending ? 30_000 : false;
    },
  });

  useEffect(() => {
    if (spacesQuery.data) {
      setCachedSpaces(spacesQuery.data);
      void cacheSpacesList(spacesQuery.data);
    } else if (isOffline || spacesQuery.isError) {
      let cancelled = false;
      void readCachedSpacesList().then((hit) => {
        if (!cancelled && hit) setCachedSpaces(hit);
      });
      return () => {
        cancelled = true;
      };
    }
  }, [spacesQuery.data, spacesQuery.isError, isOffline, cacheSpacesList, readCachedSpacesList]);

  const effectiveSpaces = useMemo(
    () => spacesQuery.data ?? cachedSpaces ?? [],
    [spacesQuery.data, cachedSpaces]
  );

  useEffect(() => {
    if (!identity) return;
    if (effectiveSpaces.length === 0) {
      setNames({});
      setSafetyCodes({});
      setNamesReady(true);
      return;
    }
    let cancelled = false;
    setNamesReady(false);

    (async () => {
      const nextNames: Record<string, DecryptedSpacePayload> = {};
      const nextCodes: Record<string, string> = {};
      await Promise.allSettled(
        effectiveSpaces.map(async (s) => {
          if (s.membership_status === "pending_approval") {
            nextCodes[s.space_id] = await computeSafetyCode({
              spaceId: s.space_id,
              encPubSpki: identity.encPubSpki,
              sigPubSpki: identity.sigPubSpki,
            });
          } else if (s.membership_status === "active") {
            if (!s.payload_ct_b64 || !s.key_epoch) {
              nextNames[s.space_id] = { name: "(Unnamed space)", description: "" };
              return;
            }
            try {
              const { keyring } = await loadSpaceKeyring(s.space_id, false, {
                membershipId: s.membership_id,
              });
              if (!keyring.hasEpoch(s.key_epoch)) {
                nextNames[s.space_id] = { name: "(Missing epoch key)", description: "" };
                return;
              }
              nextNames[s.space_id] = await keyring.decryptEpoch<DecryptedSpacePayload>(
                "space",
                s.space_id,
                s.key_epoch,
                fromBase64(s.payload_ct_b64)
              );
            } catch {
              nextNames[s.space_id] = { name: "(Unable to decrypt)", description: "" };
            }
          }
        })
      );
      if (!cancelled) {
        setNames(nextNames);
        setSafetyCodes(nextCodes);
        setNamesReady(true);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [effectiveSpaces, identity, loadSpaceKeyring]);

  async function handleCreateSpace(e: FormEvent) {
    e.preventDefault();
    if (!identity || isOffline) return;
    setError(null);
    setBusy(true);
    try {
      const spaceId = crypto.randomUUID();
      const membershipId = crypto.randomUUID();
      const volatileSpaceKey = await generateScopeKey({ extractable: true });

      const payloadCt = await encryptPayload(
        volatileSpaceKey,
        { name: spaceName.trim(), description: spaceDesc.trim() },
        {
          spaceId,
          scopeType: "space",
          scopeId: spaceId,
          entityType: "space",
          entityId: spaceId,
          keyEpoch: 1,
        }
      );
      const aliasCt = await encryptPayload(
        volatileSpaceKey,
        { display_alias: alias.trim() || "Steward" },
        {
          spaceId,
          scopeType: "space",
          scopeId: spaceId,
          entityType: "membership_alias",
          entityId: membershipId,
          keyEpoch: 1,
        }
      );
      const founderEnv = await wrapScopeKeyEnvelope({
        scopeKey: volatileSpaceKey,
        spaceId,
        scopeType: "space",
        scopeId: spaceId,
        keyEpoch: 1,
        recipientMembershipId: membershipId,
        recipientEncPubSpki: identity.encPubSpki,
        wrappedByMembershipId: membershipId,
        stewardSigPriv: identity.sig.privateKey,
      });

      await api.spaces.create({
        space_id: spaceId,
        membership_id: membershipId,
        cipher_suite: CIPHER_SUITE_V1,
        payload_ct_b64: toBase64(payloadCt),
        alias_ct_b64: toBase64(aliasCt),
        founder_envelope: {
          scope_type: founderEnv.scopeType,
          scope_id: founderEnv.scopeId,
          key_epoch: founderEnv.keyEpoch,
          cipher_suite: founderEnv.cipherSuite,
          recipient_membership_id: founderEnv.recipientMembershipId,
          wrapped_key_b64: toBase64(founderEnv.wrappedKey),
          signature_b64: toBase64(founderEnv.signature),
        },
      });

      setSpaceName("");
      setSpaceDesc("");
      setAlias("");
      await qc.invalidateQueries({ queryKey: ["spaces"] });
      onOpenSpace(spaceId);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create space");
    } finally {
      setBusy(false);
    }
  }

  async function handleClaimInvite(e: FormEvent) {
    e.preventDefault();
    if (isOffline) return;
    setError(null);
    setBusy(true);
    try {
      const parsed = parseInviteInput(inviteInput);
      const token = parsed?.token ?? inviteInput.trim().replace(/^#/, "");
      const claimed = await api.invites.claim(token);
      if (parsed?.inviterFingerprint) {
        await pinInviterFingerprint(claimed.space_id, parsed.inviterFingerprint);
      }
      setInviteInput("");
      try {
        window.sessionStorage.removeItem(PENDING_INVITE_KEY);
      } catch {
        // Storage unavailable
      }
      if (window.location.pathname.startsWith("/join")) {
        window.history.replaceState(null, "", "/");
      }
      await qc.invalidateQueries({ queryKey: ["spaces"] });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not claim invite");
    } finally {
      setBusy(false);
    }
  }

  async function copyApprovalPing(spaceId: string) {
    const code = safetyCodes[spaceId];
    if (!code) return;
    const msg = `Hi! I claimed your Syz invite and am waiting for steward approval. My safety code is: ${code}`;
    const ok = await copyToClipboard(msg);
    if (ok) {
      setCopiedId(spaceId);
      window.setTimeout(() => setCopiedId(null), 2500);
    } else {
      setError("Clipboard blocked — please copy the safety code manually.");
    }
  }

  const activeSpaces: SpaceSummaryDto[] = [];
  const pendingSpaces: SpaceSummaryDto[] = [];
  const revokedSpaces: SpaceSummaryDto[] = [];
  for (const s of effectiveSpaces) {
    if (s.membership_status === "active") activeSpaces.push(s);
    else if (s.membership_status === "pending_approval") pendingSpaces.push(s);
    else if (s.membership_status === "revoked") revokedSpaces.push(s);
  }

  return (
    <div className="mx-auto max-w-4xl px-4 py-8">
      <header className="mb-8 flex items-center justify-between">
        <div className="flex items-center gap-3">
          <SyzLogo className="h-9 w-9" />
          <div>
            <h1 className="text-lg font-semibold leading-tight">Syz</h1>
            <p className="text-xs text-syz-muted">Encrypted spaces</p>
          </div>
        </div>
        <div className="flex items-center gap-1">
          <Button variant="ghost" onClick={onToggleTheme} aria-label="Toggle theme">
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </Button>
          <Button variant="ghost" onClick={lockVault} aria-label="Lock vault">
            <Lock className="h-4 w-4" />
            <span className="hidden sm:inline">Lock</span>
          </Button>
          <Button variant="ghost" onClick={signOut} aria-label="Sign out">
            <LogOut className="h-4 w-4" />
            <span className="hidden sm:inline">Sign out</span>
          </Button>
        </div>
      </header>

      {isOffline && (
        <div className="mb-4 flex items-center gap-2 rounded-xl border border-syz-amber/60 bg-syz-amber/10 px-4 py-2.5 text-xs text-syz-amberInk">
          <WifiOff className="h-4 w-4 shrink-0 text-syz-amber" />
          <span>
            <strong>Offline.</strong> Showing previously cached spaces (read-only). Reconnect to
            create or join a space.
          </span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2.5 text-xs text-syz-magentaInk"
        >
          {error}
        </div>
      )}

      {!isOffline && spacesQuery.isLoading && cachedSpaces === null && (
        <Card className="mb-6 py-8 text-center text-xs text-syz-muted">
          Loading your encrypted spaces…
        </Card>
      )}

      {!isOffline && spacesQuery.isError && cachedSpaces === null && (
        <Card className="mb-6 flex items-center justify-between gap-2 border-syz-magenta/60 text-xs text-syz-magentaInk">
          <span role="alert">
            {spacesQuery.error instanceof Error
              ? spacesQuery.error.message
              : "Could not load your spaces."}
          </span>
          <Button
            variant="secondary"
            className="px-2.5 py-1 text-xs"
            onClick={() => void spacesQuery.refetch()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </Card>
      )}

      {pendingSpaces.length > 0 && (
        <section className="mb-8 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-syz-amber">
              Waiting for steward approval
            </h2>
            {!isOffline && (
              <Button
                variant="ghost"
                className="px-2 py-1 text-xs"
                onClick={() => void spacesQuery.refetch()}
              >
                <RefreshCw
                  className={`h-3.5 w-3.5 ${spacesQuery.isFetching ? "animate-spin" : ""}`}
                />
                Refresh
              </Button>
            )}
          </div>
          {pendingSpaces.map((s) => (
            <Card key={s.space_id} className="border-syz-amber/50">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Clock className="h-4 w-4 text-syz-amber" />
                    <span className="text-sm font-medium">Pending invite request</span>
                    <Badge tone="amber">{s.role}</Badge>
                  </div>
                  <p className="text-xs text-syz-muted">
                    Send your safety code to a steward over a separate channel so they can wrap your
                    Space Key. This page checks automatically every 30 seconds — once approved, open
                    the space to pick your alias.
                  </p>
                  <p className="flex items-center gap-1.5 font-mono text-xs tracking-wider text-syz-amberInk">
                    <span className="select-all">
                      {safetyCodes[s.space_id] ?? "Computing safety code..."}
                    </span>
                    <HelpTip content={SYZ_GLOSSARY.safetyCode} label="About safety code" />
                  </p>
                </div>
                <Button variant="secondary" onClick={() => copyApprovalPing(s.space_id)}>
                  {copiedId === s.space_id ? (
                    <Check className="h-4 w-4 text-syz-emerald" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                  {copiedId === s.space_id ? "Copied" : "Copy message to steward"}
                </Button>
              </div>
            </Card>
          ))}
        </section>
      )}

      {activeSpaces.length > 0 && (
        <section className="mb-8 space-y-3">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-syz-muted">
            Your spaces
          </h2>
          <div className="grid gap-3 sm:grid-cols-2">
            {activeSpaces.map((s) => {
              const info = names[s.space_id];
              return (
                <button
                  key={s.space_id}
                  type="button"
                  onClick={() => onOpenSpace(s.space_id)}
                  className="rounded-xl border border-syz-border bg-syz-surface p-4 text-left transition hover:border-syz-cyan"
                >
                  <div className="flex items-start justify-between gap-2">
                    <h3 className="font-semibold text-syz-text">
                      {info?.name ?? (namesReady ? "(Unable to decrypt)" : "Decrypting…")}
                    </h3>
                    <Badge tone="cyan">{s.role}</Badge>
                  </div>
                  {info?.description && (
                    <p className="mt-1 line-clamp-2 text-xs text-syz-muted">{info.description}</p>
                  )}
                  <div className="mt-3 flex flex-wrap gap-2 text-[11px] text-syz-muted">
                    <span>Epoch {s.current_key_epoch ?? 1}</span>
                    {s.pending_approval_count > 0 && (
                      <Badge tone="amber">{s.pending_approval_count} pending approval</Badge>
                    )}
                    {s.active_steward_count === 1 && s.role === "steward" && (
                      <Badge tone="magenta">Sole steward</Badge>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        </section>
      )}

      {revokedSpaces.length > 0 && (
        <section className="mb-8 space-y-2">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-syz-muted">
            Ended memberships ({revokedSpaces.length})
          </h2>
          <Card className="flex items-start gap-2 border-syz-border text-xs text-syz-muted">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-syz-muted" />
            <span>
              Your membership in {revokedSpaces.length} space(s) was revoked or declined. Ask a
              steward for a new one-time invite if you need to rejoin.
            </span>
          </Card>
        </section>
      )}

      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Plus className="h-4 w-4 text-syz-cyan" />
            Create a new space
            <HelpTip content={SYZ_GLOSSARY.createSpace} label="About encrypted spaces" />
          </h2>
          <form onSubmit={handleCreateSpace} className="space-y-3">
            <Input
              value={spaceName}
              onChange={(e) => setSpaceName(e.target.value)}
              disabled={busy || isOffline}
              aria-label="Space name"
              placeholder="Space name (encrypted)"
              required
            />
            <Input
              value={spaceDesc}
              onChange={(e) => setSpaceDesc(e.target.value)}
              disabled={busy || isOffline}
              aria-label="Space description"
              placeholder="Short description (optional, encrypted)"
            />
            <Input
              value={alias}
              onChange={(e) => setAlias(e.target.value)}
              disabled={busy || isOffline}
              aria-label="Your pseudonymous alias"
              placeholder="Your pseudonymous alias in this space"
              required
            />
            <Button type="submit" className="w-full" disabled={busy || isOffline}>
              Create encrypted space
            </Button>
          </form>
        </Card>

        <Card>
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold">
            <Ticket className="h-4 w-4 text-syz-amber" />
            Join with an invite link
            <HelpTip content={SYZ_GLOSSARY.joinInvite} label="About joining with an invite" />
          </h2>
          <form onSubmit={handleClaimInvite} className="space-y-3">
            <p className="text-xs text-syz-muted">
              Paste the one-time invite link or token from a steward. No alias is sent until a
              steward approves you and wraps the Space Key.
            </p>
            <Input
              value={inviteInput}
              onChange={(e) => setInviteInput(e.target.value)}
              disabled={busy || isOffline}
              aria-label="Invite link or token"
              placeholder="https://.../join/... or token"
              required
            />
            <Button type="submit" variant="secondary" className="w-full" disabled={busy || isOffline}>
              Claim invite
            </Button>
          </form>
        </Card>
      </div>
    </div>
  );
}
