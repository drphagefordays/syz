import {
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import {
  CIPHER_SUITE_V1,
  IndexedDbKeyCache,
  ScopeKeyring,
  SyzCryptoError,
  assertPassphraseStrength,
  exportIdentityBackup,
  fromBase64,
  fromBase64Url,
  generateIdentityKeyPair,
  generateRecoveryKey,
  importIdentityBackup,
  parseRecoveryKey,
  toArrayBuffer,
  toBase64,
  toBase64Url,
  unwrapScopeKeyEnvelope,
  utf8Decode,
  utf8Encode,
  type IdentityKeyPair,
} from "@syz/crypto";
import { useQueryClient } from "@tanstack/react-query";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api, ApiClientError } from "../api/client.ts";
import type { AuthMeDto, KeyEnvelopeDto, SpaceSummaryDto } from "../api/types.ts";
import { clearAllOnboardingState } from "../lib/onboarding.ts";

const AUTH_CACHE_SPACE = "__auth__";
const SPACES_CACHE_SPACE = "__spaces__";
const TRUST_CACHE_PREFIX = "__trust__";
const LAST_VISIT_PREFIX = "syz-last-visit-";
export const PENDING_INVITE_KEY = "syz-pending-invite";
const VAULT_CHANNEL = "syz-vault";

const IDLE_LOCK_MS = 15 * 60 * 1000; // 15 minutes
const IDLE_CHECK_MS = 30 * 1000;

/** Security events surfaced to the user (C-1, H-1, H-2). */
export interface KeyWarning {
  id: string;
  spaceId: string;
  kind: "signer_key_changed" | "member_key_changed" | "epoch_rollback" | "envelope_rejected";
  membershipId?: string;
  message: string;
}

/**
 * Trust-on-first-use pins for member public keys plus the highest key epoch seen
 * per scope. Public data only (no secrets); wiped on sign-out with the rest of the cache.
 */
interface PinRecord {
  enc?: string;
  sig?: string;
  firstSeenAt: number;
  verified?: boolean;
}
interface TrustState {
  pins: Record<string, PinRecord>;
  hwm: Record<string, number>;
  /** C-1 step 1: SHA-256 base64url fingerprint of the inviter's signing key from `/join/#<token>.<fp>`. */
  inviterFingerprint?: string;
}

const INVITE_TOKEN_RE = /^[A-Za-z0-9_-]{16,128}$/;
const INVITER_FP_RE = /^[A-Za-z0-9_-]{43}$/;

/** SHA-256 base64url fingerprint of an SPKI public key (43 URL-safe chars, no padding). */
// eslint-disable-next-line react-refresh/only-export-components
export async function computeKeyFingerprint(spki: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(spki));
  return toBase64Url(new Uint8Array(digest));
}

/**
 * Parses an invite URL or token string: `/join/#<token>.<fp>`, `/join/#<token>`,
 * legacy `/join/<token>`, `<token>.<fp>`, or bare `<token>`.
 */
// eslint-disable-next-line react-refresh/only-export-components
export function parseInviteInput(
  raw: string
): { token: string; inviterFingerprint: string | null } | null {
  const trimmed = raw.trim();
  const match = trimmed.match(/\/join\/?#?([^/?#\s]+)/);
  const body = (match?.[1] ?? trimmed.replace(/^#/, "")).trim();
  const [tokenPart, fpPart, extra] = body.split(".");
  if (extra !== undefined || !tokenPart || !INVITE_TOKEN_RE.test(tokenPart)) {
    return null;
  }
  const inviterFingerprint = fpPart && INVITER_FP_RE.test(fpPart) ? fpPart : null;
  return { token: tokenPart, inviterFingerprint };
}

export interface MemberKeyInput {
  membershipId: string;
  encPubB64: string;
  sigPubB64: string;
}

/** Drops per-user browser state that would reveal activity to the next person on the device (M-8). */
function wipeLocalTraces(opts?: { keepPendingInvite?: boolean }): void {
  try {
    const doomed: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const k = window.localStorage.key(i);
      if (k?.startsWith(LAST_VISIT_PREFIX)) doomed.push(k);
    }
    for (const k of doomed) window.localStorage.removeItem(k);
    if (!opts?.keepPendingInvite) window.sessionStorage.removeItem(PENDING_INVITE_KEY);
  } catch {
    // Storage unavailable (private mode); nothing to wipe
  }
}

/** Removes tokens from the address bar and history entry (invite fragments, query strings). */
function scrubUrlSecrets(): void {
  try {
    const { pathname, search, hash } = window.location;
    const cleanPath = pathname.startsWith("/join") ? "/" : pathname;
    if (search || hash || cleanPath !== pathname) {
      window.history.replaceState(null, "", cleanPath);
    }
  } catch {
    // Non-browser runtime
  }
}

/**
 * Domain-separated 32-byte PRF salt. Because each Passkey's authenticator-held
 * `credRandom` is already unique per credential, a constant salt lets
 * discoverable (email-free) login evaluate PRF in the same ceremony.
 */
async function derivePrfSalt(): Promise<ArrayBuffer> {
  const input = utf8Encode("syz-prf-salt-v1|vault");
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(input));
  return digest;
}

function extractPrfFirst(ext: unknown): Uint8Array | null {
  if (!ext || typeof ext !== "object") return null;
  const prf = (ext as { prf?: { results?: { first?: unknown } } }).prf;
  const first = prf?.results?.first;
  if (!first) return null;
  let out: Uint8Array | null = null;
  if (first instanceof Uint8Array) out = new Uint8Array(first);
  else if (first instanceof ArrayBuffer) out = new Uint8Array(first.slice(0));
  else if (typeof first === "string") out = fromBase64Url(first);
  // PRF outputs are HMAC-SHA-256 (32 bytes); anything shorter cannot be a real result.
  if (out && out.byteLength < 32) {
    out.fill(0);
    return null;
  }
  return out;
}

/**
 * Removes `prf` outputs from `clientExtensionResults` before sending to the
 * server so PRF secret material (or raw ArrayBuffers) never leave the browser.
 */
function stripPrfFromCredential<T extends { clientExtensionResults?: Record<string, unknown> }>(
  credential: T
): T {
  const ext = credential.clientExtensionResults;
  if (!ext || !("prf" in ext)) return credential;
  const rest: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(ext)) {
    if (k !== "prf") rest[k] = v;
  }
  return { ...credential, clientExtensionResults: rest };
}

export interface VaultContextValue {
  status: "loading" | "signed_out" | "locked" | "unlocked";
  me: AuthMeDto | null;
  identity: IdentityKeyPair | null;
  pendingRecoveryKey: string | null;
  serverReachable: boolean;
  keyWarnings: KeyWarning[];
  dismissKeyWarning: (id: string) => void;
  /**
   * Compares member keys from the server with this device's pins. Unseen members are
   * pinned (TOFU); returns the membership ids whose keys CHANGED (callers must not wrap
   * keys for them).
   */
  checkMemberKeys: (spaceId: string, members: readonly MemberKeyInput[]) => Promise<string[]>;
  /** C-1 step 1: pins the inviter's signing-key fingerprint extracted from `/join/#<token>.<fp>`. */
  pinInviterFingerprint: (spaceId: string, fingerprint: string) => Promise<void>;
  /** Marks a member's pinned key as out-of-band verified (e.g. after safety-code comparison). */
  markPinVerified: (spaceId: string, membershipId: string) => Promise<void>;
  acknowledgeRecoveryKey: () => void;
  registerPasskey: (optionalPassphrase?: string) => Promise<void>;
  loginPasskey: () => Promise<void>;
  unlockWithRecoveryKey: (formattedKey: string) => Promise<void>;
  unlockWithPassphrase: (passphrase: string) => Promise<void>;
  lockVault: () => void;
  signOut: () => Promise<void>;
  loadSpaceKeyring: (
    spaceId: string,
    forceRefresh?: boolean,
    opts?: { membershipId?: string }
  ) => Promise<{
    keyring: ScopeKeyring;
    circleKeyrings: Map<string, ScopeKeyring>;
    rawEnvelopes: KeyEnvelopeDto[];
  }>;
  cacheSpaceSnapshot: (spaceId: string, ciphertext: Uint8Array, keyEpoch: number) => Promise<void>;
  readCachedSpaceSnapshot: (spaceId: string) => Promise<{ ciphertext: Uint8Array; keyEpoch: number } | null>;
  cacheSpaceSummary: (summary: SpaceSummaryDto) => Promise<void>;
  readCachedSpaceSummary: (spaceId: string) => Promise<SpaceSummaryDto | null>;
  cacheSpacesList: (spaces: SpaceSummaryDto[]) => Promise<void>;
  readCachedSpacesList: () => Promise<SpaceSummaryDto[] | null>;
  wipeSpaceCache: (spaceId: string) => Promise<void>;
  /** Volatile in-memory steward unwrap; caller MUST discard returned keys after use. */
  unwrapSpaceEnvelopesForSteward: (
    rawEnvelopes: readonly KeyEnvelopeDto[],
    epochs?: readonly number[]
  ) => Promise<{ keyEpoch: number; scopeType: "space" | "circle"; scopeId: string; key: CryptoKey }[]>;
}

const VaultContext = createContext<VaultContextValue | null>(null);

export function VaultProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<VaultContextValue["status"]>("loading");
  const [me, setMe] = useState<AuthMeDto | null>(null);
  const [identity, setIdentity] = useState<IdentityKeyPair | null>(null);
  const [pendingRecoveryKey, setPendingRecoveryKey] = useState<string | null>(null);
  const [serverReachable, setServerReachable] = useState(true);
  const [keyWarnings, setKeyWarnings] = useState<KeyWarning[]>([]);
  const queryClient = useQueryClient();
  const trustChainRef = useRef<Map<string, Promise<unknown>>>(new Map());
  const channelRef = useRef<BroadcastChannel | null>(null);

  const keyringsRef = useRef<Map<string, ScopeKeyring>>(new Map());
  const circleKeyringsRef = useRef<Map<string, Map<string, ScopeKeyring>>>(new Map());
  const rawEnvelopesRef = useRef<Map<string, KeyEnvelopeDto[]>>(new Map());
  const cacheRef = useRef<IndexedDbKeyCache | null>(null);

  const getCache = useCallback((): IndexedDbKeyCache => {
    if (!cacheRef.current) {
      cacheRef.current = new IndexedDbKeyCache();
    }
    return cacheRef.current;
  }, []);

  const cacheAuthMe = useCallback(
    async (user: AuthMeDto) => {
      try {
        await getCache().putCiphertext({
          key: `${AUTH_CACHE_SPACE}:me`,
          spaceId: AUTH_CACHE_SPACE,
          entityType: "auth_me",
          entityId: "me",
          keyEpoch: 0,
          ciphertext: utf8Encode(JSON.stringify(user)),
          updatedAt: Date.now(),
        });
      } catch {
        // Ignore IndexedDB quota/availability issues
      }
    },
    [getCache]
  );

  const clearVolatileKeys = useCallback(() => {
    for (const ring of keyringsRef.current.values()) {
      ring.clear();
    }
    for (const cMap of circleKeyringsRef.current.values()) {
      for (const ring of cMap.values()) ring.clear();
    }
    keyringsRef.current.clear();
    circleKeyringsRef.current.clear();
    rawEnvelopesRef.current.clear();
    setIdentity(null);
    // H-9: decrypted titles/descriptions live in the query cache; drop them with the keys.
    queryClient.clear();
  }, [queryClient]);

  const broadcast = useCallback((type: "lock" | "signout") => {
    try {
      channelRef.current?.postMessage({ type });
    } catch {
      // Channel closed
    }
  }, []);

  const lockLocal = useCallback(() => {
    clearVolatileKeys();
    setPendingRecoveryKey(null);
    scrubUrlSecrets();
    setStatus((prev) => (prev === "signed_out" ? "signed_out" : "locked"));
  }, [clearVolatileKeys]);

  const lockVault = useCallback(() => {
    lockLocal();
    broadcast("lock");
  }, [lockLocal, broadcast]);

  const wipeLocal = useCallback(async () => {
    clearVolatileKeys();
    clearAllOnboardingState();
    wipeLocalTraces();
    scrubUrlSecrets();
    setMe(null);
    setPendingRecoveryKey(null);
    setKeyWarnings([]);
    setStatus("signed_out");
    try {
      await getCache().wipeAll();
    } catch {
      // Ignore IndexedDB error
    }
  }, [clearVolatileKeys, getCache]);

  const signOut = useCallback(async () => {
    // L-4: drop keys and local state first; the network call may hang or fail.
    const done = wipeLocal();
    broadcast("signout");
    try {
      await api.auth.logout();
    } catch {
      // Proceed with local wipe even if offline
    }
    await done;
  }, [wipeLocal, broadcast]);

  // M-8: lock / sign out every tab of this origin together.
  useEffect(() => {
    if (typeof BroadcastChannel === "undefined") return;
    const channel = new BroadcastChannel(VAULT_CHANNEL);
    channelRef.current = channel;
    channel.onmessage = (ev: MessageEvent<{ type?: string }>) => {
      if (ev.data?.type === "lock") lockLocal();
      if (ev.data?.type === "signout") void wipeLocal();
    };
    return () => {
      channel.close();
      channelRef.current = null;
    };
  }, [lockLocal, wipeLocal]);

  const addWarnings = useCallback((items: KeyWarning[]) => {
    if (items.length === 0) return;
    setKeyWarnings((prev) => {
      const byId = new Map(prev.map((w) => [w.id, w]));
      for (const w of items) byId.set(w.id, w);
      return Array.from(byId.values());
    });
  }, []);

  const dismissKeyWarning = useCallback((id: string) => {
    setKeyWarnings((prev) => prev.filter((w) => w.id !== id));
  }, []);

  /** Serialized read-modify-write of one space's trust state. */
  const withTrust = useCallback(
    <T,>(userId: string, spaceId: string, fn: (t: TrustState) => T | Promise<T>): Promise<T> => {
      const lockKey = `${userId}:${spaceId}`;
      const prev = trustChainRef.current.get(lockKey) ?? Promise.resolve();
      const run = prev
        .catch(() => undefined)
        .then(async () => {
          const bucket = `${TRUST_CACHE_PREFIX}:${userId}`;
          const recordKey = `${bucket}:${spaceId}`;
          let state: TrustState = { pins: {}, hwm: {} };
          try {
            const rows = await getCache().getCiphertextsBySpace(bucket);
            const hit = rows.find((r) => r.key === recordKey);
            if (hit) {
              const parsed = JSON.parse(utf8Decode(hit.ciphertext)) as Partial<TrustState>;
              state = { pins: parsed.pins ?? {}, hwm: parsed.hwm ?? {} };
              // C-1 step 1: the pending invite anchor must survive the round trip, or the
              // check in verifyEnvelopeTrust never runs.
              if (
                typeof parsed.inviterFingerprint === "string" &&
                INVITER_FP_RE.test(parsed.inviterFingerprint)
              ) {
                state.inviterFingerprint = parsed.inviterFingerprint;
              }
            }
          } catch {
            // Fresh state if the cache is unavailable/corrupt
          }
          const before = JSON.stringify(state);
          const result = await fn(state);
          const after = JSON.stringify(state);
          if (after !== before) {
            try {
              await getCache().putCiphertext({
                key: recordKey,
                spaceId: bucket,
                entityType: "trust_pins",
                entityId: spaceId,
                keyEpoch: 0,
                ciphertext: utf8Encode(after),
                updatedAt: Date.now(),
              });
            } catch {
              // Pins stay in memory for this call only
            }
          }
          return result;
        });
      trustChainRef.current.set(lockKey, run);
      return run;
    },
    [getCache]
  );

  const checkMemberKeys = useCallback(
    async (spaceId: string, members: readonly MemberKeyInput[]): Promise<string[]> => {
      if (!me) throw new Error("Not signed in");
      const changed: string[] = [];
      await withTrust(me.user_id, spaceId, (t) => {
        for (const m of members) {
          const pin = t.pins[m.membershipId];
          if (!pin) {
            t.pins[m.membershipId] = { enc: m.encPubB64, sig: m.sigPubB64, firstSeenAt: Date.now() };
            continue;
          }
          const encChanged = pin.enc !== undefined && pin.enc !== m.encPubB64;
          const sigChanged = pin.sig !== undefined && pin.sig !== m.sigPubB64;
          if (encChanged || sigChanged) {
            changed.push(m.membershipId);
            continue;
          }
          pin.enc ??= m.encPubB64;
          pin.sig ??= m.sigPubB64;
        }
      });
      addWarnings(
        changed.map((membershipId) => ({
          id: `member_key_changed:${spaceId}:${membershipId}`,
          spaceId,
          kind: "member_key_changed" as const,
          membershipId,
          message: `The server now reports different encryption keys for member ${membershipId.slice(0, 8)} than this device saw before. Syz will not wrap keys for them until you compare safety codes in person.`,
        }))
      );
      return changed;
    },
    [me, withTrust, addWarnings]
  );

  // Initial session check on mount (falls back to cached AuthMeDto when offline)
  useEffect(() => {
    let active = true;
    api.auth
      .me()
      .then((user) => {
        if (!active) return;
        setServerReachable(true);
        setMe(user);
        setStatus("locked");
        void cacheAuthMe(user);
      })
      .catch(async (err: unknown) => {
        if (!active) return;
        if (err instanceof ApiClientError && err.status === 401) {
          setServerReachable(true);
          // M-7: an expired/foreign session must not leave the previous user's cached
          // ciphertext (snapshots, envelopes, pins) for whoever signs in next.
          // Keep a just-opened invite link: the visitor is about to sign in to claim it.
          wipeLocalTraces({ keepPendingInvite: true });
          try {
            await getCache().wipeAll();
          } catch {
            // Ignore
          }
          if (!active) return;
          setMe(null);
          setStatus("signed_out");
          return;
        }
        setServerReachable(false);
        try {
          const rows = await getCache().getCiphertextsBySpace(AUTH_CACHE_SPACE);
          const hit = rows.find((r) => r.key === `${AUTH_CACHE_SPACE}:me`);
          if (hit && active) {
            const cached = JSON.parse(utf8Decode(hit.ciphertext)) as AuthMeDto;
            if (cached?.user_id && cached?.key_backup_recovery_b64) {
              setMe(cached);
              setStatus("locked");
              return;
            }
          }
        } catch {
          // Ignore cache corruption
        }
        if (!active) return;
        setMe(null);
        setStatus("signed_out");
      });
    return () => {
      active = false;
    };
  }, [cacheAuthMe, getCache]);

  // Auto-lock after 15 minutes of inactivity. Uses wall-clock time so a laptop that
  // slept (timers paused) still locks on wake, and re-checks when the tab is shown (M-8).
  useEffect(() => {
    if (status !== "unlocked") return;
    let lastActivity = Date.now();
    const check = () => {
      if (Date.now() - lastActivity >= IDLE_LOCK_MS) lockVault();
    };
    const touch = () => {
      check();
      lastActivity = Date.now();
    };
    const interval = window.setInterval(check, IDLE_CHECK_MS);
    const onVisibility = () => {
      if (document.visibilityState === "visible") check();
    };
    const events: (keyof WindowEventMap)[] = ["pointerdown", "keydown", "scroll", "touchstart"];
    for (const ev of events) window.addEventListener(ev, touch, { passive: true });
    window.addEventListener("focus", check);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(interval);
      for (const ev of events) window.removeEventListener(ev, touch);
      window.removeEventListener("focus", check);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [status, lockVault]);

  const registerPasskey = useCallback(async (optionalPassphrase?: string) => {
    // H-7: never silently drop a too-short passphrase; refuse before the ceremony.
    if (optionalPassphrase) assertPassphraseStrength(optionalPassphrase);
    const start = await api.auth.registerStart();
    const userId = start.user_id;
    const prfSalt = await derivePrfSalt();

    const regOpts = {
      ...start.options.publicKey,
      extensions: {
        ...(start.options.publicKey.extensions ?? {}),
        prf: { eval: { first: prfSalt } },
      },
    };

    const credential = await startRegistration({
      optionsJSON: regOpts as typeof start.options.publicKey,
    });
    let prfBytes = extractPrfFirst(credential.clientExtensionResults);
    const prfEnabled = Boolean(
      (credential.clientExtensionResults as { prf?: { enabled?: boolean } } | undefined)?.prf
        ?.enabled || prfBytes
    );
    const sanitizedCredential = stripPrfFromCredential(
      credential as unknown as { clientExtensionResults?: Record<string, unknown> }
    );

    // Generate extractable identity solely to wrap into encrypted backups, then drop it.
    const extractableId = await generateIdentityKeyPair({ extractable: true });
    const recovery = await generateRecoveryKey();
    const bind = { userId };

    try {
      let prfBackup: Uint8Array | null = null;
      try {
        prfBackup = prfBytes ? await exportIdentityBackup(extractableId, prfBytes, "prf", bind) : null;
      } finally {
        prfBytes?.fill(0);
        prfBytes = null;
      }

      const recoveryBackup = await exportIdentityBackup(extractableId, recovery.raw, "recovery", bind);
      const passphraseBackup = optionalPassphrase
        ? await exportIdentityBackup(extractableId, optionalPassphrase, "passphrase", bind)
        : null;

      // Immediately re-import as non-extractable for this session (also proves the blob opens).
      const nonExtractableId = await importIdentityBackup(recoveryBackup, recovery.raw, "recovery", {
        userId,
        expectedEncPubSpki: extractableId.encPubSpki,
        expectedSigPubSpki: extractableId.sigPubSpki,
      });

      let user = await api.auth.registerFinish({
        challenge_id: start.challenge_id,
        credential: sanitizedCredential,
        prf_supported: prfEnabled,
        cipher_suite: CIPHER_SUITE_V1,
        identity_enc_pub_b64: toBase64(nonExtractableId.encPubSpki),
        identity_sig_pub_b64: toBase64(nonExtractableId.sigPubSpki),
        key_backup_prf_b64: prfBackup ? toBase64(prfBackup) : null,
        key_backup_recovery_b64: toBase64(recoveryBackup),
        key_backup_passphrase_b64: passphraseBackup ? toBase64(passphraseBackup) : null,
      });

      // M-3: many authenticators report `prf.enabled` at create() but only return PRF
      // output from get(). Run one assertion now, while the extractable identity still
      // exists, so the account gets a PRF backup instead of a dead "PRF enabled" flag.
      if (prfEnabled && !prfBackup) {
        try {
          const loginStart = await api.auth.loginStart();
          const assertion = await startAuthentication({
            optionsJSON: {
              ...loginStart.options.publicKey,
              allowCredentials: [{ id: credential.id, type: "public-key" }],
              extensions: {
                ...(loginStart.options.publicKey.extensions ?? {}),
                prf: { eval: { first: prfSalt } },
              },
            } as typeof loginStart.options.publicKey,
          });
          const lateFirst = extractPrfFirst(assertion.clientExtensionResults);
          user = await api.auth.loginFinish({
            challenge_id: loginStart.challenge_id,
            credential: stripPrfFromCredential(
              assertion as unknown as { clientExtensionResults?: Record<string, unknown> }
            ),
          });
          if (lateFirst) {
            try {
              const lateBackup = await exportIdentityBackup(extractableId, lateFirst, "prf", bind);
              await api.auth.updateBackups({ key_backup_prf_b64: toBase64(lateBackup) });
              user = { ...user, key_backup_prf_b64: toBase64(lateBackup) };
            } finally {
              lateFirst.fill(0);
            }
          }
        } catch (err) {
          // Non-fatal: the recovery key (and optional passphrase) still unlock the vault.
          console.warn("PRF follow-up ceremony failed; continuing without a PRF backup", err);
        }
      }

      setMe(user);
      setIdentity(nonExtractableId);
      setPendingRecoveryKey(recovery.formatted);
      setServerReachable(true);
      setStatus("unlocked");
      void cacheAuthMe(user);
    } finally {
      recovery.raw.fill(0);
    }
  }, [cacheAuthMe]);

  /** H-6: every restore is bound to the account id and must yield the registered public keys. */
  const restoreIdentity = useCallback(
    (user: AuthMeDto, blobB64: string, secret: Uint8Array | string, context: "prf" | "recovery" | "passphrase") =>
      importIdentityBackup(fromBase64(blobB64), secret, context, {
        userId: user.user_id,
        expectedEncPubSpki: fromBase64(user.identity_enc_pub_b64),
        expectedSigPubSpki: fromBase64(user.identity_sig_pub_b64),
      }),
    []
  );

  const loginPasskey = useCallback(async () => {
    const start = await api.auth.loginStart();
    const prfSalt = await derivePrfSalt();
    const authOpts = {
      ...start.options.publicKey,
      extensions: {
        ...(start.options.publicKey.extensions ?? {}),
        prf: { eval: { first: prfSalt } },
      },
    };
    const credential = await startAuthentication({
      optionsJSON: authOpts as typeof start.options.publicKey,
    });
    const prfBytes = extractPrfFirst(credential.clientExtensionResults);
    const sanitizedCredential = stripPrfFromCredential(
      credential as unknown as { clientExtensionResults?: Record<string, unknown> }
    );
    try {
      const user = await api.auth.loginFinish({
        challenge_id: start.challenge_id,
        credential: sanitizedCredential,
      });
      setMe(user);
      setServerReachable(true);
      void cacheAuthMe(user);

      if (prfBytes && user.key_backup_prf_b64) {
        try {
          const restored = await restoreIdentity(user, user.key_backup_prf_b64, prfBytes, "prf");
          setIdentity(restored);
          setStatus("unlocked");
          return;
        } catch (err) {
          if (err instanceof SyzCryptoError && err.code === "KEY_MISMATCH") throw err;
          // Fall through to manual passphrase/recovery unlock if PRF backup fails to unwrap
        }
      }
      setStatus("locked");
    } finally {
      prfBytes?.fill(0);
    }
  }, [cacheAuthMe, restoreIdentity]);

  const unlockWithRecoveryKey = useCallback(
    async (formattedKey: string) => {
      if (!me) throw new Error("No active session to unlock");
      const raw = await parseRecoveryKey(formattedKey);
      try {
        const restored = await restoreIdentity(me, me.key_backup_recovery_b64, raw, "recovery");
        setIdentity(restored);
        setStatus("unlocked");
      } finally {
        raw.fill(0);
      }
    },
    [me, restoreIdentity]
  );

  const unlockWithPassphrase = useCallback(
    async (passphrase: string) => {
      if (!me?.key_backup_passphrase_b64) {
        throw new Error("No passphrase backup is configured for this account");
      }
      const restored = await restoreIdentity(me, me.key_backup_passphrase_b64, passphrase, "passphrase");
      setIdentity(restored);
      setStatus("unlocked");
    },
    [me, restoreIdentity]
  );

  /**
   * C-1 / H-1 / H-2: decides which signing key an envelope must verify against and
   * whether it is bound to this space and recipient. Returns null (reject) on any doubt.
   */
  const verifyEnvelopeTrust = useCallback(
    (
      env: KeyEnvelopeDto,
      spaceId: string,
      recipientId: string,
      trust: TrustState,
      selfSigPubB64: string,
      signerFingerprint: string,
      reject: (reason: string, warning?: Omit<KeyWarning, "spaceId">) => void,
      warn?: (warning: Omit<KeyWarning, "spaceId">) => void
    ): Uint8Array | null => {
      if (env.space_id !== spaceId) {
        reject("envelope belongs to another space");
        return null;
      }
      if (env.cipher_suite !== CIPHER_SUITE_V1) {
        reject(`unsupported cipher suite ${env.cipher_suite}`);
        return null;
      }
      if (env.recipient_membership_id !== recipientId) {
        reject("envelope is addressed to another membership");
        return null;
      }
      if (env.wrapped_by_membership_id === env.recipient_membership_id) {
        // Self-wrapped (space/circle founder, own rotation): must carry OUR signature.
        if (env.wrapped_by_sig_pub_b64 !== selfSigPubB64) {
          reject("self-wrapped envelope not signed by this account's key", {
            id: `signer_key_changed:${spaceId}:${env.wrapped_by_membership_id}`,
            kind: "signer_key_changed",
            membershipId: env.wrapped_by_membership_id,
            message:
              "A key envelope claims to be wrapped by you but carries a different signing key. It was ignored.",
          });
          return null;
        }
        return fromBase64(selfSigPubB64);
      }
      const pin = trust.pins[env.wrapped_by_membership_id];
      // C-1 step 1: a join via `/join/#<token>.<fingerprint>` names the inviter's signing
      // key out of band. Until an envelope signed by that key has been seen, no other
      // signer is trusted on first use, whatever the server's member list says: a pin
      // taken from that list (checkMemberKeys) must not open a way around the anchor.
      if (trust.inviterFingerprint) {
        if (signerFingerprint === trust.inviterFingerprint) {
          if (pin?.sig !== undefined && pin.sig !== env.wrapped_by_sig_pub_b64) {
            warn?.({
              id: `server_key_mismatch:${spaceId}:${env.wrapped_by_membership_id}`,
              kind: "member_key_changed",
              membershipId: env.wrapped_by_membership_id,
              message:
                "The server reported a different key for the steward who invited you than the one named in your invite link. Syz now uses the key from the link.",
            });
          }
          trust.pins[env.wrapped_by_membership_id] = {
            ...(pin ?? { firstSeenAt: Date.now() }),
            sig: env.wrapped_by_sig_pub_b64,
            verified: true,
          };
          delete trust.inviterFingerprint;
          return fromBase64(env.wrapped_by_sig_pub_b64);
        }
        reject("signer is not the inviter named in the invite link", {
          id: `signer_not_inviter:${spaceId}:${env.wrapped_by_membership_id}`,
          kind: "signer_key_changed",
          membershipId: env.wrapped_by_membership_id,
          message:
            "Some of your space keys were signed by a key other than the inviter's key in your invite link, so they were ignored. Ask the steward who invited you to approve you or rotate the space key, and compare safety codes with them.",
        });
        return null;
      }
      if (!pin || pin.sig === undefined) {
        trust.pins[env.wrapped_by_membership_id] = {
          ...(pin ?? { firstSeenAt: Date.now() }),
          sig: env.wrapped_by_sig_pub_b64,
        };
        return fromBase64(env.wrapped_by_sig_pub_b64);
      }
      if (pin.sig !== env.wrapped_by_sig_pub_b64) {
        reject("signer key differs from the pinned key", {
          id: `signer_key_changed:${spaceId}:${env.wrapped_by_membership_id}`,
          kind: "signer_key_changed",
          membershipId: env.wrapped_by_membership_id,
          message: `The steward key that signed some of your space keys (member ${env.wrapped_by_membership_id.slice(0, 8)}) changed since this device first saw it. Those keys were ignored; compare safety codes before trusting them.`,
        });
        return null;
      }
      return fromBase64(pin.sig);
    },
    []
  );

  const loadSpaceKeyring = useCallback(
    async (spaceId: string, forceRefresh = false, opts?: { membershipId?: string }) => {
      if (!identity || !me) throw new Error("Vault is locked");
      const existing = keyringsRef.current.get(spaceId);
      const existingCircles = circleKeyringsRef.current.get(spaceId);
      const existingEnvs = rawEnvelopesRef.current.get(spaceId);
      if (existing && existingCircles && existingEnvs && !forceRefresh) {
        return { keyring: existing, circleKeyrings: existingCircles, rawEnvelopes: existingEnvs };
      }

      const envelopesCacheKey = `${me.user_id}:${spaceId}:envelopes`;
      let envelopes: KeyEnvelopeDto[];
      try {
        envelopes = await api.keys.listEnvelopes(spaceId);
        setServerReachable(true);
        try {
          await getCache().putCiphertext({
            key: envelopesCacheKey,
            spaceId,
            entityType: "key_envelopes",
            entityId: spaceId,
            keyEpoch: 0,
            ciphertext: utf8Encode(JSON.stringify(envelopes)),
            updatedAt: Date.now(),
          });
        } catch {
          // Ignore IndexedDB error
        }
      } catch (err) {
        if (
          err instanceof ApiClientError &&
          (err.status === 401 || err.status === 403 || err.status === 404)
        ) {
          throw err;
        }
        setServerReachable(false);
        const rows = await getCache().getCiphertextsBySpace(spaceId).catch(() => []);
        const hit = rows.find((r) => r.key === envelopesCacheKey);
        if (!hit) throw err;
        envelopes = JSON.parse(utf8Decode(hit.ciphertext)) as KeyEnvelopeDto[];
      }

      // The recipient is our membership; if the caller did not say, use the id most
      // envelopes agree on (all of ours share one membership).
      let recipientId = opts?.membershipId;
      if (!recipientId) {
        const counts = new Map<string, number>();
        for (const e of envelopes) {
          counts.set(e.recipient_membership_id, (counts.get(e.recipient_membership_id) ?? 0) + 1);
        }
        recipientId = Array.from(counts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
      }

      const ring = new ScopeKeyring(spaceId, "space", spaceId);
      const cMap = new Map<string, ScopeKeyring>();
      const accepted: KeyEnvelopeDto[] = [];
      const warnings: KeyWarning[] = [];
      let rejected = 0;
      const selfSigPubB64 = toBase64(identity.sigPubSpki);

      const signerFps = new Map<string, string>();
      for (const sig of new Set(envelopes.map((e) => e.wrapped_by_sig_pub_b64))) {
        signerFps.set(sig, await computeKeyFingerprint(fromBase64(sig)).catch(() => ""));
      }

      await withTrust(me.user_id, spaceId, async (trust) => {
        const maxSeen = new Map<string, number>();
        // C-1 step 1: envelopes signed by the inviter named in the invite link go first, so
        // the anchor is satisfied before any other signer is considered.
        const anchor = trust.inviterFingerprint;
        const isAnchor = (e: KeyEnvelopeDto) =>
          anchor !== undefined && signerFps.get(e.wrapped_by_sig_pub_b64) === anchor ? 1 : 0;
        const ordered = anchor ? [...envelopes].sort((a, b) => isAnchor(b) - isAnchor(a)) : envelopes;
        for (const env of ordered) {
          const reject = (reason: string, warning?: Omit<KeyWarning, "spaceId">) => {
            rejected += 1;
            console.warn("Rejected key envelope", env.id, reason);
            if (warning) warnings.push({ ...warning, spaceId });
          };
          const signerKey = verifyEnvelopeTrust(
            env,
            spaceId,
            recipientId,
            trust,
            selfSigPubB64,
            signerFps.get(env.wrapped_by_sig_pub_b64) ?? "",
            reject,
            (warning) => warnings.push({ ...warning, spaceId })
          );
          if (!signerKey) continue;
          try {
            const key = await unwrapScopeKeyEnvelope({
              envelope: {
                spaceId: env.space_id,
                scopeType: env.scope_type,
                scopeId: env.scope_id,
                keyEpoch: env.key_epoch,
                cipherSuite: CIPHER_SUITE_V1,
                recipientMembershipId: env.recipient_membership_id,
                wrappedByMembershipId: env.wrapped_by_membership_id,
                wrappedKey: fromBase64(env.wrapped_key_b64),
                signature: fromBase64(env.signature_b64),
              },
              recipientEncPriv: identity.enc.privateKey,
              recipientEncPubSpki: identity.encPubSpki,
              stewardSigPubSpki: signerKey,
              expected: { spaceId, recipientMembershipId: recipientId },
              extractable: false,
            });
            if (env.scope_type === "space") {
              ring.setKey(env.key_epoch, key);
            } else {
              let cRing = cMap.get(env.scope_id);
              if (!cRing) {
                cRing = new ScopeKeyring(spaceId, "circle", env.scope_id);
                cMap.set(env.scope_id, cRing);
              }
              cRing.setKey(env.key_epoch, key);
            }
            accepted.push(env);
            const scopeKey = `${env.scope_type}:${env.scope_id}`;
            maxSeen.set(scopeKey, Math.max(maxSeen.get(scopeKey) ?? 0, env.key_epoch));
          } catch (unwrapErr) {
            reject(unwrapErr instanceof Error ? unwrapErr.message : "unwrap failed");
          }
        }
        // H-2: the server must never hand back an older newest-epoch than we saw before
        // (withholding a rotation would keep encrypting to a revoked member's key).
        for (const [scopeKey, max] of maxSeen) {
          const hwm = trust.hwm[scopeKey] ?? 0;
          if (max < hwm) {
            warnings.push({
              id: `epoch_rollback:${spaceId}:${scopeKey}`,
              spaceId,
              kind: "epoch_rollback",
              message: `The server returned key epoch ${max} for ${scopeKey.startsWith("space") ? "this space" : "a circle"}, but this device already saw epoch ${hwm}. Newer keys may be withheld; avoid adding sensitive content and ask a steward to check.`,
            });
          } else {
            trust.hwm[scopeKey] = max;
          }
        }
      });

      if (rejected > 0) {
        warnings.push({
          id: `envelope_rejected:${spaceId}`,
          spaceId,
          kind: "envelope_rejected",
          message: `${rejected} key envelope(s) for this space failed verification and were ignored.`,
        });
      }
      addWarnings(warnings);

      keyringsRef.current.set(spaceId, ring);
      circleKeyringsRef.current.set(spaceId, cMap);
      // Only verified envelopes are handed to steward re-wrap flows.
      rawEnvelopesRef.current.set(spaceId, accepted);
      return { keyring: ring, circleKeyrings: cMap, rawEnvelopes: accepted };
    },
    [identity, me, getCache, withTrust, verifyEnvelopeTrust, addWarnings]
  );

  const unwrapSpaceEnvelopesForSteward = useCallback(
    async (rawEnvelopes: readonly KeyEnvelopeDto[], epochs?: readonly number[]) => {
      if (!identity || !me) throw new Error("Vault is locked");
      const allowed = epochs ? new Set(epochs) : null;
      const out: {
        keyEpoch: number;
        scopeType: "space" | "circle";
        scopeId: string;
        key: CryptoKey;
      }[] = [];
      const selfSigPubB64 = toBase64(identity.sigPubSpki);
      for (const env of rawEnvelopes) {
        if (allowed && !allowed.has(env.key_epoch)) continue;
        // Re-check pins: a steward must never re-wrap a key whose provenance fails (C-1).
        const signerFp = await computeKeyFingerprint(fromBase64(env.wrapped_by_sig_pub_b64)).catch(
          () => ""
        );
        const signerKey = await withTrust(me.user_id, env.space_id, (trust) =>
          verifyEnvelopeTrust(
            env,
            env.space_id,
            env.recipient_membership_id,
            trust,
            selfSigPubB64,
            signerFp,
            () => undefined
          )
        );
        if (!signerKey) {
          throw new Error("A key envelope failed signer verification; refusing to re-wrap it.");
        }
        const key = await unwrapScopeKeyEnvelope({
          envelope: {
            spaceId: env.space_id,
            scopeType: env.scope_type,
            scopeId: env.scope_id,
            keyEpoch: env.key_epoch,
            cipherSuite: CIPHER_SUITE_V1,
            recipientMembershipId: env.recipient_membership_id,
            wrappedByMembershipId: env.wrapped_by_membership_id,
            wrappedKey: fromBase64(env.wrapped_key_b64),
            signature: fromBase64(env.signature_b64),
          },
          recipientEncPriv: identity.enc.privateKey,
          recipientEncPubSpki: identity.encPubSpki,
          stewardSigPubSpki: signerKey,
          extractable: true, // Volatile in-memory steward operation only
        });
        out.push({
          keyEpoch: env.key_epoch,
          scopeType: env.scope_type,
          scopeId: env.scope_id,
          key,
        });
      }
      return out;
    },
    [identity, me, withTrust, verifyEnvelopeTrust]
  );

  const cacheSpaceSnapshot = useCallback(
    async (spaceId: string, ciphertext: Uint8Array, keyEpoch: number) => {
      if (!me) return;
      try {
        await getCache().putCiphertext({
          // M-7: per-user key so another account on this browser never reads it.
          key: `${me.user_id}:${spaceId}:snapshot`,
          spaceId,
          entityType: "space_snapshot",
          entityId: spaceId,
          keyEpoch,
          ciphertext,
          updatedAt: Date.now(),
        });
      } catch {
        // Ignore IndexedDB quota/availability issues
      }
    },
    [getCache, me]
  );

  const readCachedSpaceSnapshot = useCallback(
    async (spaceId: string) => {
      if (!me) return null;
      try {
        const rows = await getCache().getCiphertextsBySpace(spaceId);
        const hit = rows.find((r) => r.key === `${me.user_id}:${spaceId}:snapshot`);
        return hit ? { ciphertext: hit.ciphertext, keyEpoch: hit.keyEpoch } : null;
      } catch {
        return null;
      }
    },
    [getCache, me]
  );

  const cacheSpaceSummary = useCallback(
    async (summary: SpaceSummaryDto) => {
      if (!me) return;
      try {
        await getCache().putCiphertext({
          key: `${me.user_id}:${summary.space_id}:summary`,
          spaceId: summary.space_id,
          entityType: "space_summary",
          entityId: summary.space_id,
          keyEpoch: summary.current_key_epoch ?? 0,
          ciphertext: utf8Encode(JSON.stringify(summary)),
          updatedAt: Date.now(),
        });
      } catch {
        // Ignore
      }
    },
    [getCache, me]
  );

  const readCachedSpaceSummary = useCallback(
    async (spaceId: string) => {
      if (!me) return null;
      try {
        const rows = await getCache().getCiphertextsBySpace(spaceId);
        const hit = rows.find((r) => r.key === `${me.user_id}:${spaceId}:summary`);
        return hit ? (JSON.parse(utf8Decode(hit.ciphertext)) as SpaceSummaryDto) : null;
      } catch {
        return null;
      }
    },
    [getCache, me]
  );

  const cacheSpacesList = useCallback(
    async (spaces: SpaceSummaryDto[]) => {
      if (!me) return;
      try {
        await getCache().putCiphertext({
          key: `${SPACES_CACHE_SPACE}:${me.user_id}:list`,
          spaceId: SPACES_CACHE_SPACE,
          entityType: "spaces_list",
          entityId: "list",
          keyEpoch: 0,
          ciphertext: utf8Encode(JSON.stringify(spaces)),
          updatedAt: Date.now(),
        });
      } catch {
        // Ignore
      }
    },
    [getCache, me]
  );

  const readCachedSpacesList = useCallback(async () => {
    if (!me) return null;
    try {
      const rows = await getCache().getCiphertextsBySpace(SPACES_CACHE_SPACE);
      const hit = rows.find((r) => r.key === `${SPACES_CACHE_SPACE}:${me.user_id}:list`);
      return hit ? (JSON.parse(utf8Decode(hit.ciphertext)) as SpaceSummaryDto[]) : null;
    } catch {
      return null;
    }
  }, [getCache, me]);

  const wipeSpaceCache = useCallback(
    async (spaceId: string) => {
      keyringsRef.current.get(spaceId)?.clear();
      keyringsRef.current.delete(spaceId);
      const cMap = circleKeyringsRef.current.get(spaceId);
      if (cMap) {
        for (const r of cMap.values()) r.clear();
        circleKeyringsRef.current.delete(spaceId);
      }
      rawEnvelopesRef.current.delete(spaceId);
      try {
        await getCache().wipeSpace(spaceId);
      } catch {
        // Ignore
      }
    },
    [getCache]
  );

  const pinInviterFingerprint = useCallback(
    async (spaceId: string, fingerprint: string) => {
      if (!me || !INVITER_FP_RE.test(fingerprint)) return;
      await withTrust(me.user_id, spaceId, (trust) => {
        if (!trust.inviterFingerprint) {
          trust.inviterFingerprint = fingerprint;
        }
      });
    },
    [me, withTrust]
  );

  const markPinVerified = useCallback(
    async (spaceId: string, membershipId: string) => {
      if (!me) return;
      await withTrust(me.user_id, spaceId, (trust) => {
        const existing = trust.pins[membershipId];
        if (existing) {
          existing.verified = true;
        }
      });
    },
    [me, withTrust]
  );

  const value = useMemo<VaultContextValue>(
    () => ({
      status,
      me,
      identity,
      pendingRecoveryKey,
      serverReachable,
      keyWarnings,
      dismissKeyWarning,
      checkMemberKeys,
      pinInviterFingerprint,
      markPinVerified,
      acknowledgeRecoveryKey: () => setPendingRecoveryKey(null),
      registerPasskey,
      loginPasskey,
      unlockWithRecoveryKey,
      unlockWithPassphrase,
      lockVault,
      signOut,
      loadSpaceKeyring,
      cacheSpaceSnapshot,
      readCachedSpaceSnapshot,
      cacheSpaceSummary,
      readCachedSpaceSummary,
      cacheSpacesList,
      readCachedSpacesList,
      wipeSpaceCache,
      unwrapSpaceEnvelopesForSteward,
    }),
    [
      status,
      me,
      identity,
      pendingRecoveryKey,
      serverReachable,
      keyWarnings,
      dismissKeyWarning,
      checkMemberKeys,
      pinInviterFingerprint,
      markPinVerified,
      registerPasskey,
      loginPasskey,
      unlockWithRecoveryKey,
      unlockWithPassphrase,
      lockVault,
      signOut,
      loadSpaceKeyring,
      cacheSpaceSnapshot,
      readCachedSpaceSnapshot,
      cacheSpaceSummary,
      readCachedSpaceSummary,
      cacheSpacesList,
      readCachedSpacesList,
      wipeSpaceCache,
      unwrapSpaceEnvelopesForSteward,
    ]
  );

  return <VaultContext.Provider value={value}>{children}</VaultContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error("useVault must be used within VaultProvider");
  return ctx;
}
