import {
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import {
  CIPHER_SUITE_V1,
  IndexedDbKeyCache,
  ScopeKeyring,
  exportIdentityBackup,
  fromBase64,
  fromBase64Url,
  generateIdentityKeyPair,
  generateRecoveryKey,
  importIdentityBackup,
  parseRecoveryKey,
  toArrayBuffer,
  toBase64,
  unwrapScopeKeyEnvelope,
  utf8Decode,
  utf8Encode,
  type IdentityKeyPair,
} from "@syz/crypto";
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

const IDLE_LOCK_MS = 15 * 60 * 1000; // 15 minutes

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
  if (first instanceof Uint8Array) return new Uint8Array(first);
  if (first instanceof ArrayBuffer) return new Uint8Array(first.slice(0));
  if (typeof first === "string") return fromBase64Url(first);
  return null;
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
  acknowledgeRecoveryKey: () => void;
  registerPasskey: (optionalPassphrase?: string) => Promise<void>;
  loginPasskey: () => Promise<void>;
  unlockWithRecoveryKey: (formattedKey: string) => Promise<void>;
  unlockWithPassphrase: (passphrase: string) => Promise<void>;
  lockVault: () => void;
  signOut: () => Promise<void>;
  loadSpaceKeyring: (spaceId: string, forceRefresh?: boolean) => Promise<{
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
  }, []);

  const lockVault = useCallback(() => {
    clearVolatileKeys();
    setStatus((prev) => (prev === "signed_out" ? "signed_out" : "locked"));
  }, [clearVolatileKeys]);

  const signOut = useCallback(async () => {
    try {
      await api.auth.logout();
    } catch {
      // Proceed with local wipe even if offline
    }
    clearVolatileKeys();
    clearAllOnboardingState();
    try {
      await getCache().wipeAll();
    } catch {
      // Ignore IndexedDB error
    }
    setMe(null);
    setPendingRecoveryKey(null);
    setStatus("signed_out");
  }, [clearVolatileKeys, getCache]);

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
          try {
            await getCache().wipeSpace(AUTH_CACHE_SPACE);
            await getCache().wipeSpace(SPACES_CACHE_SPACE);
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

  // Auto-lock on 15 minutes of inactivity
  useEffect(() => {
    if (status !== "unlocked") return;
    let timer = window.setTimeout(lockVault, IDLE_LOCK_MS);
    const reset = () => {
      window.clearTimeout(timer);
      timer = window.setTimeout(lockVault, IDLE_LOCK_MS);
    };
    const events: (keyof WindowEventMap)[] = ["pointerdown", "keydown", "scroll", "touchstart"];
    for (const ev of events) window.addEventListener(ev, reset, { passive: true });
    return () => {
      window.clearTimeout(timer);
      for (const ev of events) window.removeEventListener(ev, reset);
    };
  }, [status, lockVault]);

  const registerPasskey = useCallback(async (optionalPassphrase?: string) => {
    const start = await api.auth.registerStart();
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
    const prfBytes = extractPrfFirst(credential.clientExtensionResults);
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

    let prfBackup: Uint8Array | null = null;
    try {
      prfBackup = prfBytes
        ? await exportIdentityBackup(extractableId, prfBytes, "prf")
        : null;
    } finally {
      prfBytes?.fill(0);
    }

    const recoveryBackup = await exportIdentityBackup(extractableId, recovery.raw, "recovery");
    const passphraseBackup =
      optionalPassphrase && optionalPassphrase.length >= 12
        ? await exportIdentityBackup(extractableId, optionalPassphrase, "passphrase")
        : null;

    // Immediately re-import as non-extractable for this session.
    const nonExtractableId = await importIdentityBackup(recoveryBackup, recovery.raw, "recovery");

    try {
      const user = await api.auth.registerFinish({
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
          const restored = await importIdentityBackup(
            fromBase64(user.key_backup_prf_b64),
            prfBytes,
            "prf"
          );
          setIdentity(restored);
          setStatus("unlocked");
          return;
        } catch {
          // Fall through to manual passphrase/recovery unlock if PRF backup fails to unwrap
        }
      }
      setStatus("locked");
    } finally {
      prfBytes?.fill(0);
    }
  }, [cacheAuthMe]);

  const unlockWithRecoveryKey = useCallback(
    async (formattedKey: string) => {
      if (!me) throw new Error("No active session to unlock");
      const raw = await parseRecoveryKey(formattedKey);
      try {
        const restored = await importIdentityBackup(
          fromBase64(me.key_backup_recovery_b64),
          raw,
          "recovery"
        );
        setIdentity(restored);
        setStatus("unlocked");
      } finally {
        raw.fill(0);
      }
    },
    [me]
  );

  const unlockWithPassphrase = useCallback(
    async (passphrase: string) => {
      if (!me?.key_backup_passphrase_b64) {
        throw new Error("No passphrase backup is configured for this account");
      }
      const restored = await importIdentityBackup(
        fromBase64(me.key_backup_passphrase_b64),
        passphrase,
        "passphrase"
      );
      setIdentity(restored);
      setStatus("unlocked");
    },
    [me]
  );

  const loadSpaceKeyring = useCallback(
    async (spaceId: string, forceRefresh = false) => {
      if (!identity) throw new Error("Vault is locked");
      const existing = keyringsRef.current.get(spaceId);
      const existingCircles = circleKeyringsRef.current.get(spaceId);
      const existingEnvs = rawEnvelopesRef.current.get(spaceId);
      if (existing && existingCircles && existingEnvs && !forceRefresh) {
        return { keyring: existing, circleKeyrings: existingCircles, rawEnvelopes: existingEnvs };
      }

      let envelopes: KeyEnvelopeDto[];
      try {
        envelopes = await api.keys.listEnvelopes(spaceId);
        setServerReachable(true);
        try {
          await getCache().putCiphertext({
            key: `${spaceId}:envelopes`,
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
        const hit = rows.find((r) => r.key === `${spaceId}:envelopes`);
        if (!hit) throw err;
        envelopes = JSON.parse(utf8Decode(hit.ciphertext)) as KeyEnvelopeDto[];
      }

      const ring = new ScopeKeyring(spaceId, "space", spaceId);
      const cMap = new Map<string, ScopeKeyring>();
      for (const env of envelopes) {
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
            stewardSigPubSpki: fromBase64(env.wrapped_by_sig_pub_b64),
            extractable: false,
          });
          if (env.scope_type === "space" && env.scope_id === spaceId) {
            ring.setKey(env.key_epoch, key);
          } else if (env.scope_type === "circle") {
            let cRing = cMap.get(env.scope_id);
            if (!cRing) {
              cRing = new ScopeKeyring(spaceId, "circle", env.scope_id);
              cMap.set(env.scope_id, cRing);
            }
            cRing.setKey(env.key_epoch, key);
          }
        } catch (unwrapErr) {
          console.warn("Skipping invalid/undecryptable key envelope", env.id, unwrapErr);
        }
      }

      keyringsRef.current.set(spaceId, ring);
      circleKeyringsRef.current.set(spaceId, cMap);
      rawEnvelopesRef.current.set(spaceId, envelopes);
      return { keyring: ring, circleKeyrings: cMap, rawEnvelopes: envelopes };
    },
    [identity, getCache]
  );

  const unwrapSpaceEnvelopesForSteward = useCallback(
    async (rawEnvelopes: readonly KeyEnvelopeDto[], epochs?: readonly number[]) => {
      if (!identity) throw new Error("Vault is locked");
      const allowed = epochs ? new Set(epochs) : null;
      const out: {
        keyEpoch: number;
        scopeType: "space" | "circle";
        scopeId: string;
        key: CryptoKey;
      }[] = [];
      for (const env of rawEnvelopes) {
        if (allowed && !allowed.has(env.key_epoch)) continue;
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
          stewardSigPubSpki: fromBase64(env.wrapped_by_sig_pub_b64),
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
    [identity]
  );

  const cacheSpaceSnapshot = useCallback(
    async (spaceId: string, ciphertext: Uint8Array, keyEpoch: number) => {
      try {
        await getCache().putCiphertext({
          key: `${spaceId}:snapshot`,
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
    [getCache]
  );

  const readCachedSpaceSnapshot = useCallback(
    async (spaceId: string) => {
      try {
        const rows = await getCache().getCiphertextsBySpace(spaceId);
        const hit = rows.find((r) => r.key === `${spaceId}:snapshot`);
        return hit ? { ciphertext: hit.ciphertext, keyEpoch: hit.keyEpoch } : null;
      } catch {
        return null;
      }
    },
    [getCache]
  );

  const cacheSpaceSummary = useCallback(
    async (summary: SpaceSummaryDto) => {
      try {
        await getCache().putCiphertext({
          key: `${summary.space_id}:summary`,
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
    [getCache]
  );

  const readCachedSpaceSummary = useCallback(
    async (spaceId: string) => {
      try {
        const rows = await getCache().getCiphertextsBySpace(spaceId);
        const hit = rows.find((r) => r.key === `${spaceId}:summary`);
        return hit ? (JSON.parse(utf8Decode(hit.ciphertext)) as SpaceSummaryDto) : null;
      } catch {
        return null;
      }
    },
    [getCache]
  );

  const cacheSpacesList = useCallback(
    async (spaces: SpaceSummaryDto[]) => {
      try {
        await getCache().putCiphertext({
          key: `${SPACES_CACHE_SPACE}:list`,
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
    [getCache]
  );

  const readCachedSpacesList = useCallback(async () => {
    try {
      const rows = await getCache().getCiphertextsBySpace(SPACES_CACHE_SPACE);
      const hit = rows.find((r) => r.key === `${SPACES_CACHE_SPACE}:list`);
      return hit ? (JSON.parse(utf8Decode(hit.ciphertext)) as SpaceSummaryDto[]) : null;
    } catch {
      return null;
    }
  }, [getCache]);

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

  const value = useMemo<VaultContextValue>(
    () => ({
      status,
      me,
      identity,
      pendingRecoveryKey,
      serverReachable,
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
