import {
  fromBase64,
  getSubtle,
  randomBytes,
  toArrayBuffer,
  toBase64,
  utf8Decode,
  utf8Encode,
} from "./encoding.ts";
import { wrapScopeKeyEnvelope } from "./envelopes.ts";
import { deriveKekFromHkdf, generateScopeKey } from "./keys.ts";
import { padPayload, unpadPayload } from "./padding.ts";
import { decryptPayload, encryptPayload } from "./payload.ts";
import {
  CIPHER_SUITE_V1,
  type EntityType,
  type ScopeKeyEnvelope,
  type ScopeType,
  SyzCryptoError,
} from "./types.ts";

/**
 * In-memory keyring for a single Space or Circle storing epochs K_1..K_N.
 * Enforces non-extractable CryptoKeys so regular sessions cannot export raw key bytes.
 */
export class ScopeKeyring {
  readonly spaceId: string;
  readonly scopeType: ScopeType;
  readonly scopeId: string;
  private readonly keys = new Map<number, CryptoKey>();
  private highestEpoch = 0;

  constructor(spaceId: string, scopeType: ScopeType, scopeId: string) {
    this.spaceId = spaceId;
    this.scopeType = scopeType;
    this.scopeId = scopeId;
  }

  get currentEpoch(): number {
    return this.highestEpoch;
  }

  hasEpoch(epoch: number): boolean {
    return this.keys.has(epoch);
  }

  listEpochs(): number[] {
    return Array.from(this.keys.keys()).sort((a, b) => a - b);
  }

  setKey(epoch: number, key: CryptoKey): void {
    if (key.extractable) {
      throw new SyzCryptoError(
        "EXTRACTABLE_KEY_REJECTED",
        "ScopeKeyring refuses extractable CryptoKeys; unwrap with extractable: false"
      );
    }
    this.keys.set(epoch, key);
    if (epoch > this.highestEpoch) {
      this.highestEpoch = epoch;
    }
  }

  getKey(epoch: number): CryptoKey {
    const key = this.keys.get(epoch);
    if (!key) {
      throw new SyzCryptoError(
        "MISSING_EPOCH_KEY",
        `Missing key for ${this.scopeType}:${this.scopeId} epoch ${epoch}`
      );
    }
    return key;
  }

  async encryptCurrent<T>(
    entityType: EntityType,
    entityId: string,
    plaintext: T
  ): Promise<{ keyEpoch: number; ciphertext: Uint8Array }> {
    if (this.highestEpoch === 0) {
      throw new SyzCryptoError("KEYRING_EMPTY", "Cannot encrypt with an empty keyring");
    }
    const key = this.getKey(this.highestEpoch);
    const ciphertext = await encryptPayload(key, plaintext, {
      spaceId: this.spaceId,
      entityType,
      entityId,
      keyEpoch: this.highestEpoch,
      cipherSuite: CIPHER_SUITE_V1,
    });
    return { keyEpoch: this.highestEpoch, ciphertext };
  }

  async decryptEpoch<T>(
    entityType: EntityType,
    entityId: string,
    keyEpoch: number,
    ciphertext: Uint8Array
  ): Promise<T> {
    const key = this.getKey(keyEpoch);
    return decryptPayload<T>(key, ciphertext, {
      spaceId: this.spaceId,
      entityType,
      entityId,
      keyEpoch,
      cipherSuite: CIPHER_SUITE_V1,
    });
  }

  clear(): void {
    this.keys.clear();
    this.highestEpoch = 0;
  }
}

export interface RecipientPublicKey {
  membershipId: string;
  encPubSpki: Uint8Array;
}

/**
 * Generates a fresh epoch key K_{currentEpoch + 1}, wraps and signs it ONLY for
 * the listed active recipients (excluding any revoked member), and returns the
 * envelopes alongside a non-extractable copy for the steward's own keyring.
 */
export async function rotateScopeEpoch(params: {
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  nextEpoch: number;
  recipients: readonly RecipientPublicKey[];
  stewardMembershipId: string;
  stewardSigPriv: CryptoKey;
}): Promise<{ envelopes: ScopeKeyEnvelope[]; nonExtractableKey: CryptoKey }> {
  const volatileKey = await generateScopeKey({ extractable: true });
  const envelopes = await Promise.all(
    params.recipients.map((recipient) =>
      wrapScopeKeyEnvelope({
        scopeKey: volatileKey,
        spaceId: params.spaceId,
        scopeType: params.scopeType,
        scopeId: params.scopeId,
        keyEpoch: params.nextEpoch,
        recipientMembershipId: recipient.membershipId,
        recipientEncPubSpki: recipient.encPubSpki,
        wrappedByMembershipId: params.stewardMembershipId,
        stewardSigPriv: params.stewardSigPriv,
      })
    )
  );

  const raw = new Uint8Array(await getSubtle().exportKey("raw", volatileKey));
  const nonExtractableKey = await getSubtle().importKey(
    "raw",
    toArrayBuffer(raw),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
  raw.fill(0);

  return { envelopes, nonExtractableKey };
}

export interface SpaceRecoveryEntry {
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  rawKeyB64: string;
}

interface SpaceRecoveryPayload {
  v: 1;
  cipherSuite: typeof CIPHER_SUITE_V1;
  spaceId: string;
  exportedAt: string;
  entries: SpaceRecoveryEntry[];
}

const RECOVERY_BUNDLE_VERSION = 1;
const SALT_BYTES = 32;
const IV_BYTES = 12;

export async function exportSpaceRecoveryBundle(
  spaceId: string,
  extractableKeys: readonly {
    scopeType: ScopeType;
    scopeId: string;
    keyEpoch: number;
    key: CryptoKey;
  }[],
  recoveryKeyRaw: Uint8Array
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const entries: SpaceRecoveryEntry[] = [];
  for (const item of extractableKeys) {
    const raw = new Uint8Array(await subtle.exportKey("raw", item.key));
    entries.push({
      scopeType: item.scopeType,
      scopeId: item.scopeId,
      keyEpoch: item.keyEpoch,
      rawKeyB64: toBase64(raw),
    });
    raw.fill(0);
  }

  const payload: SpaceRecoveryPayload = {
    v: 1,
    cipherSuite: CIPHER_SUITE_V1,
    spaceId,
    exportedAt: new Date().toISOString(),
    entries,
  };

  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const kek = await deriveKekFromHkdf(recoveryKeyRaw, salt, "syz-v1-space-recovery");
  const aad = utf8Encode(`syz-v1-space-recovery|${spaceId}|${CIPHER_SUITE_V1}`);
  const padded = padPayload(utf8Encode(JSON.stringify(payload)));

  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      kek,
      toArrayBuffer(padded)
    )
  );

  const out = new Uint8Array(1 + SALT_BYTES + IV_BYTES + ct.byteLength);
  out[0] = RECOVERY_BUNDLE_VERSION;
  out.set(salt, 1);
  out.set(iv, 1 + SALT_BYTES);
  out.set(ct, 1 + SALT_BYTES + IV_BYTES);
  return out;
}

export async function importSpaceRecoveryBundle(
  spaceId: string,
  blob: Uint8Array,
  recoveryKeyRaw: Uint8Array,
  options?: { extractable?: boolean }
): Promise<
  { scopeType: ScopeType; scopeId: string; keyEpoch: number; key: CryptoKey }[]
> {
  if (
    blob.byteLength < 1 + SALT_BYTES + IV_BYTES + 16 ||
    blob[0] !== RECOVERY_BUNDLE_VERSION
  ) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated space recovery bundle");
  }
  const salt = blob.subarray(1, 1 + SALT_BYTES);
  const iv = blob.subarray(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES);
  const ct = blob.subarray(1 + SALT_BYTES + IV_BYTES);
  const kek = await deriveKekFromHkdf(recoveryKeyRaw, salt, "syz-v1-space-recovery");
  const aad = utf8Encode(`syz-v1-space-recovery|${spaceId}|${CIPHER_SUITE_V1}`);

  const subtle = getSubtle();
  let padded: Uint8Array;
  try {
    padded = new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
        kek,
        toArrayBuffer(ct)
      )
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt space recovery bundle", {
      cause,
    });
  }

  const parsed = JSON.parse(utf8Decode(unpadPayload(padded))) as SpaceRecoveryPayload;
  if (parsed.v !== 1 || parsed.spaceId !== spaceId) {
    throw new SyzCryptoError("INVALID_FORMAT", "Space recovery bundle mismatch");
  }

  const results: {
    scopeType: ScopeType;
    scopeId: string;
    keyEpoch: number;
    key: CryptoKey;
  }[] = [];
  for (const entry of parsed.entries) {
    const raw = fromBase64(entry.rawKeyB64);
    const key = await subtle.importKey(
      "raw",
      toArrayBuffer(raw),
      { name: "AES-GCM", length: 256 },
      options?.extractable ?? false,
      ["encrypt", "decrypt"]
    );
    raw.fill(0);
    results.push({
      scopeType: entry.scopeType,
      scopeId: entry.scopeId,
      keyEpoch: entry.keyEpoch,
      key,
    });
  }
  return results;
}
