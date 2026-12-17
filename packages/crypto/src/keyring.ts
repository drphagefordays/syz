import {
  encodeFields,
  fromBase64,
  getSubtle,
  randomBytes,
  toArrayBuffer,
  toBase64,
  utf8Decode,
  utf8Encode,
  wipeBytes,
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
    if (!Number.isSafeInteger(epoch) || epoch < 1) {
      throw new SyzCryptoError("INVALID_INPUT", `Invalid key epoch: ${epoch}`);
    }
    if (key.extractable) {
      throw new SyzCryptoError(
        "EXTRACTABLE_KEY_REJECTED",
        "ScopeKeyring refuses extractable CryptoKeys; unwrap with extractable: false"
      );
    }
    const algo = key.algorithm as AesKeyAlgorithm;
    if (
      key.type !== "secret" ||
      algo.name !== "AES-GCM" ||
      algo.length !== 256 ||
      !key.usages.includes("encrypt") ||
      !key.usages.includes("decrypt")
    ) {
      throw new SyzCryptoError("INVALID_INPUT", "ScopeKeyring only holds AES-256-GCM encrypt/decrypt keys");
    }
    const existing = this.keys.get(epoch);
    if (existing && existing !== key) {
      // First key wins; a second, different key for the same epoch is a conflict
      // (two envelopes disagreeing), never a silent overwrite.
      throw new SyzCryptoError(
        "KEY_CONFLICT",
        `Keyring already holds a different key for ${this.scopeType}:${this.scopeId} epoch ${epoch}`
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
    plaintext: T,
    context?: string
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
      scopeType: this.scopeType,
      scopeId: this.scopeId,
      context,
    });
    return { keyEpoch: this.highestEpoch, ciphertext };
  }

  async decryptEpoch<T>(
    entityType: EntityType,
    entityId: string,
    keyEpoch: number,
    ciphertext: Uint8Array,
    context?: string
  ): Promise<T> {
    const key = this.getKey(keyEpoch);
    return decryptPayload<T>(key, ciphertext, {
      spaceId: this.spaceId,
      entityType,
      entityId,
      keyEpoch,
      cipherSuite: CIPHER_SUITE_V1,
      scopeType: this.scopeType,
      scopeId: this.scopeId,
      context,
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
  if (!Number.isSafeInteger(params.nextEpoch) || params.nextEpoch < 1) {
    throw new SyzCryptoError("INVALID_INPUT", `Invalid next epoch: ${params.nextEpoch}`);
  }
  if (params.recipients.length === 0) {
    throw new SyzCryptoError("INVALID_INPUT", "Rotation needs at least one recipient");
  }
  const seen = new Set<string>();
  for (const r of params.recipients) {
    if (!r.membershipId || seen.has(r.membershipId)) {
      throw new SyzCryptoError("INVALID_INPUT", "Rotation recipients must be unique memberships");
    }
    seen.add(r.membershipId);
  }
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
  v: 1 | 2;
  cipherSuite: typeof CIPHER_SUITE_V1;
  spaceId: string;
  exportedAt: string;
  entries: SpaceRecoveryEntry[];
}

/** Legacy (read-only): `|` AAD, no header binding. */
const RECOVERY_BUNDLE_V1 = 1;
/** Current: framed AAD binding the space, suite and header. */
const RECOVERY_BUNDLE_V2 = 2;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const MAX_BUNDLE_ENTRIES = 10_000;

function bundleAadV2(spaceId: string, header: Uint8Array): Uint8Array {
  return encodeFields(["syz-v2-space-recovery", spaceId, CIPHER_SUITE_V1, header]);
}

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
  if (!spaceId) throw new SyzCryptoError("INVALID_INPUT", "Recovery bundle needs a space id");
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
  validateBundleEntries(spaceId, entries);

  const payload: SpaceRecoveryPayload = {
    v: 2,
    cipherSuite: CIPHER_SUITE_V1,
    spaceId,
    exportedAt: new Date().toISOString(),
    entries,
  };

  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const header = new Uint8Array(1 + SALT_BYTES);
  header[0] = RECOVERY_BUNDLE_V2;
  header.set(salt, 1);
  const kek = await deriveKekFromHkdf(recoveryKeyRaw, salt, "syz-v2-space-recovery");
  const padded = padPayload(utf8Encode(JSON.stringify(payload)));

  try {
    const ct = new Uint8Array(
      await subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(bundleAadV2(spaceId, header)),
          tagLength: 128,
        },
        kek,
        toArrayBuffer(padded)
      )
    );
    const out = new Uint8Array(header.byteLength + IV_BYTES + ct.byteLength);
    out.set(header, 0);
    out.set(iv, header.byteLength);
    out.set(ct, header.byteLength + IV_BYTES);
    return out;
  } finally {
    padded.fill(0);
  }
}

function validateBundleEntries(spaceId: string, entries: unknown): asserts entries is SpaceRecoveryEntry[] {
  if (!Array.isArray(entries) || entries.length > MAX_BUNDLE_ENTRIES) {
    throw new SyzCryptoError("INVALID_FORMAT", "Recovery bundle entries must be a bounded array");
  }
  const seen = new Set<string>();
  for (const e of entries as unknown[]) {
    const entry = e as Partial<SpaceRecoveryEntry> | null;
    if (
      !entry ||
      typeof entry !== "object" ||
      (entry.scopeType !== "space" && entry.scopeType !== "circle") ||
      typeof entry.scopeId !== "string" ||
      entry.scopeId.length === 0 ||
      (entry.scopeType === "space" && entry.scopeId !== spaceId) ||
      typeof entry.keyEpoch !== "number" ||
      !Number.isSafeInteger(entry.keyEpoch) ||
      entry.keyEpoch < 1 ||
      typeof entry.rawKeyB64 !== "string"
    ) {
      throw new SyzCryptoError("INVALID_FORMAT", "Malformed recovery bundle entry");
    }
    const id = `${entry.scopeType}:${entry.scopeId}:${entry.keyEpoch}`;
    if (seen.has(id)) {
      throw new SyzCryptoError("INVALID_FORMAT", `Duplicate recovery bundle entry ${id}`);
    }
    seen.add(id);
  }
}

export async function importSpaceRecoveryBundle(
  spaceId: string,
  blob: Uint8Array,
  recoveryKeyRaw: Uint8Array,
  options?: { extractable?: boolean }
): Promise<
  { scopeType: ScopeType; scopeId: string; keyEpoch: number; key: CryptoKey }[]
> {
  const version = blob[0];
  if (
    blob.byteLength < 1 + SALT_BYTES + IV_BYTES + 16 ||
    (version !== RECOVERY_BUNDLE_V1 && version !== RECOVERY_BUNDLE_V2)
  ) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated space recovery bundle");
  }
  const header = blob.subarray(0, 1 + SALT_BYTES);
  const salt = blob.subarray(1, 1 + SALT_BYTES);
  const iv = blob.subarray(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES);
  const ct = blob.subarray(1 + SALT_BYTES + IV_BYTES);
  const kek = await deriveKekFromHkdf(
    recoveryKeyRaw,
    salt,
    version === RECOVERY_BUNDLE_V1 ? "syz-v1-space-recovery" : "syz-v2-space-recovery"
  );
  const aad =
    version === RECOVERY_BUNDLE_V1
      ? utf8Encode(`syz-v1-space-recovery|${spaceId}|${CIPHER_SUITE_V1}`)
      : bundleAadV2(spaceId, header);

  const subtle = getSubtle();
  let padded: Uint8Array;
  try {
    padded = new Uint8Array(
      await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: 128,
        },
        kek,
        toArrayBuffer(ct)
      )
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt space recovery bundle", {
      cause,
    });
  }

  let parsed: SpaceRecoveryPayload;
  try {
    parsed = JSON.parse(utf8Decode(unpadPayload(padded))) as SpaceRecoveryPayload;
  } catch (cause) {
    throw new SyzCryptoError("INVALID_FORMAT", "Space recovery bundle is not valid JSON", { cause });
  } finally {
    padded.fill(0);
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.v !== version ||
    parsed.cipherSuite !== CIPHER_SUITE_V1 ||
    parsed.spaceId !== spaceId
  ) {
    throw new SyzCryptoError("INVALID_FORMAT", "Space recovery bundle mismatch");
  }
  validateBundleEntries(spaceId, parsed.entries);

  const results: {
    scopeType: ScopeType;
    scopeId: string;
    keyEpoch: number;
    key: CryptoKey;
  }[] = [];
  for (const entry of parsed.entries) {
    let raw: Uint8Array;
    try {
      raw = fromBase64(entry.rawKeyB64);
    } catch (cause) {
      throw new SyzCryptoError("INVALID_FORMAT", "Recovery bundle key is not base64", { cause });
    }
    try {
      if (raw.byteLength !== 32) {
        throw new SyzCryptoError("INVALID_FORMAT", "Recovery bundle key must be 32 bytes");
      }
      const key = await subtle.importKey(
        "raw",
        toArrayBuffer(raw),
        { name: "AES-GCM", length: 256 },
        options?.extractable ?? false,
        ["encrypt", "decrypt"]
      );
      results.push({
        scopeType: entry.scopeType,
        scopeId: entry.scopeId,
        keyEpoch: entry.keyEpoch,
        key,
      });
    } finally {
      wipeBytes(raw);
    }
  }
  return results;
}
