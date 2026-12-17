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
/** Legacy (read-only): framed AAD, JSON raw keys encrypted under AES-GCM. */
const RECOVERY_BUNDLE_V2 = 2;
/** Current (M-4): wraps each scope key directly via WebCrypto wrapKey("raw")/unwrapKey. */
const RECOVERY_BUNDLE_V3 = 3;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const MAX_BUNDLE_ENTRIES = 10_000;

interface SpaceRecoveryEntryV3 {
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  ivB64: string;
  wrappedKeyB64: string;
}

interface SpaceRecoveryPayloadV3 {
  v: 3;
  cipherSuite: typeof CIPHER_SUITE_V1;
  spaceId: string;
  exportedAt: string;
  entries: SpaceRecoveryEntryV3[];
}

function bundleAadV2(spaceId: string, header: Uint8Array): Uint8Array {
  return encodeFields(["syz-v2-space-recovery", spaceId, CIPHER_SUITE_V1, header]);
}

/**
 * Each entry is wrapped on its own, so the AAD also binds the entry's position and the
 * total count: dropping, duplicating or reordering entries breaks every tag, which keeps
 * the whole-list integrity that v2's single ciphertext had.
 */
function bundleEntryAadV3(
  spaceId: string,
  header: Uint8Array,
  scopeType: ScopeType,
  scopeId: string,
  keyEpoch: number,
  index: number,
  count: number
): Uint8Array {
  return encodeFields([
    "syz-v3-space-recovery-entry",
    spaceId,
    CIPHER_SUITE_V1,
    header,
    scopeType,
    scopeId,
    keyEpoch,
    index,
    count,
  ]);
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
  if (extractableKeys.length === 0 || extractableKeys.length > MAX_BUNDLE_ENTRIES) {
    throw new SyzCryptoError("INVALID_INPUT", "A recovery bundle needs 1 to 10,000 keys");
  }
  const count = extractableKeys.length;
  const subtle = getSubtle();
  const salt = randomBytes(SALT_BYTES);
  const header = new Uint8Array(1 + SALT_BYTES);
  header[0] = RECOVERY_BUNDLE_V3;
  header.set(salt, 1);
  const kek = await deriveKekFromHkdf(recoveryKeyRaw, salt, "syz-v3-space-recovery");

  const seen = new Set<string>();
  const entries: SpaceRecoveryEntryV3[] = [];
  for (const [index, item] of extractableKeys.entries()) {
    if (
      (item.scopeType !== "space" && item.scopeType !== "circle") ||
      !item.scopeId ||
      (item.scopeType === "space" && item.scopeId !== spaceId) ||
      !Number.isSafeInteger(item.keyEpoch) ||
      item.keyEpoch < 1
    ) {
      throw new SyzCryptoError("INVALID_FORMAT", "Malformed recovery bundle entry");
    }
    const id = `${item.scopeType}:${item.scopeId}:${item.keyEpoch}`;
    if (seen.has(id)) {
      throw new SyzCryptoError("INVALID_FORMAT", `Duplicate recovery bundle entry ${id}`);
    }
    seen.add(id);
    const iv = randomBytes(IV_BYTES);
    const wrapped = new Uint8Array(
      await subtle.wrapKey("raw", item.key, kek, {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(
          bundleEntryAadV3(spaceId, header, item.scopeType, item.scopeId, item.keyEpoch, index, count)
        ),
        tagLength: 128,
      })
    );
    entries.push({
      scopeType: item.scopeType,
      scopeId: item.scopeId,
      keyEpoch: item.keyEpoch,
      ivB64: toBase64(iv),
      wrappedKeyB64: toBase64(wrapped),
    });
  }

  const payload: SpaceRecoveryPayloadV3 = {
    v: 3,
    cipherSuite: CIPHER_SUITE_V1,
    spaceId,
    exportedAt: new Date().toISOString(),
    entries,
  };
  const body = utf8Encode(JSON.stringify(payload));
  const out = new Uint8Array(header.byteLength + body.byteLength);
  out.set(header, 0);
  out.set(body, header.byteLength);
  return out;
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
  if (version === RECOVERY_BUNDLE_V3) {
    if (blob.byteLength < 1 + SALT_BYTES + 2) {
      throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated space recovery bundle");
    }
    const header = blob.subarray(0, 1 + SALT_BYTES);
    const salt = blob.subarray(1, 1 + SALT_BYTES);
    const kek = await deriveKekFromHkdf(recoveryKeyRaw, salt, "syz-v3-space-recovery");
    let parsed: SpaceRecoveryPayloadV3;
    try {
      parsed = JSON.parse(utf8Decode(blob.subarray(1 + SALT_BYTES))) as SpaceRecoveryPayloadV3;
    } catch (cause) {
      throw new SyzCryptoError("INVALID_FORMAT", "Space recovery bundle is not valid JSON", {
        cause,
      });
    }
    if (
      !parsed ||
      typeof parsed !== "object" ||
      parsed.v !== 3 ||
      parsed.cipherSuite !== CIPHER_SUITE_V1 ||
      !Array.isArray(parsed.entries) ||
      parsed.entries.length === 0 ||
      parsed.entries.length > MAX_BUNDLE_ENTRIES
    ) {
      throw new SyzCryptoError("INVALID_FORMAT", "Space recovery bundle mismatch");
    }
    if (parsed.spaceId !== spaceId) {
      throw new SyzCryptoError("DECRYPTION_FAILED", "Space recovery bundle belongs to another space");
    }
    const subtle = getSubtle();
    const seen = new Set<string>();
    const results: {
      scopeType: ScopeType;
      scopeId: string;
      keyEpoch: number;
      key: CryptoKey;
    }[] = [];
    const count = parsed.entries.length;
    for (const [index, entry] of parsed.entries.entries()) {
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
        typeof entry.ivB64 !== "string" ||
        typeof entry.wrappedKeyB64 !== "string"
      ) {
        throw new SyzCryptoError("INVALID_FORMAT", "Malformed recovery bundle entry");
      }
      const id = `${entry.scopeType}:${entry.scopeId}:${entry.keyEpoch}`;
      if (seen.has(id)) {
        throw new SyzCryptoError("INVALID_FORMAT", `Duplicate recovery bundle entry ${id}`);
      }
      seen.add(id);
      let iv: Uint8Array;
      let wrapped: Uint8Array;
      try {
        iv = fromBase64(entry.ivB64);
        wrapped = fromBase64(entry.wrappedKeyB64);
      } catch (cause) {
        throw new SyzCryptoError("INVALID_FORMAT", "Recovery bundle key is not base64", { cause });
      }
      if (iv.byteLength !== IV_BYTES || wrapped.byteLength !== 48) {
        throw new SyzCryptoError("INVALID_FORMAT", "Malformed wrapped key in recovery bundle");
      }
      let key: CryptoKey;
      try {
        key = await subtle.unwrapKey(
          "raw",
          toArrayBuffer(wrapped),
          kek,
          {
            name: "AES-GCM",
            iv: toArrayBuffer(iv),
            additionalData: toArrayBuffer(
              bundleEntryAadV3(
                spaceId,
                header,
                entry.scopeType,
                entry.scopeId,
                entry.keyEpoch,
                index,
                count
              )
            ),
            tagLength: 128,
          },
          { name: "AES-GCM", length: 256 },
          options?.extractable ?? false,
          ["encrypt", "decrypt"]
        );
      } catch (cause) {
        throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt space recovery bundle", {
          cause,
        });
      }
      results.push({
        scopeType: entry.scopeType,
        scopeId: entry.scopeId,
        keyEpoch: entry.keyEpoch,
        key,
      });
    }
    return results;
  }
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
