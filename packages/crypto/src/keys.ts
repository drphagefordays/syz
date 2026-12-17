import {
  constantTimeEqual,
  decodeFields,
  encodeFields,
  fromBase64,
  getSubtle,
  randomBytes,
  toArrayBuffer,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "./encoding.ts";
import { padPayload, unpadPayload } from "./padding.ts";
import { CIPHER_SUITE_V1, type IdentityKeyPair, SyzCryptoError } from "./types.ts";

const RECOVERY_KEY_RAW_BYTES = 32;
const RECOVERY_CHECKSUM_BYTES = 3; // 32 + 3 = 35 bytes = 280 bits = 56 Crockford base32 chars
/** Legacy backup (read-only): JSON payload, `|` AAD, PBKDF2 310k, no user binding. */
const BACKUP_V1 = 1;
/** Legacy backup (read-only): binary PKCS#8 payload encrypted under AES-GCM. */
const BACKUP_V2 = 2;
/** Current backup (M-4): wraps each private key directly via WebCrypto wrapKey/unwrapKey. */
const BACKUP_V3 = 3;
const KDF_HKDF_SHA256 = 1;
const KDF_PBKDF2_SHA256 = 2;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const TAG_LENGTH_BITS = 128;
const V2_HEADER_BYTES = 1 + 1 + 4 + SALT_BYTES;
const LEGACY_PBKDF2_ITERATIONS = 310_000;
/**
 * PBKDF2-HMAC-SHA256 work factor for new passphrase backups. OWASP's Password
 * Storage Cheat Sheet (2023 revision) recommends 600,000 iterations for this PRF.
 */
export const PBKDF2_ITERATIONS = 600_000;
/** Bounds accepted when reading a v2 header (stops a hostile blob forcing a DoS-sized loop). */
const MIN_PBKDF2_ITERATIONS = 100_000;
const MAX_PBKDF2_ITERATIONS = 10_000_000;
/** Minimum passphrase length in Unicode code points after NFC normalization. */
export const MIN_PASSPHRASE_CHARS = 12;
/** HKDF input keying material must carry at least 256 bits (PRF output, recovery key). */
const MIN_IKM_BYTES = 32;
const MIN_SALT_BYTES = 16;

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export async function generateIdentityKeyPair(options?: {
  extractable?: boolean;
}): Promise<IdentityKeyPair> {
  const subtle = getSubtle();
  const extractable = options?.extractable ?? false;

  const enc = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    extractable,
    ["deriveKey", "deriveBits"]
  );
  const sig = await subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    extractable,
    ["sign", "verify"]
  );
  const encPubSpki = new Uint8Array(await subtle.exportKey("spki", enc.publicKey));
  const sigPubSpki = new Uint8Array(await subtle.exportKey("spki", sig.publicKey));

  return { enc, sig, encPubSpki, sigPubSpki };
}

export async function generateScopeKey(options?: {
  extractable?: boolean;
}): Promise<CryptoKey> {
  const subtle = getSubtle();
  return subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    options?.extractable ?? false,
    ["encrypt", "decrypt"]
  );
}

export async function generateRecoveryKey(): Promise<{
  raw: Uint8Array;
  formatted: string;
}> {
  const raw = randomBytes(RECOVERY_KEY_RAW_BYTES);
  const formatted = await formatRecoveryKey(raw);
  return { raw, formatted };
}

export async function formatRecoveryKey(raw: Uint8Array): Promise<string> {
  if (raw.byteLength !== RECOVERY_KEY_RAW_BYTES) {
    throw new SyzCryptoError("INVALID_RECOVERY_KEY", "Recovery key must be 32 bytes");
  }
  const digest = new Uint8Array(
    await getSubtle().digest("SHA-256", toArrayBuffer(raw))
  );
  const combined = new Uint8Array(RECOVERY_KEY_RAW_BYTES + RECOVERY_CHECKSUM_BYTES);
  combined.set(raw, 0);
  combined.set(digest.subarray(0, RECOVERY_CHECKSUM_BYTES), RECOVERY_KEY_RAW_BYTES);

  const encoded = encodeCrockford32(combined);
  const groups: string[] = [];
  for (let i = 0; i < encoded.length; i += 4) {
    groups.push(encoded.slice(i, i + 4));
  }
  return groups.join("-");
}

export async function parseRecoveryKey(input: string): Promise<Uint8Array> {
  const cleaned = input
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");

  if (cleaned.length !== 56) {
    throw new SyzCryptoError(
      "INVALID_RECOVERY_KEY",
      "Recovery key must contain 56 Crockford base32 characters"
    );
  }
  const combined = decodeCrockford32(cleaned);
  if (combined.byteLength !== RECOVERY_KEY_RAW_BYTES + RECOVERY_CHECKSUM_BYTES) {
    throw new SyzCryptoError("INVALID_RECOVERY_KEY", "Decoded recovery key length mismatch");
  }
  const raw = combined.slice(0, RECOVERY_KEY_RAW_BYTES);
  const expected = combined.subarray(RECOVERY_KEY_RAW_BYTES);
  const digest = new Uint8Array(
    await getSubtle().digest("SHA-256", toArrayBuffer(raw))
  );
  let diff = 0;
  for (let i = 0; i < RECOVERY_CHECKSUM_BYTES; i++) {
    diff |= (expected[i] ?? 0) ^ (digest[i] ?? 0);
  }
  if (diff !== 0) {
    throw new SyzCryptoError("INVALID_RECOVERY_KEY", "Recovery key checksum mismatch");
  }
  return raw;
}

function encodeCrockford32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD_ALPHABET[(value >>> (bits - 5)) & 31] ?? "";
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += CROCKFORD_ALPHABET[(value << (5 - bits)) & 31] ?? "";
  }
  return out;
}

function decodeCrockford32(encoded: string): Uint8Array {
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of encoded) {
    const idx = CROCKFORD_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new SyzCryptoError("INVALID_RECOVERY_KEY", `Invalid recovery key character: ${ch}`);
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export async function deriveKekFromHkdf(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string
): Promise<CryptoKey> {
  if (!(ikm instanceof Uint8Array) || ikm.byteLength < MIN_IKM_BYTES) {
    throw new SyzCryptoError(
      "WEAK_SECRET",
      `HKDF input keying material must be at least ${MIN_IKM_BYTES} bytes`
    );
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength < MIN_SALT_BYTES) {
    throw new SyzCryptoError("INVALID_INPUT", `HKDF salt must be at least ${MIN_SALT_BYTES} bytes`);
  }
  if (!info) {
    throw new SyzCryptoError("INVALID_INPUT", "HKDF info label must not be empty");
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey("raw", toArrayBuffer(ikm), "HKDF", false, [
    "deriveKey",
  ]);
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(utf8Encode(info)),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  );
}

export async function deriveKekFromPrf(
  prfOutput: Uint8Array,
  salt: Uint8Array
): Promise<CryptoKey> {
  return deriveKekFromHkdf(prfOutput, salt, "syz-v1-prf-kek");
}

export async function deriveKekFromRecoveryKey(
  recoveryRaw: Uint8Array,
  salt: Uint8Array
): Promise<CryptoKey> {
  return deriveKekFromHkdf(recoveryRaw, salt, "syz-v1-recovery-kek");
}

/** NFC-normalizes a passphrase so the same visible text always yields the same key. */
export function normalizePassphrase(passphrase: string): string {
  return passphrase.normalize("NFC");
}

/** Throws WEAK_SECRET unless the NFC-normalized passphrase has >= 12 code points. */
export function assertPassphraseStrength(passphrase: string): void {
  const chars = Array.from(normalizePassphrase(passphrase)).length;
  if (chars < MIN_PASSPHRASE_CHARS) {
    throw new SyzCryptoError(
      "WEAK_SECRET",
      `Passphrase must be at least ${MIN_PASSPHRASE_CHARS} characters`
    );
  }
}

async function pbkdf2Kek(
  secretBytes: Uint8Array,
  salt: Uint8Array,
  iterations: number
): Promise<CryptoKey> {
  if (!Number.isSafeInteger(iterations) || iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
    throw new SyzCryptoError("INVALID_INPUT", `PBKDF2 iteration count out of range: ${iterations}`);
  }
  if (salt.byteLength < MIN_SALT_BYTES) {
    throw new SyzCryptoError("INVALID_INPUT", `PBKDF2 salt must be at least ${MIN_SALT_BYTES} bytes`);
  }
  const subtle = getSubtle();
  const baseKey = await subtle.importKey("raw", toArrayBuffer(secretBytes), "PBKDF2", false, [
    "deriveKey",
  ]);
  return subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: toArrayBuffer(salt), iterations },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt", "wrapKey", "unwrapKey"]
  );
}

/**
 * Passphrase KDF fallback for devices lacking WebAuthn PRF. PBKDF2-SHA256 (not a
 * memory-hard KDF) so budget mobile browsers cannot OOM; see PBKDF2_ITERATIONS.
 * The passphrase is NFC-normalized first.
 */
export async function deriveKekFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const bytes = utf8Encode(normalizePassphrase(passphrase));
  try {
    return await pbkdf2Kek(bytes, salt, iterations);
  } finally {
    bytes.fill(0);
  }
}

export type BackupContext = "prf" | "recovery" | "passphrase";

const BACKUP_CONTEXTS: readonly BackupContext[] = ["prf", "recovery", "passphrase"];

interface SerializedIdentityV1 {
  v: 1;
  cipherSuite: typeof CIPHER_SUITE_V1;
  encPrivPkcs8: string;
  encPubSpki: string;
  sigPrivPkcs8: string;
  sigPubSpki: string;
}

export interface ExportIdentityBackupOptions {
  /** Server user id the backup belongs to; bound into the AAD so blobs cannot be swapped between accounts. */
  userId: string;
}

export interface ImportIdentityBackupOptions {
  /** Required for v2 backups (must equal the id used at export). */
  userId?: string;
  /** If given, the restored public keys must match these exactly (constant-time compare). */
  expectedEncPubSpki?: Uint8Array;
  expectedSigPubSpki?: Uint8Array;
}

function assertContext(context: BackupContext): void {
  if (!BACKUP_CONTEXTS.includes(context)) {
    throw new SyzCryptoError("INVALID_INPUT", `Unknown backup context: ${String(context)}`);
  }
}

function backupAadV2(context: BackupContext, userId: string, header: Uint8Array): Uint8Array {
  return encodeFields(["syz-v2-id-backup", context, CIPHER_SUITE_V1, userId, header]);
}

function backupAadV3(
  context: BackupContext,
  userId: string,
  header: Uint8Array,
  part: "enc" | "sig"
): Uint8Array {
  return encodeFields(["syz-v3-id-backup", context, CIPHER_SUITE_V1, userId, header, part]);
}

/**
 * Exports an extractable IdentityKeyPair (generated during signup) into an
 * authenticated v3 backup blob bound to `userId` using WebCrypto `wrapKey("pkcs8")`
 * so private key bytes never pass through JavaScript (M-4). After producing
 * backups, callers should drop the extractable instance and hold only the
 * non-extractable keys from importIdentityBackup.
 */
export async function exportIdentityBackup(
  identity: IdentityKeyPair,
  secret: Uint8Array | string,
  context: BackupContext,
  options: ExportIdentityBackupOptions
): Promise<Uint8Array> {
  assertContext(context);
  if (!options?.userId) {
    throw new SyzCryptoError("INVALID_INPUT", "Identity backups must be bound to a user id");
  }
  const subtle = getSubtle();
  const salt = randomBytes(SALT_BYTES);
  const ivEnc = randomBytes(IV_BYTES);
  const ivSig = randomBytes(IV_BYTES);

  const header = new Uint8Array(V2_HEADER_BYTES);
  header[0] = BACKUP_V3;
  let kek: CryptoKey;
  if (context === "passphrase") {
    if (typeof secret !== "string") {
      throw new SyzCryptoError("INVALID_INPUT", "Passphrase backup requires a string secret");
    }
    assertPassphraseStrength(secret);
    header[1] = KDF_PBKDF2_SHA256;
    new DataView(header.buffer).setUint32(2, PBKDF2_ITERATIONS, false);
    kek = await deriveKekFromPassphrase(secret, salt, PBKDF2_ITERATIONS);
  } else {
    if (!(secret instanceof Uint8Array)) {
      throw new SyzCryptoError("INVALID_INPUT", `${context} backup requires a Uint8Array secret`);
    }
    header[1] = KDF_HKDF_SHA256;
    kek = await deriveKekFromHkdf(secret, salt, `syz-v3-${context}-kek`);
  }
  header.set(salt, 6);

  const [wrappedEncBuf, wrappedSigBuf] = await Promise.all([
    subtle.wrapKey("pkcs8", identity.enc.privateKey, kek, {
      name: "AES-GCM",
      iv: toArrayBuffer(ivEnc),
      additionalData: toArrayBuffer(backupAadV3(context, options.userId, header, "enc")),
      tagLength: TAG_LENGTH_BITS,
    }),
    subtle.wrapKey("pkcs8", identity.sig.privateKey, kek, {
      name: "AES-GCM",
      iv: toArrayBuffer(ivSig),
      additionalData: toArrayBuffer(backupAadV3(context, options.userId, header, "sig")),
      tagLength: TAG_LENGTH_BITS,
    }),
  ]);
  const body = encodeFields([
    CIPHER_SUITE_V1,
    ivEnc,
    new Uint8Array(wrappedEncBuf),
    identity.encPubSpki,
    ivSig,
    new Uint8Array(wrappedSigBuf),
    identity.sigPubSpki,
  ]);
  const out = new Uint8Array(V2_HEADER_BYTES + body.byteLength);
  out.set(header, 0);
  out.set(body, V2_HEADER_BYTES);
  return out;
}

/** Reads the backup header without decrypting (for UI hints such as "legacy backup"). */
export function describeIdentityBackup(
  blob: Uint8Array
): { version: 1 | 2 | 3; kdf: "hkdf" | "pbkdf2"; iterations: number | null } {
  if (blob[0] === BACKUP_V1) {
    return { version: 1, kdf: "hkdf", iterations: null };
  }
  if ((blob[0] === BACKUP_V2 || blob[0] === BACKUP_V3) && blob.byteLength >= V2_HEADER_BYTES) {
    const version = blob[0] as 2 | 3;
    const iterations = new DataView(blob.buffer, blob.byteOffset + 2, 4).getUint32(0, false);
    return blob[1] === KDF_PBKDF2_SHA256
      ? { version, kdf: "pbkdf2", iterations }
      : { version, kdf: "hkdf", iterations: null };
  }
  throw new SyzCryptoError("INVALID_FORMAT", "Unsupported identity backup version");
}

async function decryptOrThrow(
  kek: CryptoKey,
  iv: Uint8Array,
  aad: Uint8Array,
  ct: Uint8Array
): Promise<Uint8Array> {
  try {
    return new Uint8Array(
      await getSubtle().decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: TAG_LENGTH_BITS,
        },
        kek,
        toArrayBuffer(ct)
      )
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt identity backup", {
      cause,
    });
  }
}

/**
 * Restores an IdentityKeyPair from an encrypted backup blob (v2, or legacy v1).
 * Private keys are ALWAYS re-imported with extractable = false, the key pairs are
 * checked for consistency, and (when given) the public keys must equal the
 * account's registered keys.
 */
export async function importIdentityBackup(
  blob: Uint8Array,
  secret: Uint8Array | string,
  context: BackupContext,
  options: ImportIdentityBackupOptions = {}
): Promise<IdentityKeyPair> {
  assertContext(context);
  let encPrivBytes: Uint8Array;
  let encPubSpki: Uint8Array;
  let sigPrivBytes: Uint8Array;
  let sigPubSpki: Uint8Array;
  const toWipe: Uint8Array[] = [];

  try {
    if (blob[0] === BACKUP_V3) {
      if (blob.byteLength < V2_HEADER_BYTES + 16) {
        throw new SyzCryptoError("INVALID_FORMAT", "Truncated identity backup");
      }
      if (!options.userId) {
        throw new SyzCryptoError("INVALID_INPUT", "v3 identity backups require the account user id");
      }
      const header = blob.subarray(0, V2_HEADER_BYTES);
      const kdf = header[1];
      const iterations = new DataView(blob.buffer, blob.byteOffset + 2, 4).getUint32(0, false);
      const salt = blob.subarray(6, V2_HEADER_BYTES);
      let kek: CryptoKey;
      if (context === "passphrase") {
        if (typeof secret !== "string" || kdf !== KDF_PBKDF2_SHA256) {
          throw new SyzCryptoError(
            "INVALID_INPUT",
            "Passphrase backup requires a string secret and PBKDF2 header"
          );
        }
        kek = await deriveKekFromPassphrase(secret, salt, iterations);
      } else {
        if (!(secret instanceof Uint8Array) || kdf !== KDF_HKDF_SHA256) {
          throw new SyzCryptoError(
            "INVALID_INPUT",
            `${context} backup requires a Uint8Array secret and HKDF header`
          );
        }
        kek = await deriveKekFromHkdf(secret, salt, `syz-v3-${context}-kek`);
      }
      let fields: Uint8Array[];
      try {
        fields = decodeFields(blob.subarray(V2_HEADER_BYTES), 7);
      } catch (cause) {
        throw new SyzCryptoError("INVALID_FORMAT", "Malformed identity backup payload", { cause });
      }
      if (utf8Decode(fields[0]!) !== CIPHER_SUITE_V1) {
        throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", "Unsupported identity cipher suite");
      }
      const ivEnc = fields[1]!;
      const wrappedEnc = fields[2]!;
      encPubSpki = fields[3]!.slice();
      const ivSig = fields[4]!;
      const wrappedSig = fields[5]!;
      sigPubSpki = fields[6]!.slice();
      if (ivEnc.byteLength !== IV_BYTES || ivSig.byteLength !== IV_BYTES) {
        throw new SyzCryptoError("INVALID_FORMAT", "Malformed IV in identity backup");
      }
      if (
        (options.expectedEncPubSpki && !constantTimeEqual(encPubSpki, options.expectedEncPubSpki)) ||
        (options.expectedSigPubSpki && !constantTimeEqual(sigPubSpki, options.expectedSigPubSpki))
      ) {
        throw new SyzCryptoError(
          "KEY_MISMATCH",
          "Backup holds different public keys than this account has registered"
        );
      }
      const subtle = getSubtle();
      let encPriv: CryptoKey;
      let sigPriv: CryptoKey;
      try {
        [encPriv, sigPriv] = await Promise.all([
          subtle.unwrapKey(
            "pkcs8",
            toArrayBuffer(wrappedEnc),
            kek,
            {
              name: "AES-GCM",
              iv: toArrayBuffer(ivEnc),
              additionalData: toArrayBuffer(backupAadV3(context, options.userId, header, "enc")),
              tagLength: TAG_LENGTH_BITS,
            },
            { name: "ECDH", namedCurve: "P-256" },
            false,
            ["deriveKey", "deriveBits"]
          ),
          subtle.unwrapKey(
            "pkcs8",
            toArrayBuffer(wrappedSig),
            kek,
            {
              name: "AES-GCM",
              iv: toArrayBuffer(ivSig),
              additionalData: toArrayBuffer(backupAadV3(context, options.userId, header, "sig")),
              tagLength: TAG_LENGTH_BITS,
            },
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["sign"]
          ),
        ]);
      } catch (cause) {
        throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt identity backup", {
          cause,
        });
      }
      const [encPub, sigPub] = await Promise.all([
        importPublicEncKey(encPubSpki),
        importPublicSigKey(sigPubSpki),
      ]);
      const identity: IdentityKeyPair = {
        enc: { privateKey: encPriv, publicKey: encPub },
        sig: { privateKey: sigPriv, publicKey: sigPub },
        encPubSpki,
        sigPubSpki,
      };
      await assertIdentityConsistent(identity);
      return identity;
    } else if (blob[0] === BACKUP_V2) {
      if (blob.byteLength < V2_HEADER_BYTES + IV_BYTES + 16) {
        throw new SyzCryptoError("INVALID_FORMAT", "Truncated identity backup");
      }
      if (!options.userId) {
        throw new SyzCryptoError("INVALID_INPUT", "v2 identity backups require the account user id");
      }
      const header = blob.subarray(0, V2_HEADER_BYTES);
      const kdf = header[1];
      const iterations = new DataView(blob.buffer, blob.byteOffset + 2, 4).getUint32(0, false);
      const salt = blob.subarray(6, V2_HEADER_BYTES);
      const iv = blob.subarray(V2_HEADER_BYTES, V2_HEADER_BYTES + IV_BYTES);
      const ct = blob.subarray(V2_HEADER_BYTES + IV_BYTES);
      let kek: CryptoKey;
      if (context === "passphrase") {
        if (typeof secret !== "string" || kdf !== KDF_PBKDF2_SHA256) {
          throw new SyzCryptoError("INVALID_INPUT", "Passphrase backup requires a string secret and PBKDF2 header");
        }
        kek = await deriveKekFromPassphrase(secret, salt, iterations);
      } else {
        if (!(secret instanceof Uint8Array) || kdf !== KDF_HKDF_SHA256) {
          throw new SyzCryptoError("INVALID_INPUT", `${context} backup requires a Uint8Array secret and HKDF header`);
        }
        kek = await deriveKekFromHkdf(secret, salt, `syz-v2-${context}-kek`);
      }
      const padded = await decryptOrThrow(kek, iv, backupAadV2(context, options.userId, header), ct);
      toWipe.push(padded);
      const framed = unpadPayload(padded);
      toWipe.push(framed);
      let fields: Uint8Array[];
      try {
        fields = decodeFields(framed, 5);
      } catch (cause) {
        throw new SyzCryptoError("INVALID_FORMAT", "Malformed identity backup payload", { cause });
      }
      if (utf8Decode(fields[0]!) !== CIPHER_SUITE_V1) {
        throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", "Unsupported identity cipher suite");
      }
      encPrivBytes = fields[1]!;
      encPubSpki = fields[2]!.slice();
      sigPrivBytes = fields[3]!;
      sigPubSpki = fields[4]!.slice();
    } else if (blob[0] === BACKUP_V1) {
      if (blob.byteLength < 1 + SALT_BYTES + IV_BYTES + 16) {
        throw new SyzCryptoError("INVALID_FORMAT", "Truncated identity backup");
      }
      const salt = blob.subarray(1, 1 + SALT_BYTES);
      const iv = blob.subarray(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES);
      const ct = blob.subarray(1 + SALT_BYTES + IV_BYTES);
      let kek: CryptoKey;
      if (context === "passphrase") {
        if (typeof secret !== "string") {
          throw new SyzCryptoError("INVALID_INPUT", "Passphrase backup requires a string secret");
        }
        // v1 used the raw (non-normalized) UTF-8 bytes; keep that for compatibility.
        const raw = utf8Encode(secret);
        try {
          kek = await pbkdf2Kek(raw, salt, LEGACY_PBKDF2_ITERATIONS);
        } finally {
          raw.fill(0);
        }
      } else if (secret instanceof Uint8Array) {
        kek =
          context === "prf"
            ? await deriveKekFromPrf(secret, salt)
            : await deriveKekFromRecoveryKey(secret, salt);
      } else {
        throw new SyzCryptoError("INVALID_INPUT", `${context} backup requires a Uint8Array secret`);
      }
      const aad = utf8Encode(`syz-v1-id-backup|${context}|${CIPHER_SUITE_V1}`);
      const padded = await decryptOrThrow(kek, iv, aad, ct);
      toWipe.push(padded);
      const parsed = JSON.parse(utf8Decode(unpadPayload(padded))) as SerializedIdentityV1;
      if (parsed.v !== 1 || parsed.cipherSuite !== CIPHER_SUITE_V1) {
        throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", "Unsupported identity cipher suite");
      }
      encPrivBytes = fromBase64(parsed.encPrivPkcs8);
      encPubSpki = fromBase64(parsed.encPubSpki);
      sigPrivBytes = fromBase64(parsed.sigPrivPkcs8);
      sigPubSpki = fromBase64(parsed.sigPubSpki);
      toWipe.push(encPrivBytes, sigPrivBytes);
    } else {
      throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated identity backup");
    }

    if (
      (options.expectedEncPubSpki && !constantTimeEqual(encPubSpki, options.expectedEncPubSpki)) ||
      (options.expectedSigPubSpki && !constantTimeEqual(sigPubSpki, options.expectedSigPubSpki))
    ) {
      throw new SyzCryptoError(
        "KEY_MISMATCH",
        "Backup holds different public keys than this account has registered"
      );
    }

    const subtle = getSubtle();
    const [encPriv, encPub, sigPriv, sigPub] = await Promise.all([
      subtle.importKey(
        "pkcs8",
        toArrayBuffer(encPrivBytes),
        { name: "ECDH", namedCurve: "P-256" },
        false,
        ["deriveKey", "deriveBits"]
      ),
      importPublicEncKey(encPubSpki),
      subtle.importKey(
        "pkcs8",
        toArrayBuffer(sigPrivBytes),
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"]
      ),
      importPublicSigKey(sigPubSpki),
    ]);

    const identity: IdentityKeyPair = {
      enc: { privateKey: encPriv, publicKey: encPub },
      sig: { privateKey: sigPriv, publicKey: sigPub },
      encPubSpki,
      sigPubSpki,
    };
    await assertIdentityConsistent(identity);
    return identity;
  } finally {
    wipeBytes(...toWipe);
  }
}

/**
 * Proves each private key matches its public key: an ECDSA sign/verify round
 * trip, and ECDH agreement with a fresh ephemeral key computed from both sides.
 */
export async function assertIdentityConsistent(identity: IdentityKeyPair): Promise<void> {
  const subtle = getSubtle();
  const probe = randomBytes(32);
  const sig = await subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    identity.sig.privateKey,
    toArrayBuffer(probe)
  );
  const sigOk = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    identity.sig.publicKey,
    sig,
    toArrayBuffer(probe)
  );
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, [
    "deriveBits",
  ]);
  const a = new Uint8Array(
    await subtle.deriveBits({ name: "ECDH", public: eph.publicKey }, identity.enc.privateKey, 256)
  );
  const b = new Uint8Array(
    await subtle.deriveBits({ name: "ECDH", public: identity.enc.publicKey }, eph.privateKey, 256)
  );
  const encOk = constantTimeEqual(a, b);
  wipeBytes(a, b);
  if (!sigOk || !encOk) {
    throw new SyzCryptoError("KEY_MISMATCH", "Identity private keys do not match their public keys");
  }
}

export async function importPublicEncKey(spki: Uint8Array): Promise<CryptoKey> {
  return getSubtle().importKey(
    "spki",
    toArrayBuffer(spki),
    { name: "ECDH", namedCurve: "P-256" },
    true,
    []
  );
}

export async function importPublicSigKey(spki: Uint8Array): Promise<CryptoKey> {
  return getSubtle().importKey(
    "spki",
    toArrayBuffer(spki),
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
}
