import { fromBase64, getSubtle, randomBytes, toArrayBuffer, toBase64, utf8Decode, utf8Encode } from "./encoding.ts";
import { padPayload, unpadPayload } from "./padding.ts";
import { CIPHER_SUITE_V1, type IdentityKeyPair, SyzCryptoError } from "./types.ts";

const RECOVERY_KEY_RAW_BYTES = 32;
const RECOVERY_CHECKSUM_BYTES = 3; // 32 + 3 = 35 bytes = 280 bits = 56 Crockford base32 chars
const BACKUP_VERSION = 1;
const SALT_BYTES = 32;
const IV_BYTES = 12;
const DEFAULT_PBKDF2_ITERATIONS = 310_000;

const CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export async function generateIdentityKeyPair(options?: {
  extractable?: boolean;
}): Promise<IdentityKeyPair> {
  const subtle = getSubtle();
  const extractable = options?.extractable ?? false;

  const enc = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    extractable,
    ["deriveBits"]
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
    ["encrypt", "decrypt"]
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

/**
 * Low-RAM-safe passphrase KDF fallback for older devices lacking WebAuthn PRF.
 * Uses PBKDF2-SHA256 so budget mobile browsers cannot OOM.
 */
export async function deriveKekFromPassphrase(
  passphrase: string,
  salt: Uint8Array,
  iterations = DEFAULT_PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    toArrayBuffer(utf8Encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return subtle.deriveKey(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      iterations,
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export type BackupContext = "prf" | "recovery" | "passphrase";

interface SerializedIdentity {
  v: 1;
  cipherSuite: typeof CIPHER_SUITE_V1;
  encPrivPkcs8: string;
  encPubSpki: string;
  sigPrivPkcs8: string;
  sigPubSpki: string;
}

/**
 * Exports an extractable IdentityKeyPair (generated during signup) into an
 * authenticated, 256-byte padded backup blob. After producing backups, callers
 * should drop the extractable instance and call importIdentityBackup to hold
 * non-extractable keys in memory.
 */
export async function exportIdentityBackup(
  identity: IdentityKeyPair,
  secret: Uint8Array | string,
  context: BackupContext
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const encPriv = new Uint8Array(await subtle.exportKey("pkcs8", identity.enc.privateKey));
  const sigPriv = new Uint8Array(await subtle.exportKey("pkcs8", identity.sig.privateKey));

  const payload: SerializedIdentity = {
    v: 1,
    cipherSuite: CIPHER_SUITE_V1,
    encPrivPkcs8: toBase64(encPriv),
    encPubSpki: toBase64(identity.encPubSpki),
    sigPrivPkcs8: toBase64(sigPriv),
    sigPubSpki: toBase64(identity.sigPubSpki),
  };

  const salt = randomBytes(SALT_BYTES);
  const iv = randomBytes(IV_BYTES);
  const kek = await deriveBackupKek(secret, salt, context);
  const padded = padPayload(utf8Encode(JSON.stringify(payload)));
  const aad = utf8Encode(`syz-v1-id-backup|${context}|${CIPHER_SUITE_V1}`);

  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      kek,
      toArrayBuffer(padded)
    )
  );

  const out = new Uint8Array(1 + SALT_BYTES + IV_BYTES + ct.byteLength);
  out[0] = BACKUP_VERSION;
  out.set(salt, 1);
  out.set(iv, 1 + SALT_BYTES);
  out.set(ct, 1 + SALT_BYTES + IV_BYTES);
  return out;
}

/**
 * Restores an IdentityKeyPair from an encrypted backup blob.
 * Private keys are ALWAYS re-imported with extractable = false.
 */
export async function importIdentityBackup(
  blob: Uint8Array,
  secret: Uint8Array | string,
  context: BackupContext
): Promise<IdentityKeyPair> {
  if (blob.byteLength < 1 + SALT_BYTES + IV_BYTES + 16 || blob[0] !== BACKUP_VERSION) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated identity backup");
  }
  const salt = blob.subarray(1, 1 + SALT_BYTES);
  const iv = blob.subarray(1 + SALT_BYTES, 1 + SALT_BYTES + IV_BYTES);
  const ct = blob.subarray(1 + SALT_BYTES + IV_BYTES);
  const kek = await deriveBackupKek(secret, salt, context);
  const aad = utf8Encode(`syz-v1-id-backup|${context}|${CIPHER_SUITE_V1}`);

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
    throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to decrypt identity backup", {
      cause,
    });
  }

  const parsed = JSON.parse(utf8Decode(unpadPayload(padded))) as SerializedIdentity;
  if (parsed.v !== 1 || parsed.cipherSuite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", "Unsupported identity cipher suite");
  }

  const encPrivBytes = fromBase64(parsed.encPrivPkcs8);
  const encPubSpki = fromBase64(parsed.encPubSpki);
  const sigPrivBytes = fromBase64(parsed.sigPrivPkcs8);
  const sigPubSpki = fromBase64(parsed.sigPubSpki);

  const [encPriv, encPub, sigPriv, sigPub] = await Promise.all([
    subtle.importKey(
      "pkcs8",
      toArrayBuffer(encPrivBytes),
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"]
    ),
    subtle.importKey(
      "spki",
      toArrayBuffer(encPubSpki),
      { name: "ECDH", namedCurve: "P-256" },
      true,
      []
    ),
    subtle.importKey(
      "pkcs8",
      toArrayBuffer(sigPrivBytes),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    ),
    subtle.importKey(
      "spki",
      toArrayBuffer(sigPubSpki),
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"]
    ),
  ]);

  return {
    enc: { privateKey: encPriv, publicKey: encPub },
    sig: { privateKey: sigPriv, publicKey: sigPub },
    encPubSpki,
    sigPubSpki,
  };
}

async function deriveBackupKek(
  secret: Uint8Array | string,
  salt: Uint8Array,
  context: BackupContext
): Promise<CryptoKey> {
  if (context === "passphrase") {
    if (typeof secret !== "string") {
      throw new SyzCryptoError("INVALID_FORMAT", "Passphrase backup requires string secret");
    }
    return deriveKekFromPassphrase(secret, salt);
  }
  if (!(secret instanceof Uint8Array)) {
    throw new SyzCryptoError("INVALID_FORMAT", `${context} backup requires Uint8Array secret`);
  }
  return context === "prf"
    ? deriveKekFromPrf(secret, salt)
    : deriveKekFromRecoveryKey(secret, salt);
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
