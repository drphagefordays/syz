import {
  encodeFields,
  getSubtle,
  randomBytes,
  toArrayBuffer,
  utf8Decode,
  utf8Encode,
  wipeBytes,
} from "./encoding.ts";
import { MAX_PLAINTEXT_BYTES, padPayload, unpadPayload } from "./padding.ts";
import { CIPHER_SUITE_V1, type PayloadAadMeta, SyzCryptoError } from "./types.ts";

/** Legacy format: AAD is the `|`-joined v1 string. Read-only. */
const PAYLOAD_V1 = 1;
/** Current format: AAD is length-prefixed and binds the key scope and optional context. */
const PAYLOAD_V2 = 2;
const IV_BYTES = 12;
/** AES-GCM tag length in bits. WebCrypto defaults to 128; stated explicitly so it can never shrink. */
const TAG_LENGTH_BITS = 128;
const MAX_CIPHERTEXT_BYTES = 1 + IV_BYTES + MAX_PLAINTEXT_BYTES + 4 + 256 + 16;

function assertSuite(meta: PayloadAadMeta): typeof CIPHER_SUITE_V1 {
  const suite = meta.cipherSuite ?? CIPHER_SUITE_V1;
  if (suite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", `Unsupported suite: ${String(suite)}`);
  }
  return suite;
}

function assertMeta(meta: PayloadAadMeta): void {
  if (!meta.spaceId || !meta.entityId || !meta.entityType) {
    throw new SyzCryptoError("INVALID_INPUT", "Payload AAD requires spaceId, entityType and entityId");
  }
  if (!Number.isSafeInteger(meta.keyEpoch) || meta.keyEpoch < 1) {
    throw new SyzCryptoError("INVALID_INPUT", `Invalid key epoch: ${meta.keyEpoch}`);
  }
}

/** v1 AAD (legacy, read-only). `|` framing is ambiguous for arbitrary strings; kept for old rows. */
export function buildAad(meta: PayloadAadMeta): Uint8Array {
  const suite = meta.cipherSuite ?? CIPHER_SUITE_V1;
  return utf8Encode(
    `syz-v1|${meta.spaceId}|${meta.entityType}|${meta.entityId}|${meta.keyEpoch}|${suite}`
  );
}

/** v2 AAD: unambiguous framing that also binds the key scope and optional context. */
export function buildAadV2(meta: PayloadAadMeta): Uint8Array {
  if (!meta.scopeType || !meta.scopeId) {
    throw new SyzCryptoError("INVALID_INPUT", "v2 payload AAD requires scopeType and scopeId");
  }
  return encodeFields([
    "syz-v2-payload",
    meta.cipherSuite ?? CIPHER_SUITE_V1,
    meta.spaceId,
    meta.scopeType,
    meta.scopeId,
    meta.entityType,
    meta.entityId,
    meta.keyEpoch,
    meta.context ?? "",
  ]);
}

/**
 * Encrypts any JSON-serializable object with 256-byte bucket padding,
 * random 96-bit IV, and domain-bound AES-256-GCM AAD (v2).
 * Binary format: version(1)=2 || iv(12) || ciphertext_with_tag
 */
export async function encryptPayload<T>(
  scopeKey: CryptoKey,
  plaintext: T,
  meta: PayloadAadMeta
): Promise<Uint8Array> {
  const suite = assertSuite(meta);
  assertMeta(meta);
  const iv = randomBytes(IV_BYTES);
  const aad = buildAadV2({ ...meta, cipherSuite: suite });
  const encoded = utf8Encode(JSON.stringify(plaintext));
  const padded = padPayload(encoded);

  try {
    const ct = new Uint8Array(
      await getSubtle().encrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: TAG_LENGTH_BITS,
        },
        scopeKey,
        toArrayBuffer(padded)
      )
    );
    const out = new Uint8Array(1 + IV_BYTES + ct.byteLength);
    out[0] = PAYLOAD_V2;
    out.set(iv, 1);
    out.set(ct, 1 + IV_BYTES);
    return out;
  } finally {
    wipeBytes(encoded, padded);
  }
}

export async function decryptPayload<T>(
  scopeKey: CryptoKey,
  ciphertext: Uint8Array,
  meta: PayloadAadMeta
): Promise<T> {
  const suite = assertSuite(meta);
  assertMeta(meta);
  const version = ciphertext[0];
  if (
    ciphertext.byteLength < 1 + IV_BYTES + 16 ||
    ciphertext.byteLength > MAX_CIPHERTEXT_BYTES ||
    (version !== PAYLOAD_V1 && version !== PAYLOAD_V2)
  ) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated ciphertext payload");
  }
  const iv = ciphertext.subarray(1, 1 + IV_BYTES);
  const ct = ciphertext.subarray(1 + IV_BYTES);
  const aad =
    version === PAYLOAD_V1
      ? buildAad({ ...meta, cipherSuite: suite })
      : buildAadV2({ ...meta, cipherSuite: suite });

  let padded: Uint8Array;
  try {
    padded = new Uint8Array(
      await getSubtle().decrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(aad),
          tagLength: TAG_LENGTH_BITS,
        },
        scopeKey,
        toArrayBuffer(ct)
      )
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Payload authentication or decryption failed", {
      cause,
    });
  }

  const body = unpadPayload(padded);
  try {
    return JSON.parse(utf8Decode(body)) as T;
  } catch (cause) {
    throw new SyzCryptoError("INVALID_FORMAT", "Decrypted payload is not valid JSON", { cause });
  } finally {
    wipeBytes(padded, body);
  }
}
