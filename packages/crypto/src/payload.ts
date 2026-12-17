import { getSubtle, randomBytes, toArrayBuffer, utf8Decode, utf8Encode } from "./encoding.ts";
import { padPayload, unpadPayload } from "./padding.ts";
import { CIPHER_SUITE_V1, type PayloadAadMeta, SyzCryptoError } from "./types.ts";

const PAYLOAD_VERSION = 1;
const IV_BYTES = 12;

export function buildAad(meta: PayloadAadMeta): Uint8Array {
  const suite = meta.cipherSuite ?? CIPHER_SUITE_V1;
  return utf8Encode(
    `syz-v1|${meta.spaceId}|${meta.entityType}|${meta.entityId}|${meta.keyEpoch}|${suite}`
  );
}

/**
 * Encrypts any JSON-serializable object with 256-byte bucket padding,
 * random 96-bit IV, and domain-bound AES-256-GCM AAD.
 * Binary format: version(1) || iv(12) || ciphertext_with_tag
 */
export async function encryptPayload<T>(
  scopeKey: CryptoKey,
  plaintext: T,
  meta: PayloadAadMeta
): Promise<Uint8Array> {
  const suite = meta.cipherSuite ?? CIPHER_SUITE_V1;
  if (suite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", `Unsupported suite: ${suite}`);
  }
  const iv = randomBytes(IV_BYTES);
  const aad = buildAad({ ...meta, cipherSuite: suite });
  const padded = padPayload(utf8Encode(JSON.stringify(plaintext)));

  const ct = new Uint8Array(
    await getSubtle().encrypt(
      { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      scopeKey,
      toArrayBuffer(padded)
    )
  );

  const out = new Uint8Array(1 + IV_BYTES + ct.byteLength);
  out[0] = PAYLOAD_VERSION;
  out.set(iv, 1);
  out.set(ct, 1 + IV_BYTES);
  return out;
}

export async function decryptPayload<T>(
  scopeKey: CryptoKey,
  ciphertext: Uint8Array,
  meta: PayloadAadMeta
): Promise<T> {
  const suite = meta.cipherSuite ?? CIPHER_SUITE_V1;
  if (suite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError("UNSUPPORTED_CIPHER_SUITE", `Unsupported suite: ${suite}`);
  }
  if (ciphertext.byteLength < 1 + IV_BYTES + 16 || ciphertext[0] !== PAYLOAD_VERSION) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated ciphertext payload");
  }
  const iv = ciphertext.subarray(1, 1 + IV_BYTES);
  const ct = ciphertext.subarray(1 + IV_BYTES);
  const aad = buildAad({ ...meta, cipherSuite: suite });

  let padded: Uint8Array;
  try {
    padded = new Uint8Array(
      await getSubtle().decrypt(
        { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
        scopeKey,
        toArrayBuffer(ct)
      )
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Payload authentication or decryption failed", {
      cause,
    });
  }

  return JSON.parse(utf8Decode(unpadPayload(padded))) as T;
}
