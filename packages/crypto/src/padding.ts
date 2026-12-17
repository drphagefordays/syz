import { randomBytes } from "./encoding.ts";
import { SyzCryptoError } from "./types.ts";

export const PADDING_BUCKET_BYTES = 256;
const LENGTH_PREFIX_BYTES = 4;

/**
 * Pads plaintext into 256-byte buckets to reduce ciphertext length leakage:
 *   uint32_be(plaintext.length) || plaintext || random_bytes(padLen)
 * Must only be invoked inside an authenticated encryption scheme (AES-GCM).
 */
export function padPayload(plaintext: Uint8Array): Uint8Array {
  const unpadded = LENGTH_PREFIX_BYTES + plaintext.byteLength;
  const remainder = unpadded % PADDING_BUCKET_BYTES;
  const padLen = remainder === 0 ? 0 : PADDING_BUCKET_BYTES - remainder;
  const total = unpadded + padLen;

  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  view.setUint32(0, plaintext.byteLength, false);
  out.set(plaintext, LENGTH_PREFIX_BYTES);
  if (padLen > 0) {
    out.set(randomBytes(padLen), unpadded);
  }
  return out;
}

export function unpadPayload(padded: Uint8Array): Uint8Array {
  if (
    padded.byteLength < PADDING_BUCKET_BYTES ||
    padded.byteLength % PADDING_BUCKET_BYTES !== 0
  ) {
    throw new SyzCryptoError("INVALID_PADDING", "Padded buffer is not a 256-byte multiple");
  }
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const length = view.getUint32(0, false);
  const end = LENGTH_PREFIX_BYTES + length;
  if (end > padded.byteLength) {
    throw new SyzCryptoError("INVALID_PADDING", "Length prefix exceeds padded buffer");
  }
  const trailing = padded.byteLength - end;
  if (trailing >= PADDING_BUCKET_BYTES) {
    throw new SyzCryptoError("INVALID_PADDING", "Over-padded payload frame");
  }
  return padded.slice(LENGTH_PREFIX_BYTES, end);
}
