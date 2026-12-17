import { SyzCryptoError } from "./types.ts";

export const PADDING_BUCKET_BYTES = 256;
/** Hard ceiling on a single plaintext frame (16 MiB) to bound memory and decrypt work. */
export const MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;
const LENGTH_PREFIX_BYTES = 4;

/**
 * Pads plaintext into 256-byte buckets to reduce ciphertext length leakage:
 *   uint32_be(plaintext.length) || plaintext || 0x00 * padLen
 * Padding is all-zero: inside AES-GCM the pad is encrypted and authenticated, so
 * random padding adds nothing and only spends CSPRNG output. Must only be invoked
 * inside an authenticated encryption scheme (AES-GCM).
 */
export function padPayload(plaintext: Uint8Array): Uint8Array {
  if (plaintext.byteLength > MAX_PLAINTEXT_BYTES) {
    throw new SyzCryptoError(
      "INVALID_INPUT",
      `Plaintext exceeds ${MAX_PLAINTEXT_BYTES} bytes`
    );
  }
  const unpadded = LENGTH_PREFIX_BYTES + plaintext.byteLength;
  const remainder = unpadded % PADDING_BUCKET_BYTES;
  const padLen = remainder === 0 ? 0 : PADDING_BUCKET_BYTES - remainder;
  const total = unpadded + padLen;

  const out = new Uint8Array(total); // zero-filled
  new DataView(out.buffer).setUint32(0, plaintext.byteLength, false);
  out.set(plaintext, LENGTH_PREFIX_BYTES);
  return out;
}

/**
 * Reverses {@link padPayload}. Trailing pad bytes are not required to be zero so
 * that v1 frames (random padding) still open; GCM already authenticated them.
 */
export function unpadPayload(padded: Uint8Array): Uint8Array {
  if (
    padded.byteLength < PADDING_BUCKET_BYTES ||
    padded.byteLength % PADDING_BUCKET_BYTES !== 0 ||
    padded.byteLength > MAX_PLAINTEXT_BYTES + LENGTH_PREFIX_BYTES + PADDING_BUCKET_BYTES
  ) {
    throw new SyzCryptoError("INVALID_PADDING", "Padded buffer is not a valid 256-byte multiple");
  }
  const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
  const length = view.getUint32(0, false);
  if (length > MAX_PLAINTEXT_BYTES) {
    throw new SyzCryptoError("INVALID_PADDING", "Length prefix exceeds maximum plaintext size");
  }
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
