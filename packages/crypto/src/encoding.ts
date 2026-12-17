const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is unavailable in this runtime");
  }
  return globalThis.crypto.subtle;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function utf8Encode(value: string): Uint8Array {
  return textEncoder.encode(value);
}

export function utf8Decode(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const part of parts) {
    total += part.byteLength;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

/**
 * Constant-time equality for byte strings of equal length. The length itself is
 * not secret in any Syz use (SPKI, digests, MACs), so an early length check is fine.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export type FrameField = string | number | Uint8Array;

/**
 * Injective, unambiguous framing used for every v2 AAD, HKDF info string,
 * signature input and binary payload: for each field `uint32_be(len) || bytes`.
 * Strings are UTF-8, numbers must be non-negative safe integers (encoded as
 * decimal text). Unlike `|`-joined strings, no field value can alias another
 * field boundary.
 */
export function encodeFields(fields: readonly FrameField[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const field of fields) {
    let bytes: Uint8Array;
    if (typeof field === "string") {
      bytes = utf8Encode(field);
    } else if (typeof field === "number") {
      if (!Number.isSafeInteger(field) || field < 0) {
        throw new RangeError(`Cannot frame non-integer or negative number: ${field}`);
      }
      bytes = utf8Encode(String(field));
    } else {
      bytes = field;
    }
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, bytes.byteLength, false);
    parts.push(len, bytes);
  }
  return concatBytes(parts);
}

/**
 * Inverse of {@link encodeFields} for byte fields. Returns views into `framed`
 * (no copies) and throws unless the buffer holds exactly `count` fields.
 */
export function decodeFields(framed: Uint8Array, count: number): Uint8Array[] {
  const out: Uint8Array[] = [];
  const view = new DataView(framed.buffer, framed.byteOffset, framed.byteLength);
  let offset = 0;
  while (offset < framed.byteLength) {
    if (offset + 4 > framed.byteLength) throw new RangeError("Truncated field length");
    const len = view.getUint32(offset, false);
    offset += 4;
    if (offset + len > framed.byteLength) throw new RangeError("Field overflows buffer");
    out.push(framed.subarray(offset, offset + len));
    offset += len;
  }
  if (out.length !== count) {
    throw new RangeError(`Expected ${count} framed fields, found ${out.length}`);
  }
  return out;
}

/** Best-effort zeroization of transient secret buffers (JS strings cannot be wiped). */
export function wipeBytes(...buffers: (Uint8Array | null | undefined)[]): void {
  for (const b of buffers) b?.fill(0);
}

/** Lexicographic order for sorting public keys. NOT constant-time: never use on secrets. */
export function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const len = Math.min(a.byteLength, b.byteLength);
  for (let i = 0; i < len; i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av - bv;
  }
  return a.byteLength - b.byteLength;
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength));
    binary += String.fromCharCode(...slice);
  }
  return globalThis.btoa(binary);
}

export function fromBase64(b64: string): Uint8Array {
  const binary = globalThis.atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(b64url: string): Uint8Array {
  const normalized = b64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = (4 - (normalized.length % 4)) % 4;
  return fromBase64(normalized + "=".repeat(pad));
}
