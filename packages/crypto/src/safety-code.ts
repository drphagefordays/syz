import {
  compareBytes,
  concatBytes,
  encodeFields,
  getSubtle,
  toArrayBuffer,
  toBase64,
} from "./encoding.ts";
import { importPublicEncKey, importPublicSigKey } from "./keys.ts";

/**
 * Safety codes v2 follow the construction of Signal's numeric fingerprints:
 * per party, iterate SHA-512 over (previous digest || public key), then render
 * 30 decimal digits from 6 x 40-bit chunks.
 *
 * Security: an attacker who wants a substitute key with the same 30 digits must
 * find a second preimage of a ~99.7-bit value (30·log2(10)), and each guess costs
 * 2,048 SHA-512 evaluations (2^11), so ~2^110 hash calls (v1 was 24 digits from a
 * single SHA-256: ~2^79.7). Signal uses 5,200 iterations in native code; WebCrypto's
 * per-call async overhead (~25 µs) makes that ~140 ms per fingerprint, so 2,048 keeps a
 * 20-member list under ~1 s while staying far above any feasible attack. Modulo bias
 * of 2^40 mod 10^5 is < 10^5 / 2^40 ≈ 9·10^-8 per chunk (negligible).
 */
const FINGERPRINT_VERSION = 2;
const ITERATIONS = 2048;
/** Fingerprints are public values; memoize so a member list hashes each key once. */
const fingerprintCache = new Map<string, Promise<string>>();
const MAX_CACHE_ENTRIES = 512;
const CHUNKS = 6;
const CHUNK_BYTES = 5;
const DIGITS_PER_CHUNK = 5;

async function partyKeyMaterial(encPubSpki: Uint8Array, sigPubSpki: Uint8Array): Promise<Uint8Array> {
  // Reject anything that is not a valid P-256 SPKI so garbage can never yield a "matching" code.
  await Promise.all([importPublicEncKey(encPubSpki), importPublicSigKey(sigPubSpki)]);
  return encodeFields([encPubSpki, sigPubSpki]);
}

function fingerprintDigits(spaceId: string, keyMaterial: Uint8Array): Promise<string> {
  const cacheKey = `${spaceId}:${toBase64(keyMaterial)}`;
  const hit = fingerprintCache.get(cacheKey);
  if (hit) return hit;
  if (fingerprintCache.size >= MAX_CACHE_ENTRIES) fingerprintCache.clear();
  const pending = computeFingerprintDigits(spaceId, keyMaterial);
  fingerprintCache.set(cacheKey, pending);
  pending.catch(() => fingerprintCache.delete(cacheKey));
  return pending;
}

async function computeFingerprintDigits(spaceId: string, keyMaterial: Uint8Array): Promise<string> {
  const subtle = getSubtle();
  let hash = new Uint8Array(
    await subtle.digest(
      "SHA-512",
      toArrayBuffer(encodeFields(["syz-safety-v2", FINGERPRINT_VERSION, spaceId, keyMaterial]))
    )
  );
  for (let i = 0; i < ITERATIONS; i++) {
    hash = new Uint8Array(
      await subtle.digest("SHA-512", toArrayBuffer(concatBytes([hash, keyMaterial])))
    );
  }
  let out = "";
  for (let c = 0; c < CHUNKS; c++) {
    let value = 0;
    for (let b = 0; b < CHUNK_BYTES; b++) {
      value = value * 256 + (hash[c * CHUNK_BYTES + b] ?? 0); // 40-bit, exact in float64
    }
    out += String(value % 10 ** DIGITS_PER_CHUNK).padStart(DIGITS_PER_CHUNK, "0");
  }
  return out;
}

function groupDigits(digits: string): string {
  return digits.match(/.{1,5}/g)?.join(" ") ?? digits;
}

/** Single-member safety code (30 digits, 6 groups of 5) shown while waiting for approval. */
export async function computeSafetyCode(params: {
  spaceId: string;
  encPubSpki: Uint8Array;
  sigPubSpki: Uint8Array;
}): Promise<string> {
  const material = await partyKeyMaterial(params.encPubSpki, params.sigPubSpki);
  return groupDigits(await fingerprintDigits(params.spaceId, material));
}

/**
 * Symmetric mutual safety code (60 digits, 12 groups of 5): both parties'
 * fingerprints, ordered so either side computes the same string.
 */
export async function computeMutualSafetyCode(params: {
  spaceId: string;
  aEncPubSpki: Uint8Array;
  aSigPubSpki: Uint8Array;
  bEncPubSpki: Uint8Array;
  bSigPubSpki: Uint8Array;
}): Promise<string> {
  const [aMat, bMat] = await Promise.all([
    partyKeyMaterial(params.aEncPubSpki, params.aSigPubSpki),
    partyKeyMaterial(params.bEncPubSpki, params.bSigPubSpki),
  ]);
  const [aDigits, bDigits] = await Promise.all([
    fingerprintDigits(params.spaceId, aMat),
    fingerprintDigits(params.spaceId, bMat),
  ]);
  const ordered = compareBytes(aMat, bMat) <= 0 ? aDigits + bDigits : bDigits + aDigits;
  return groupDigits(ordered);
}
