import { compareBytes, concatBytes, getSubtle, toArrayBuffer, utf8Encode } from "./encoding.ts";

function formatDigestAsDigits(digest: Uint8Array): string {
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const groups: string[] = [];
  for (let i = 0; i < 6; i++) {
    const num = view.getUint32(i * 4, false) % 10_000;
    groups.push(String(num).padStart(4, "0"));
  }
  return groups.join(" ");
}

/** Single-member safety code displayed while waiting for approval. */
export async function computeSafetyCode(params: {
  spaceId: string;
  encPubSpki: Uint8Array;
  sigPubSpki: Uint8Array;
}): Promise<string> {
  const input = concatBytes([
    utf8Encode("syz-safety-single-v1|"),
    utf8Encode(params.spaceId),
    params.encPubSpki,
    params.sigPubSpki,
  ]);
  const digest = new Uint8Array(
    await getSubtle().digest("SHA-256", toArrayBuffer(input))
  );
  return formatDigestAsDigits(digest);
}

/**
 * Symmetric mutual safety code binding both steward and joiner public keys.
 * Both parties compute the exact same 6x4-digit code regardless of argument order.
 */
export async function computeMutualSafetyCode(params: {
  spaceId: string;
  aEncPubSpki: Uint8Array;
  aSigPubSpki: Uint8Array;
  bEncPubSpki: Uint8Array;
  bSigPubSpki: Uint8Array;
}): Promise<string> {
  const a = concatBytes([params.aEncPubSpki, params.aSigPubSpki]);
  const b = concatBytes([params.bEncPubSpki, params.bSigPubSpki]);
  const ordered = compareBytes(a, b) <= 0 ? [a, b] : [b, a];
  const input = concatBytes([
    utf8Encode("syz-safety-v1|"),
    utf8Encode(params.spaceId),
    ordered[0]!,
    ordered[1]!,
  ]);
  const digest = new Uint8Array(
    await getSubtle().digest("SHA-256", toArrayBuffer(input))
  );
  return formatDigestAsDigits(digest);
}
