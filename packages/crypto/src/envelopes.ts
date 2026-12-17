import {
  concatBytes,
  encodeFields,
  getSubtle,
  randomBytes,
  toArrayBuffer,
  utf8Encode,
} from "./encoding.ts";
import { importPublicEncKey, importPublicSigKey } from "./keys.ts";
import {
  CIPHER_SUITE_V1,
  type ScopeKeyEnvelope,
  type ScopeType,
  SyzCryptoError,
} from "./types.ts";

/** Legacy envelope (read-only): JSON header, HKDF info "syz-v1-wrap". */
const ENVELOPE_V1 = 1;
/** Current envelope: framed header, HKDF info binds ephPub and recipientPub. */
const ENVELOPE_V2 = 2;
const IV_BYTES = 12;
const TAG_LENGTH_BITS = 128;
/** AES-256 raw key (32) + GCM tag (16). */
const WRAPPED_CT_BYTES = 48;
/** P-256 SPKI is 91 bytes; anything far larger is malformed. */
const MAX_EPH_PUB_BYTES = 128;
/** IEEE P1363 r||s for P-256. */
const P256_SIG_BYTES = 64;

interface EnvelopeMeta {
  cipherSuite: string;
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  recipientMembershipId: string;
  wrappedByMembershipId: string;
}

function validateMeta(meta: EnvelopeMeta): void {
  if (meta.cipherSuite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError(
      "UNSUPPORTED_CIPHER_SUITE",
      `Unsupported envelope cipher suite: ${meta.cipherSuite}`
    );
  }
  if (meta.scopeType !== "space" && meta.scopeType !== "circle") {
    throw new SyzCryptoError("INVALID_INPUT", "Envelope scopeType must be space or circle");
  }
  if (
    !meta.spaceId ||
    !meta.scopeId ||
    !meta.recipientMembershipId ||
    !meta.wrappedByMembershipId
  ) {
    throw new SyzCryptoError("INVALID_INPUT", "Envelope is missing an identifier");
  }
  if (meta.scopeType === "space" && meta.scopeId !== meta.spaceId) {
    throw new SyzCryptoError("ENVELOPE_MISMATCH", "Space-scope envelope scopeId must equal spaceId");
  }
  if (!Number.isSafeInteger(meta.keyEpoch) || meta.keyEpoch < 1) {
    throw new SyzCryptoError("INVALID_INPUT", `Invalid envelope key epoch: ${meta.keyEpoch}`);
  }
}

function headerV1(meta: EnvelopeMeta): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      v: ENVELOPE_V1,
      cipherSuite: meta.cipherSuite,
      spaceId: meta.spaceId,
      scopeType: meta.scopeType,
      scopeId: meta.scopeId,
      keyEpoch: meta.keyEpoch,
      recipientMembershipId: meta.recipientMembershipId,
      wrappedByMembershipId: meta.wrappedByMembershipId,
    })
  );
}

function headerV2(meta: EnvelopeMeta): Uint8Array {
  return encodeFields([
    "syz-v2-env-header",
    meta.cipherSuite,
    meta.spaceId,
    meta.scopeType,
    meta.scopeId,
    meta.keyEpoch,
    meta.recipientMembershipId,
    meta.wrappedByMembershipId,
  ]);
}

function signatureInput(version: number, header: Uint8Array, wrappedKey: Uint8Array): Uint8Array {
  return version === ENVELOPE_V1
    ? concatBytes([utf8Encode("syz-v1-env-sig|"), header, wrappedKey])
    : encodeFields(["syz-v2-env-sig", header, wrappedKey]);
}

/**
 * ECIES-style wrap key: HKDF-SHA256(ECDH(eph, recipient)).
 * v2 binds both public keys into `info` (as in HPKE's KEM context, RFC 9180 §4.1),
 * so a shared secret can never be reused across a different ephemeral/recipient pair.
 */
async function deriveWrapKey(
  version: number,
  ecdhPriv: CryptoKey,
  ecdhPub: CryptoKey,
  header: Uint8Array,
  ephPubSpki: Uint8Array,
  recipientEncPubSpki: Uint8Array | null
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const salt = await subtle.digest("SHA-256", toArrayBuffer(header));
  let info: Uint8Array;
  if (version === ENVELOPE_V1) {
    info = utf8Encode("syz-v1-wrap");
  } else {
    if (!recipientEncPubSpki) {
      throw new SyzCryptoError("INVALID_INPUT", "v2 envelopes require the recipient public key");
    }
    info = encodeFields(["syz-v2-wrap", ephPubSpki, recipientEncPubSpki]);
  }

  // M-4: derive the ECDH shared secret directly into a non-extractable HKDF key when
  // supported by the runtime so raw shared-secret bytes never enter JS memory.
  let hkdfKey: CryptoKey | null = null;
  if (ecdhPriv.usages.includes("deriveKey")) {
    try {
      hkdfKey = await subtle.deriveKey(
        { name: "ECDH", public: ecdhPub },
        ecdhPriv,
        { name: "HKDF" } as AlgorithmIdentifier,
        false,
        ["deriveKey"]
      );
    } catch {
      // Fall back to deriveBits + importKey on runtimes that reject ECDH->HKDF deriveKey.
      hkdfKey = null;
    }
  }
  if (hkdfKey) {
    return subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: toArrayBuffer(info) },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey", "unwrapKey"]
    );
  }

  const sharedBits = new Uint8Array(
    await subtle.deriveBits({ name: "ECDH", public: ecdhPub }, ecdhPriv, 256)
  );
  try {
    const fallbackHkdf = await subtle.importKey("raw", toArrayBuffer(sharedBits), "HKDF", false, [
      "deriveKey",
    ]);
    return await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: toArrayBuffer(info) },
      fallbackHkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["wrapKey", "unwrapKey"]
    );
  } finally {
    sharedBits.fill(0);
  }
}

export interface WrapScopeKeyInput {
  /** Must be extractable: true (steward volatile in-memory key only). */
  scopeKey: CryptoKey;
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  recipientMembershipId: string;
  recipientEncPubSpki: Uint8Array;
  wrappedByMembershipId: string;
  stewardSigPriv: CryptoKey;
}

export async function wrapScopeKeyEnvelope(
  input: WrapScopeKeyInput
): Promise<ScopeKeyEnvelope> {
  const subtle = getSubtle();
  const meta: EnvelopeMeta = {
    cipherSuite: CIPHER_SUITE_V1,
    spaceId: input.spaceId,
    scopeType: input.scopeType,
    scopeId: input.scopeId,
    keyEpoch: input.keyEpoch,
    recipientMembershipId: input.recipientMembershipId,
    wrappedByMembershipId: input.wrappedByMembershipId,
  };
  validateMeta(meta);
  const header = headerV2(meta);

  const ephemeral = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveKey", "deriveBits"]
  );
  const ephPubSpki = new Uint8Array(await subtle.exportKey("spki", ephemeral.publicKey));
  const recipientEncPub = await importPublicEncKey(input.recipientEncPubSpki);
  const wrapKey = await deriveWrapKey(
    ENVELOPE_V2,
    ephemeral.privateKey,
    recipientEncPub,
    header,
    ephPubSpki,
    input.recipientEncPubSpki
  );

  const iv = randomBytes(IV_BYTES);
  const wrappedCt = new Uint8Array(
    await subtle.wrapKey("raw", input.scopeKey, wrapKey, {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(header),
      tagLength: TAG_LENGTH_BITS,
    })
  );

  const lenBytes = new Uint8Array(2);
  new DataView(lenBytes.buffer).setUint16(0, ephPubSpki.byteLength, false);
  const wrappedKey = concatBytes([
    new Uint8Array([ENVELOPE_V2]),
    lenBytes,
    ephPubSpki,
    iv,
    wrappedCt,
  ]);

  const signature = new Uint8Array(
    await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      input.stewardSigPriv,
      toArrayBuffer(signatureInput(ENVELOPE_V2, header, wrappedKey))
    )
  );

  return {
    spaceId: input.spaceId,
    scopeType: input.scopeType,
    scopeId: input.scopeId,
    keyEpoch: input.keyEpoch,
    cipherSuite: CIPHER_SUITE_V1,
    recipientMembershipId: input.recipientMembershipId,
    wrappedByMembershipId: input.wrappedByMembershipId,
    wrappedKey,
    signature,
  };
}

export interface UnwrapScopeKeyInput {
  envelope: ScopeKeyEnvelope;
  recipientEncPriv: CryptoKey;
  /** The recipient's own ECDH public key (SPKI). Required for v2 envelopes. */
  recipientEncPubSpki?: Uint8Array;
  /**
   * Signer's ECDSA public key. Callers MUST obtain this from a trusted source
   * (their own identity for self-wraps, or a pinned/verified member key), never
   * blindly from the server response.
   */
  stewardSigPubSpki: Uint8Array;
  /** Values the caller expects; any difference throws ENVELOPE_MISMATCH before crypto work. */
  expected?: {
    spaceId?: string;
    recipientMembershipId?: string;
    scopeType?: ScopeType;
    scopeId?: string;
  };
  /**
   * Default false (non-extractable CryptoKey).
   * Stewards pass true ONLY inside volatile operations (approve / rotate / export backup)
   * and MUST discard the returned key immediately afterwards.
   */
  extractable?: boolean;
}

export async function unwrapScopeKeyEnvelope(
  input: UnwrapScopeKeyInput
): Promise<CryptoKey> {
  const { envelope, expected } = input;
  validateMeta(envelope);
  if (expected) {
    for (const field of ["spaceId", "recipientMembershipId", "scopeType", "scopeId"] as const) {
      const want = expected[field];
      if (want !== undefined && envelope[field] !== want) {
        throw new SyzCryptoError(
          "ENVELOPE_MISMATCH",
          `Envelope ${field} does not match the expected value`
        );
      }
    }
  }

  const blob = envelope.wrappedKey;
  const version = blob[0];
  if (blob.byteLength < 3 || (version !== ENVELOPE_V1 && version !== ENVELOPE_V2)) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated key envelope blob");
  }
  const ephPubLen = new DataView(blob.buffer, blob.byteOffset + 1, 2).getUint16(0, false);
  const ivStart = 3 + ephPubLen;
  const ctStart = ivStart + IV_BYTES;
  if (
    ephPubLen === 0 ||
    ephPubLen > MAX_EPH_PUB_BYTES ||
    blob.byteLength !== ctStart + WRAPPED_CT_BYTES
  ) {
    throw new SyzCryptoError("INVALID_FORMAT", "Malformed key envelope blob");
  }
  if (envelope.signature.byteLength !== P256_SIG_BYTES) {
    throw new SyzCryptoError("INVALID_SIGNATURE", "Envelope signature must be 64-byte P1363");
  }

  const header = version === ENVELOPE_V1 ? headerV1(envelope) : headerV2(envelope);
  const subtle = getSubtle();
  const stewardSigPub = await importPublicSigKey(input.stewardSigPubSpki);
  const valid = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    stewardSigPub,
    toArrayBuffer(envelope.signature),
    toArrayBuffer(signatureInput(version, header, blob))
  );
  if (!valid) {
    throw new SyzCryptoError(
      "INVALID_SIGNATURE",
      "Key envelope steward signature verification failed"
    );
  }

  const ephPubSpki = blob.subarray(3, ivStart);
  const iv = blob.subarray(ivStart, ctStart);
  const wrappedCt = blob.subarray(ctStart);

  const ephPub = await importPublicEncKey(ephPubSpki);
  const wrapKey = await deriveWrapKey(
    version,
    input.recipientEncPriv,
    ephPub,
    header,
    ephPubSpki,
    input.recipientEncPubSpki ?? null
  );

  try {
    return await subtle.unwrapKey(
      "raw",
      toArrayBuffer(wrappedCt),
      wrapKey,
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(header),
        tagLength: TAG_LENGTH_BITS,
      },
      { name: "AES-GCM", length: 256 },
      input.extractable ?? false,
      ["encrypt", "decrypt"]
    );
  } catch (cause) {
    throw new SyzCryptoError("DECRYPTION_FAILED", "Failed to unwrap scope key envelope", {
      cause,
    });
  }
}
