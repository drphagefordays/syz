import {
  concatBytes,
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

const ENVELOPE_VERSION = 1;
const IV_BYTES = 12;

function canonicalEnvelopeHeader(meta: {
  cipherSuite: string;
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  recipientMembershipId: string;
  wrappedByMembershipId: string;
}): Uint8Array {
  return utf8Encode(
    JSON.stringify({
      v: ENVELOPE_VERSION,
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

async function deriveWrapKey(
  ecdhPriv: CryptoKey,
  ecdhPub: CryptoKey,
  headerBytes: Uint8Array
): Promise<CryptoKey> {
  const subtle = getSubtle();
  const sharedBits = await subtle.deriveBits(
    { name: "ECDH", public: ecdhPub },
    ecdhPriv,
    256
  );
  const salt = await subtle.digest("SHA-256", toArrayBuffer(headerBytes));
  const hkdfKey = await subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: toArrayBuffer(utf8Encode("syz-v1-wrap")),
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"]
  );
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
  const headerBytes = canonicalEnvelopeHeader({
    cipherSuite: CIPHER_SUITE_V1,
    spaceId: input.spaceId,
    scopeType: input.scopeType,
    scopeId: input.scopeId,
    keyEpoch: input.keyEpoch,
    recipientMembershipId: input.recipientMembershipId,
    wrappedByMembershipId: input.wrappedByMembershipId,
  });

  const ephemeral = await subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"]
  );
  const ephPubSpki = new Uint8Array(await subtle.exportKey("spki", ephemeral.publicKey));
  const recipientEncPub = await importPublicEncKey(input.recipientEncPubSpki);
  const wrapKey = await deriveWrapKey(ephemeral.privateKey, recipientEncPub, headerBytes);

  const iv = randomBytes(IV_BYTES);
  const wrappedCt = new Uint8Array(
    await subtle.wrapKey("raw", input.scopeKey, wrapKey, {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(headerBytes),
    })
  );

  const lenBytes = new Uint8Array(2);
  new DataView(lenBytes.buffer).setUint16(0, ephPubSpki.byteLength, false);
  const wrappedKey = concatBytes([
    new Uint8Array([ENVELOPE_VERSION]),
    lenBytes,
    ephPubSpki,
    iv,
    wrappedCt,
  ]);

  const sigInput = concatBytes([utf8Encode("syz-v1-env-sig|"), headerBytes, wrappedKey]);
  const signature = new Uint8Array(
    await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      input.stewardSigPriv,
      toArrayBuffer(sigInput)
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
  stewardSigPubSpki: Uint8Array;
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
  const { envelope } = input;
  if (envelope.cipherSuite !== CIPHER_SUITE_V1) {
    throw new SyzCryptoError(
      "UNSUPPORTED_CIPHER_SUITE",
      `Unsupported envelope cipher suite: ${envelope.cipherSuite}`
    );
  }
  const headerBytes = canonicalEnvelopeHeader(envelope);
  const sigInput = concatBytes([
    utf8Encode("syz-v1-env-sig|"),
    headerBytes,
    envelope.wrappedKey,
  ]);

  const subtle = getSubtle();
  const stewardSigPub = await importPublicSigKey(input.stewardSigPubSpki);
  const valid = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    stewardSigPub,
    toArrayBuffer(envelope.signature),
    toArrayBuffer(sigInput)
  );
  if (!valid) {
    throw new SyzCryptoError(
      "INVALID_SIGNATURE",
      "Key envelope steward signature verification failed"
    );
  }

  const blob = envelope.wrappedKey;
  if (blob.byteLength < 3 + IV_BYTES + 16 || blob[0] !== ENVELOPE_VERSION) {
    throw new SyzCryptoError("INVALID_FORMAT", "Unsupported or truncated key envelope blob");
  }
  const ephPubLen = new DataView(blob.buffer, blob.byteOffset + 1, 2).getUint16(0, false);
  const ivStart = 3 + ephPubLen;
  const ctStart = ivStart + IV_BYTES;
  if (ctStart + 16 > blob.byteLength) {
    throw new SyzCryptoError("INVALID_FORMAT", "Key envelope ephemeral public key overflows");
  }

  const ephPubSpki = blob.subarray(3, ivStart);
  const iv = blob.subarray(ivStart, ctStart);
  const wrappedCt = blob.subarray(ctStart);

  const ephPub = await importPublicEncKey(ephPubSpki);
  const wrapKey = await deriveWrapKey(input.recipientEncPriv, ephPub, headerBytes);

  try {
    return await subtle.unwrapKey(
      "raw",
      toArrayBuffer(wrappedCt),
      wrapKey,
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(headerBytes),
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
