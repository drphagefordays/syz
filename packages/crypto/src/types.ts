export const CIPHER_SUITE_V1 = "v1-p256-aes256gcm-hkdf" as const;
export type CipherSuite = typeof CIPHER_SUITE_V1;

export type ScopeType = "space" | "circle";

export type EntityType =
  | "space"
  | "membership_alias"
  | "invite_label"
  | "circle"
  | "goal"
  | "method"
  | "resource"
  | "contribution"
  | "objection"
  | "steward_approval"
  | "skill_endorsement";

export type SyzCryptoErrorCode =
  | "UNSUPPORTED_CIPHER_SUITE"
  | "INVALID_FORMAT"
  | "INVALID_PADDING"
  | "INVALID_SIGNATURE"
  | "DECRYPTION_FAILED"
  | "INVALID_RECOVERY_KEY"
  | "EXTRACTABLE_KEY_REJECTED"
  | "MISSING_EPOCH_KEY"
  | "KEYRING_EMPTY"
  | "INVALID_INPUT"
  | "WEAK_SECRET"
  | "ENVELOPE_MISMATCH"
  | "KEY_MISMATCH"
  | "KEY_CONFLICT";

export class SyzCryptoError extends Error {
  readonly code: SyzCryptoErrorCode;

  constructor(code: SyzCryptoErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "SyzCryptoError";
    this.code = code;
  }
}

export interface PayloadAadMeta {
  spaceId: string;
  entityType: EntityType;
  entityId: string;
  keyEpoch: number;
  cipherSuite?: CipherSuite;
  /**
   * Key scope the payload is sealed under (v2 AAD). Required to encrypt; ignored
   * when opening a legacy v1 ciphertext.
   */
  scopeType?: ScopeType;
  scopeId?: string;
  /**
   * Optional extra binding (v2 AAD), e.g. the target of a steward approval
   * (`${actionType}:${targetId}`). Must be supplied identically to decrypt.
   */
  context?: string;
}

export interface ScopeKeyEnvelope {
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  cipherSuite: CipherSuite;
  recipientMembershipId: string;
  wrappedByMembershipId: string;
  /**
   * Binary: version(1) || ephPubLen(2 BE) || ephPubSpki || iv(12) || aesGcmCt(48).
   * version 2 (current) binds ephPub and recipientPub into the HKDF info;
   * version 1 is accepted on read only.
   */
  wrappedKey: Uint8Array;
  /**
   * ECDSA-P256-SHA256 signature in IEEE P1363 form (r || s, 64 bytes; WebCrypto's
   * native encoding, not DER) over the domain-separated header and wrappedKey.
   */
  signature: Uint8Array;
}

export interface IdentityKeyPair {
  enc: CryptoKeyPair; // ECDH P-256
  sig: CryptoKeyPair; // ECDSA P-256
  encPubSpki: Uint8Array;
  sigPubSpki: Uint8Array;
}

export interface BackupSlotBlob {
  /**
   * v2: version(1)=2 || kdf(1) || iterations(4 BE) || salt(32) || iv(12) || aesGcmCt
   * v1 (read-only): version(1)=1 || salt(32) || iv(12) || aesGcmCt
   */
  bytes: Uint8Array;
}
