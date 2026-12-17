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
  | "KEYRING_EMPTY";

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
}

export interface ScopeKeyEnvelope {
  spaceId: string;
  scopeType: ScopeType;
  scopeId: string;
  keyEpoch: number;
  cipherSuite: CipherSuite;
  recipientMembershipId: string;
  wrappedByMembershipId: string;
  /** Binary: version(1) || ephPubLen(2 BE) || ephPubSpki || iv(12) || aesGcmCt */
  wrappedKey: Uint8Array;
  /** ECDSA-P256-SHA256 signature over domain prefix + canonical header + wrappedKey */
  signature: Uint8Array;
}

export interface IdentityKeyPair {
  enc: CryptoKeyPair; // ECDH P-256
  sig: CryptoKeyPair; // ECDSA P-256
  encPubSpki: Uint8Array;
  sigPubSpki: Uint8Array;
}

export interface BackupSlotBlob {
  /** Binary: version(1) || salt(32) || iv(12) || aesGcmCt */
  bytes: Uint8Array;
}
