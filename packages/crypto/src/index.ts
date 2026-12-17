export {
  CIPHER_SUITE_V1,
  SyzCryptoError,
  type BackupSlotBlob,
  type CipherSuite,
  type EntityType,
  type IdentityKeyPair,
  type PayloadAadMeta,
  type ScopeKeyEnvelope,
  type ScopeType,
  type SyzCryptoErrorCode,
} from "./types.ts";

export {
  compareBytes,
  concatBytes,
  fromBase64,
  fromBase64Url,
  randomBytes,
  toArrayBuffer,
  toBase64,
  toBase64Url,
  utf8Decode,
  utf8Encode,
} from "./encoding.ts";

export { PADDING_BUCKET_BYTES, padPayload, unpadPayload } from "./padding.ts";

export {
  deriveKekFromHkdf,
  deriveKekFromPassphrase,
  deriveKekFromPrf,
  deriveKekFromRecoveryKey,
  exportIdentityBackup,
  formatRecoveryKey,
  generateIdentityKeyPair,
  generateRecoveryKey,
  generateScopeKey,
  importIdentityBackup,
  importPublicEncKey,
  importPublicSigKey,
  parseRecoveryKey,
  type BackupContext,
} from "./keys.ts";

export { buildAad, decryptPayload, encryptPayload } from "./payload.ts";

export {
  unwrapScopeKeyEnvelope,
  wrapScopeKeyEnvelope,
  type UnwrapScopeKeyInput,
  type WrapScopeKeyInput,
} from "./envelopes.ts";

export {
  ScopeKeyring,
  exportSpaceRecoveryBundle,
  importSpaceRecoveryBundle,
  rotateScopeEpoch,
  type RecipientPublicKey,
  type SpaceRecoveryEntry,
} from "./keyring.ts";

export { computeMutualSafetyCode, computeSafetyCode } from "./safety-code.ts";

export {
  IndexedDbKeyCache,
  MemoryKeyCache,
  type CachedCiphertextRecord,
  type CachedDeviceKek,
  type KeyCacheStore,
} from "./storage.ts";
