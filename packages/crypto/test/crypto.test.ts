import { describe, expect, it } from "vitest";
import {
  CIPHER_SUITE_V1,
  MemoryKeyCache,
  PADDING_BUCKET_BYTES,
  ScopeKeyring,
  SyzCryptoError,
  computeMutualSafetyCode,
  computeSafetyCode,
  decryptPayload,
  encryptPayload,
  exportIdentityBackup,
  exportSpaceRecoveryBundle,
  generateIdentityKeyPair,
  generateRecoveryKey,
  generateScopeKey,
  importIdentityBackup,
  importSpaceRecoveryBundle,
  padPayload,
  parseRecoveryKey,
  randomBytes,
  rotateScopeEpoch,
  toBase64,
  unpadPayload,
  unwrapScopeKeyEnvelope,
  utf8Encode,
  wrapScopeKeyEnvelope,
} from "../src/index.ts";

const SPACE_A = "11111111-1111-4111-8111-111111111111";
const SPACE_B = "22222222-2222-4222-8222-222222222222";
const GOAL_1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const GOAL_2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const STEWARD_ID = "00000000-0000-4000-8000-000000000001";
const MEMBER_ID = "00000000-0000-4000-8000-000000000002";
const REVOKED_ID = "00000000-0000-4000-8000-000000000003";
const USER_ID = "99999999-9999-4999-8999-999999999999";

async function expectCryptoError(fn: () => Promise<unknown>, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected SyzCryptoError(${code})`);
  } catch (err) {
    expect(err).toBeInstanceOf(SyzCryptoError);
    expect((err as SyzCryptoError).code).toBe(code);
  }
}

describe("256-byte bucket padding", () => {
  it.each([0, 1, 17, 251, 252, 253, 507, 508, 509, 5000])(
    "round-trips payload of length %i padded to a 256-byte multiple",
    (len) => {
      const data = randomBytes(len);
      const padded = padPayload(data);
      expect(padded.byteLength % PADDING_BUCKET_BYTES).toBe(0);
      expect(padded.byteLength).toBeGreaterThanOrEqual(4 + len);
      expect(padded.byteLength - (4 + len)).toBeLessThan(PADDING_BUCKET_BYTES);
      expect(unpadPayload(padded)).toEqual(data);
    }
  );

  it("rejects non-multiple and over-padded buffers", () => {
    expect(() => unpadPayload(new Uint8Array(10))).toThrowError(SyzCryptoError);
    const over = new Uint8Array(512); // length prefix 0 with 508 trailing bytes
    expect(() => unpadPayload(over)).toThrowError(SyzCryptoError);
  });
});

describe("payload encryption & AAD binding", () => {
  it("encrypts and decrypts payloads with random IVs and constant-bucket sizes", async () => {
    const key = await generateScopeKey({ extractable: false });
    const meta = {
      spaceId: SPACE_A,
      scopeType: "space" as const,
      scopeId: SPACE_A,
      entityType: "goal" as const,
      entityId: GOAL_1,
      keyEpoch: 1,
    };
    const ct1 = await encryptPayload(key, { title: "a" }, meta);
    const ct2 = await encryptPayload(key, { title: "a slightly longer goal title" }, meta);
    const ct3 = await encryptPayload(key, { title: "a" }, meta);

    // Same 256-byte bucket + 1 version + 12 IV + 16 GCM tag = 285 bytes
    expect(ct1.byteLength).toBe(285);
    expect(ct2.byteLength).toBe(285);
    expect(ct1).not.toEqual(ct3); // fresh random IV

    const decoded = await decryptPayload<{ title: string }>(key, ct2, meta);
    expect(decoded.title).toBe("a slightly longer goal title");

    // Zero plaintext string appears in ciphertext bytes
    const secret = "UNIQUE_GARDEN_SHED_TITLE_9921";
    const ctSecret = await encryptPayload(key, { title: secret }, meta);
    expect(toBase64(ctSecret)).not.toContain(secret);
    expect(new TextDecoder("latin1").decode(ctSecret)).not.toContain(secret);
  });

  it("rejects AAD swaps across goal, space, entityType, and keyEpoch", async () => {
    const key = await generateScopeKey();
    const meta = {
      spaceId: SPACE_A,
      scopeType: "space" as const,
      scopeId: SPACE_A,
      entityType: "goal" as const,
      entityId: GOAL_1,
      keyEpoch: 2,
    };
    const ct = await encryptPayload(key, { title: "Sensitive goal" }, meta);

    await expectCryptoError(
      () => decryptPayload(key, ct, { ...meta, entityId: GOAL_2 }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () => decryptPayload(key, ct, { ...meta, spaceId: SPACE_B }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () => decryptPayload(key, ct, { ...meta, entityType: "method" }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () => decryptPayload(key, ct, { ...meta, keyEpoch: 3 }),
      "DECRYPTION_FAILED"
    );
  });

  it("rejects tampered IV, ciphertext, and auth tag", async () => {
    const key = await generateScopeKey();
    const meta = {
      spaceId: SPACE_A,
      scopeType: "space" as const,
      scopeId: SPACE_A,
      entityType: "goal" as const,
      entityId: GOAL_1,
      keyEpoch: 1,
    };
    const ct = await encryptPayload(key, { title: "Integrity check" }, meta);

    const badIv = ct.slice();
    badIv[2] = (badIv[2] ?? 0) ^ 0xff;
    await expectCryptoError(() => decryptPayload(key, badIv, meta), "DECRYPTION_FAILED");

    const badBody = ct.slice();
    badBody[40] = (badBody[40] ?? 0) ^ 0x01;
    await expectCryptoError(() => decryptPayload(key, badBody, meta), "DECRYPTION_FAILED");

    const badTag = ct.slice();
    badTag[badTag.byteLength - 1] = (badTag[badTag.byteLength - 1] ?? 0) ^ 0x80;
    await expectCryptoError(() => decryptPayload(key, badTag, meta), "DECRYPTION_FAILED");
  });
});

describe("recovery keys & identity backups", () => {
  it("formats, normalizes, and checksum-validates 256-bit recovery keys", async () => {
    const { raw, formatted } = await generateRecoveryKey();
    expect(formatted.split("-")).toHaveLength(14);

    // Lowercase, spaces, and Crockford ambiguous chars (o/l/i) round-trip
    const noisy = formatted
      .toLowerCase()
      .replace(/-/g, " ")
      .replace(/0/g, "o")
      .replace(/1/g, "l");
    const parsed = await parseRecoveryKey(noisy);
    expect(parsed).toEqual(raw);

    // Flip one character -> checksum failure
    const chars = formatted.replace(/-/g, "").split("");
    chars[5] = chars[5] === "A" ? "B" : "A";
    await expectCryptoError(() => parseRecoveryKey(chars.join("")), "INVALID_RECOVERY_KEY");
  });

  it("wraps and restores identity keys via PRF, recovery key, and passphrase as non-extractable", async () => {
    const initial = await generateIdentityKeyPair({ extractable: true });
    const prf = randomBytes(32);
    const { raw: recovery } = await generateRecoveryKey();

    const prfBlob = await exportIdentityBackup(initial, prf, "prf", { userId: USER_ID });
    const recBlob = await exportIdentityBackup(initial, recovery, "recovery", { userId: USER_ID });
    const pwBlob = await exportIdentityBackup(initial, "correct horse battery staple", "passphrase", {
      userId: USER_ID,
    });

    const restoredPrf = await importIdentityBackup(prfBlob, prf, "prf", { userId: USER_ID });
    const restoredRec = await importIdentityBackup(recBlob, recovery, "recovery", {
      userId: USER_ID,
    });
    const restoredPw = await importIdentityBackup(
      pwBlob,
      "correct horse battery staple",
      "passphrase",
      { userId: USER_ID }
    );

    for (const id of [restoredPrf, restoredRec, restoredPw]) {
      expect(id.enc.privateKey.extractable).toBe(false);
      expect(id.sig.privateKey.extractable).toBe(false);
      expect(id.encPubSpki).toEqual(initial.encPubSpki);
      expect(id.sigPubSpki).toEqual(initial.sigPubSpki);
    }

    // Wrong secret or cross-context AAD fails
    await expectCryptoError(
      () => importIdentityBackup(recBlob, randomBytes(32), "recovery", { userId: USER_ID }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () => importIdentityBackup(recBlob, recovery, "prf", { userId: USER_ID }),
      "DECRYPTION_FAILED"
    );
  });
});

describe("signed key envelopes, epoch keyring & offline space recovery", () => {
  it("wraps, verifies steward signature, and enforces extractable=false by default", async () => {
    const steward = await generateIdentityKeyPair();
    const member = await generateIdentityKeyPair();
    const impostor = await generateIdentityKeyPair();
    const scopeKey = await generateScopeKey({ extractable: true });

    const envelope = await wrapScopeKeyEnvelope({
      scopeKey,
      spaceId: SPACE_A,
      scopeType: "space",
      scopeId: SPACE_A,
      keyEpoch: 1,
      recipientMembershipId: MEMBER_ID,
      recipientEncPubSpki: member.encPubSpki,
      wrappedByMembershipId: STEWARD_ID,
      stewardSigPriv: steward.sig.privateKey,
    });

    expect(envelope.cipherSuite).toBe(CIPHER_SUITE_V1);

    const memberKey = await unwrapScopeKeyEnvelope({
      envelope,
      recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
      stewardSigPubSpki: steward.sigPubSpki,
    });
    expect(memberKey.extractable).toBe(false);

    // Steward volatile unwrap succeeds when explicitly requested
    const stewardVolatile = await unwrapScopeKeyEnvelope({
      envelope,
      recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
      stewardSigPubSpki: steward.sigPubSpki,
      extractable: true,
    });
    expect(stewardVolatile.extractable).toBe(true);

    // Wrong steward signing key is rejected BEFORE unwrap
    await expectCryptoError(
      () =>
        unwrapScopeKeyEnvelope({
          envelope,
          recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
          stewardSigPubSpki: impostor.sigPubSpki,
        }),
      "INVALID_SIGNATURE"
    );

    // Tampered envelope header is rejected
    await expectCryptoError(
      () =>
        unwrapScopeKeyEnvelope({
          envelope: { ...envelope, keyEpoch: 2 },
          recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
          stewardSigPubSpki: steward.sigPubSpki,
        }),
      "INVALID_SIGNATURE"
    );

    // Wrong recipient private key fails
    await expectCryptoError(
      () =>
        unwrapScopeKeyEnvelope({
          envelope,
          recipientEncPriv: impostor.enc.privateKey,
          recipientEncPubSpki: member.encPubSpki,
          stewardSigPubSpki: steward.sigPubSpki,
        }),
      "DECRYPTION_FAILED"
    );
  });

  it("rotates epochs excluding revoked members and supports K_1..K_N historical decryption", async () => {
    const steward = await generateIdentityKeyPair();
    const member = await generateIdentityKeyPair();
    const revoked = await generateIdentityKeyPair();

    const epoch1 = await rotateScopeEpoch({
      spaceId: SPACE_A,
      scopeType: "space",
      scopeId: SPACE_A,
      nextEpoch: 1,
      recipients: [
        { membershipId: STEWARD_ID, encPubSpki: steward.encPubSpki },
        { membershipId: MEMBER_ID, encPubSpki: member.encPubSpki },
        { membershipId: REVOKED_ID, encPubSpki: revoked.encPubSpki },
      ],
      stewardMembershipId: STEWARD_ID,
      stewardSigPriv: steward.sig.privateKey,
    });

    const stewardRing = new ScopeKeyring(SPACE_A, "space", SPACE_A);
    stewardRing.setKey(1, epoch1.nonExtractableKey);
    const oldGoal = await stewardRing.encryptCurrent("goal", GOAL_1, { title: "Epoch 1 goal" });

    // Revoke REVOKED_ID -> rotate to epoch 2
    const epoch2 = await rotateScopeEpoch({
      spaceId: SPACE_A,
      scopeType: "space",
      scopeId: SPACE_A,
      nextEpoch: 2,
      recipients: [
        { membershipId: STEWARD_ID, encPubSpki: steward.encPubSpki },
        { membershipId: MEMBER_ID, encPubSpki: member.encPubSpki },
      ],
      stewardMembershipId: STEWARD_ID,
      stewardSigPriv: steward.sig.privateKey,
    });
    expect(epoch2.envelopes.map((e) => e.recipientMembershipId)).not.toContain(REVOKED_ID);

    stewardRing.setKey(2, epoch2.nonExtractableKey);
    const newGoal = await stewardRing.encryptCurrent("goal", GOAL_2, { title: "Epoch 2 secret" });
    expect(newGoal.keyEpoch).toBe(2);

    // Remaining member can decrypt BOTH epoch 1 and epoch 2
    const memberRing = new ScopeKeyring(SPACE_A, "space", SPACE_A);
    memberRing.setKey(
      1,
      await unwrapScopeKeyEnvelope({
        envelope: epoch1.envelopes.find((e) => e.recipientMembershipId === MEMBER_ID)!,
        recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
        stewardSigPubSpki: steward.sigPubSpki,
      })
    );
    memberRing.setKey(
      2,
      await unwrapScopeKeyEnvelope({
        envelope: epoch2.envelopes.find((e) => e.recipientMembershipId === MEMBER_ID)!,
        recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
        stewardSigPubSpki: steward.sigPubSpki,
      })
    );
    expect(await memberRing.decryptEpoch("goal", GOAL_1, 1, oldGoal.ciphertext)).toEqual({
      title: "Epoch 1 goal",
    });
    expect(await memberRing.decryptEpoch("goal", GOAL_2, 2, newGoal.ciphertext)).toEqual({
      title: "Epoch 2 secret",
    });

    // ScopeKeyring rejects extractable keys
    const extractableKey = await generateScopeKey({ extractable: true });
    expect(() => memberRing.setKey(3, extractableKey)).toThrowError(SyzCryptoError);

    // Offline Space Recovery Key bundle restores epochs for a space and rejects wrong spaceId
    const { raw: spaceRecKey } = await generateRecoveryKey();
    const bundle = await exportSpaceRecoveryBundle(
      SPACE_A,
      [{ scopeType: "space", scopeId: SPACE_A, keyEpoch: 3, key: extractableKey }],
      spaceRecKey
    );
    const restored = await importSpaceRecoveryBundle(SPACE_A, bundle, spaceRecKey);
    expect(restored).toHaveLength(1);
    expect(restored[0]!.key.extractable).toBe(false);
    await expectCryptoError(
      () => importSpaceRecoveryBundle(SPACE_B, bundle, spaceRecKey),
      "DECRYPTION_FAILED"
    );
  });
});

describe("safety codes & ciphertext-only cache", () => {
  it("computes symmetric mutual safety codes and detects key substitution", async () => {
    const a = await generateIdentityKeyPair();
    const b = await generateIdentityKeyPair();
    const c = await generateIdentityKeyPair();

    const single = await computeSafetyCode({
      spaceId: SPACE_A,
      encPubSpki: a.encPubSpki,
      sigPubSpki: a.sigPubSpki,
    });
    expect(single).toMatch(/^\d{5}( \d{5}){5}$/);

    const ab = await computeMutualSafetyCode({
      spaceId: SPACE_A,
      aEncPubSpki: a.encPubSpki,
      aSigPubSpki: a.sigPubSpki,
      bEncPubSpki: b.encPubSpki,
      bSigPubSpki: b.sigPubSpki,
    });
    const ba = await computeMutualSafetyCode({
      spaceId: SPACE_A,
      aEncPubSpki: b.encPubSpki,
      aSigPubSpki: b.sigPubSpki,
      bEncPubSpki: a.encPubSpki,
      bSigPubSpki: a.sigPubSpki,
    });
    const ac = await computeMutualSafetyCode({
      spaceId: SPACE_A,
      aEncPubSpki: a.encPubSpki,
      aSigPubSpki: a.sigPubSpki,
      bEncPubSpki: c.encPubSpki,
      bSigPubSpki: c.sigPubSpki,
    });
    expect(ab).toBe(ba);
    expect(ab).not.toBe(ac);
  });

  it("refuses extractable KEKs in cache and stores only ciphertext bytes", async () => {
    const cache = new MemoryKeyCache();
    const extractable = await generateScopeKey({ extractable: true });
    await expectCryptoError(
      () => cache.putDeviceKek("dev-1", extractable),
      "EXTRACTABLE_KEY_REJECTED"
    );

    const nonExtractable = await generateScopeKey({ extractable: false });
    await cache.putDeviceKek("dev-1", nonExtractable);
    expect(await cache.getDeviceKek("dev-1")).toBe(nonExtractable);

    const secretTitle = "DO_NOT_STORE_IN_INDEXEDDB";
    const ct = await encryptPayload(nonExtractable, { title: secretTitle }, {
      spaceId: SPACE_A,
      entityType: "goal",
      entityId: GOAL_1,
      keyEpoch: 1,
      scopeType: "space",
      scopeId: SPACE_A,
    });
    await cache.putCiphertext({
      key: `${SPACE_A}:goal:${GOAL_1}`,
      spaceId: SPACE_A,
      entityType: "goal",
      entityId: GOAL_1,
      keyEpoch: 1,
      ciphertext: ct,
      updatedAt: Date.now(),
    });
    const stored = await cache.getCiphertextsBySpace(SPACE_A);
    expect(stored).toHaveLength(1);
    expect(new TextDecoder("latin1").decode(stored[0]!.ciphertext)).not.toContain(secretTitle);
    expect(utf8Encode(secretTitle).byteLength).toBeGreaterThan(0);

    await cache.wipeAll();
    expect(await cache.getCiphertextsBySpace(SPACE_A)).toEqual([]);
    expect(await cache.getDeviceKek("dev-1")).toBeUndefined();
  });
});
