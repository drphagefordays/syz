import "fake-indexeddb/auto";
import { describe, expect, it, vi } from "vitest";
import {
  CIPHER_SUITE_V1,
  IndexedDbKeyCache,
  MAX_PLAINTEXT_BYTES,
  PBKDF2_ITERATIONS,
  ScopeKeyring,
  SyzCryptoError,
  buildAad,
  computeMutualSafetyCode,
  computeSafetyCode,
  concatBytes,
  constantTimeEqual,
  decodeFields,
  decryptPayload,
  deriveKekFromHkdf,
  describeIdentityBackup,
  encodeFields,
  encryptPayload,
  exportIdentityBackup,
  exportSpaceRecoveryBundle,
  generateIdentityKeyPair,
  generateRecoveryKey,
  generateScopeKey,
  importIdentityBackup,
  importSpaceRecoveryBundle,
  padPayload,
  randomBytes,
  rotateScopeEpoch,
  toArrayBuffer,
  toBase64,
  unpadPayload,
  unwrapScopeKeyEnvelope,
  utf8Encode,
  wrapScopeKeyEnvelope,
  type ScopeKeyEnvelope,
} from "../src/index.ts";

const SPACE_A = "11111111-1111-4111-8111-111111111111";
const SPACE_B = "22222222-2222-4222-8222-222222222222";
const CIRCLE_1 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const GOAL_1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const STEWARD_ID = "00000000-0000-4000-8000-000000000001";
const MEMBER_ID = "00000000-0000-4000-8000-000000000002";
const USER_A = "99999999-9999-4999-8999-99999999999a";
const USER_B = "99999999-9999-4999-8999-99999999999b";
const subtle = globalThis.crypto.subtle;

async function expectCryptoError(fn: () => unknown, code: string): Promise<void> {
  try {
    await fn();
    expect.unreachable(`Expected SyzCryptoError(${code})`);
  } catch (err) {
    expect(err).toBeInstanceOf(SyzCryptoError);
    expect((err as SyzCryptoError).code).toBe(code);
  }
}

const spaceMeta = {
  spaceId: SPACE_A,
  scopeType: "space" as const,
  scopeId: SPACE_A,
  entityType: "goal" as const,
  entityId: GOAL_1,
  keyEpoch: 1,
};

describe("I-3 / L-2 padding", () => {
  it("pads with zero bytes and caps plaintext size", () => {
    const padded = padPayload(utf8Encode("hi"));
    expect(Array.from(padded.subarray(6))).toEqual(new Array(padded.byteLength - 6).fill(0));
    expect(() => padPayload(new Uint8Array(MAX_PLAINTEXT_BYTES + 1))).toThrowError(SyzCryptoError);
    const lying = new Uint8Array(256);
    new DataView(lying.buffer).setUint32(0, MAX_PLAINTEXT_BYTES + 1, false);
    expect(() => unpadPayload(lying)).toThrowError(SyzCryptoError);
  });
});

describe("M-1/M-2 framing", () => {
  it("length-prefixed framing is injective where `|` joining is not", () => {
    const joinedA = ["a|b", "c"].join("|");
    const joinedB = ["a", "b|c"].join("|");
    expect(joinedA).toBe(joinedB); // the v1 ambiguity
    expect(constantTimeEqual(encodeFields(["a|b", "c"]), encodeFields(["a", "b|c"]))).toBe(false);
    const fields = decodeFields(encodeFields([utf8Encode("x"), new Uint8Array(0), utf8Encode("yz")]), 3);
    expect(fields.map((f) => f.byteLength)).toEqual([1, 0, 2]);
    expect(() => decodeFields(encodeFields(["x"]), 2)).toThrow();
  });

  it("v1 AAD collides on delimiter injection; v2 payloads do not", async () => {
    const v1a = buildAad({ ...spaceMeta, entityId: "x|1" });
    const v1b = buildAad({ ...spaceMeta, entityId: "x", keyEpoch: 1 });
    // Both contain the same tail "...|x|1|1|suite" vs "...|x|1|suite": prove v1 is string-joined
    expect(new TextDecoder().decode(v1a)).toContain("x|1|1|");
    expect(new TextDecoder().decode(v1b)).toContain("|x|1|");
    const key = await generateScopeKey();
    const ct = await encryptPayload(key, { t: 1 }, { ...spaceMeta, entityId: "x|1" });
    await expectCryptoError(
      () => decryptPayload(key, ct, { ...spaceMeta, entityId: "x", context: "1" }),
      "DECRYPTION_FAILED"
    );
  });
});

describe("H-3 payload v2 AAD binds scope and context", () => {
  it("rejects scope and context swaps and requires scope to encrypt", async () => {
    const key = await generateScopeKey();
    const ct = await encryptPayload(key, { title: "x" }, { ...spaceMeta, context: "approve:1" });
    expect(ct[0]).toBe(2);
    await expectCryptoError(
      () => decryptPayload(key, ct, { ...spaceMeta, context: "approve:2" }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () =>
        decryptPayload(key, ct, {
          ...spaceMeta,
          context: "approve:1",
          scopeType: "circle",
          scopeId: CIRCLE_1,
        }),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      () => encryptPayload(key, {}, { ...spaceMeta, scopeType: undefined }),
      "INVALID_INPUT"
    );
    await expectCryptoError(() => encryptPayload(key, {}, { ...spaceMeta, keyEpoch: 0 }), "INVALID_INPUT");
  });

  it("still opens legacy v1 ciphertexts", async () => {
    const key = await generateScopeKey();
    const iv = randomBytes(12);
    const ct = new Uint8Array(
      await subtle.encrypt(
        { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(buildAad(spaceMeta)) },
        key,
        toArrayBuffer(padPayload(utf8Encode(JSON.stringify({ title: "legacy" }))))
      )
    );
    const blob = concatBytes([new Uint8Array([1]), iv, ct]);
    expect(await decryptPayload(key, blob, spaceMeta)).toEqual({ title: "legacy" });
    // Unknown version byte is rejected outright
    const bad = blob.slice();
    bad[0] = 9;
    await expectCryptoError(() => decryptPayload(key, bad, spaceMeta), "INVALID_FORMAT");
  });
});

describe("H-5 HKDF input validation", () => {
  it("rejects empty or short IKM and short salts", async () => {
    await expectCryptoError(() => deriveKekFromHkdf(new Uint8Array(0), randomBytes(32), "x"), "WEAK_SECRET");
    await expectCryptoError(() => deriveKekFromHkdf(randomBytes(16), randomBytes(32), "x"), "WEAK_SECRET");
    await expectCryptoError(() => deriveKekFromHkdf(randomBytes(32), randomBytes(4), "x"), "INVALID_INPUT");
    await expectCryptoError(() => deriveKekFromHkdf(randomBytes(32), randomBytes(32), ""), "INVALID_INPUT");
    await expect(deriveKekFromHkdf(randomBytes(32), randomBytes(32), "x")).resolves.toBeDefined();
  });
});

async function legacyV1Backup(
  identity: Awaited<ReturnType<typeof generateIdentityKeyPair>>,
  passphrase: string
): Promise<Uint8Array> {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const base = await subtle.importKey("raw", toArrayBuffer(utf8Encode(passphrase)), "PBKDF2", false, ["deriveKey"]);
  const kek = await subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: toArrayBuffer(salt), iterations: 310_000 },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"]
  );
  const payload = {
    v: 1,
    cipherSuite: CIPHER_SUITE_V1,
    encPrivPkcs8: toBase64(new Uint8Array(await subtle.exportKey("pkcs8", identity.enc.privateKey))),
    encPubSpki: toBase64(identity.encPubSpki),
    sigPrivPkcs8: toBase64(new Uint8Array(await subtle.exportKey("pkcs8", identity.sig.privateKey))),
    sigPubSpki: toBase64(identity.sigPubSpki),
  };
  const ct = new Uint8Array(
    await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(utf8Encode(`syz-v1-id-backup|passphrase|${CIPHER_SUITE_V1}`)),
      },
      kek,
      toArrayBuffer(padPayload(utf8Encode(JSON.stringify(payload))))
    )
  );
  return concatBytes([new Uint8Array([1]), salt, iv, ct]);
}

describe("H-6 / H-7 / M-4 identity backups v2", () => {
  it("binds backups to the user id and checks restored keys", async () => {
    const id = await generateIdentityKeyPair({ extractable: true });
    const other = await generateIdentityKeyPair();
    const { raw } = await generateRecoveryKey();
    const blob = await exportIdentityBackup(id, raw, "recovery", { userId: USER_A });
    expect(describeIdentityBackup(blob)).toEqual({ version: 3, kdf: "hkdf", iterations: null });

    // Another account cannot adopt this blob (AAD binds user id)
    await expectCryptoError(() => importIdentityBackup(blob, raw, "recovery", { userId: USER_B }), "DECRYPTION_FAILED");
    await expectCryptoError(() => importIdentityBackup(blob, raw, "recovery"), "INVALID_INPUT");
    // Restored keys must match the account's registered keys
    await expectCryptoError(
      () =>
        importIdentityBackup(blob, raw, "recovery", {
          userId: USER_A,
          expectedEncPubSpki: other.encPubSpki,
          expectedSigPubSpki: id.sigPubSpki,
        }),
      "KEY_MISMATCH"
    );
    const ok = await importIdentityBackup(blob, raw, "recovery", {
      userId: USER_A,
      expectedEncPubSpki: id.encPubSpki,
      expectedSigPubSpki: id.sigPubSpki,
    });
    expect(ok.enc.privateKey.extractable).toBe(false);

    // The exporter requires a user id
    await expectCryptoError(
      () => exportIdentityBackup(id, raw, "recovery", { userId: "" }),
      "INVALID_INPUT"
    );
  });

  it("uses a versioned PBKDF2 header with 600k iterations, NFC, and a 12-char floor", async () => {
    const id = await generateIdentityKeyPair({ extractable: true });
    const composed = "caf\u00e9-garden-shed";
    const decomposed = "cafe\u0301-garden-shed";
    const blob = await exportIdentityBackup(id, composed, "passphrase", { userId: USER_A });
    expect(describeIdentityBackup(blob)).toEqual({ version: 3, kdf: "pbkdf2", iterations: PBKDF2_ITERATIONS });
    expect(PBKDF2_ITERATIONS).toBeGreaterThanOrEqual(600_000);
    const restored = await importIdentityBackup(blob, decomposed, "passphrase", { userId: USER_A });
    expect(restored.sigPubSpki).toEqual(id.sigPubSpki);

    await expectCryptoError(
      () => exportIdentityBackup(id, "short-pass", "passphrase", { userId: USER_A }),
      "WEAK_SECRET"
    );

    // Header tampering: iterations bound into AAD (and range-checked)
    const lowered = blob.slice();
    new DataView(lowered.buffer).setUint32(2, 200_000, false);
    await expectCryptoError(() => importIdentityBackup(lowered, composed, "passphrase", { userId: USER_A }), "DECRYPTION_FAILED");
    const absurd = blob.slice();
    new DataView(absurd.buffer).setUint32(2, 0xffffffff, false);
    await expectCryptoError(() => importIdentityBackup(absurd, composed, "passphrase", { userId: USER_A }), "INVALID_INPUT");
    // KDF/context mismatch is rejected before any work
    await expectCryptoError(() => importIdentityBackup(blob, randomBytes(32), "prf", { userId: USER_A }), "INVALID_INPUT");
  }, 30_000);

  it("still restores legacy v1 passphrase backups", async () => {
    const id = await generateIdentityKeyPair({ extractable: true });
    const blob = await legacyV1Backup(id, "legacy passphrase 123");
    expect(describeIdentityBackup(blob).version).toBe(1);
    const restored = await importIdentityBackup(blob, "legacy passphrase 123", "passphrase", {
      expectedEncPubSpki: id.encPubSpki,
      expectedSigPubSpki: id.sigPubSpki,
    });
    expect(restored.enc.privateKey.extractable).toBe(false);
  }, 30_000);
});

async function legacyV1Envelope(params: {
  scopeKey: CryptoKey;
  recipientEncPubSpki: Uint8Array;
  stewardSigPriv: CryptoKey;
}): Promise<ScopeKeyEnvelope> {
  const meta = {
    v: 1,
    cipherSuite: CIPHER_SUITE_V1,
    spaceId: SPACE_A,
    scopeType: "space",
    scopeId: SPACE_A,
    keyEpoch: 1,
    recipientMembershipId: MEMBER_ID,
    wrappedByMembershipId: STEWARD_ID,
  };
  const header = utf8Encode(JSON.stringify(meta));
  const eph = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ephSpki = new Uint8Array(await subtle.exportKey("spki", eph.publicKey));
  const recip = await subtle.importKey("spki", toArrayBuffer(params.recipientEncPubSpki), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const bits = await subtle.deriveBits({ name: "ECDH", public: recip }, eph.privateKey, 256);
  const hk = await subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
  const wrapKey = await subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: await subtle.digest("SHA-256", toArrayBuffer(header)), info: toArrayBuffer(utf8Encode("syz-v1-wrap")) },
    hk,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey"]
  );
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await subtle.wrapKey("raw", params.scopeKey, wrapKey, { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(header) })
  );
  const len = new Uint8Array([0, ephSpki.byteLength]);
  const wrappedKey = concatBytes([new Uint8Array([1]), len, ephSpki, iv, ct]);
  const signature = new Uint8Array(
    await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      params.stewardSigPriv,
      toArrayBuffer(concatBytes([utf8Encode("syz-v1-env-sig|"), header, wrappedKey]))
    )
  );
  return {
    spaceId: SPACE_A,
    scopeType: "space",
    scopeId: SPACE_A,
    keyEpoch: 1,
    cipherSuite: CIPHER_SUITE_V1,
    recipientMembershipId: MEMBER_ID,
    wrappedByMembershipId: STEWARD_ID,
    wrappedKey,
    signature,
  };
}

describe("H-2 / M-1 envelopes v2", () => {
  it("binds recipient key into HKDF, validates fields, and dual-reads v1", async () => {
    const steward = await generateIdentityKeyPair();
    const member = await generateIdentityKeyPair();
    const other = await generateIdentityKeyPair();
    const scopeKey = await generateScopeKey({ extractable: true });
    const env = await wrapScopeKeyEnvelope({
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
    expect(env.wrappedKey[0]).toBe(2);
    expect(env.signature.byteLength).toBe(64);
    const base = {
      envelope: env,
      recipientEncPriv: member.enc.privateKey,
      recipientEncPubSpki: member.encPubSpki,
      stewardSigPubSpki: steward.sigPubSpki,
    };
    await expect(unwrapScopeKeyEnvelope(base)).resolves.toBeDefined();
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, recipientEncPubSpki: undefined }), "INVALID_INPUT");
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, recipientEncPubSpki: other.encPubSpki }), "DECRYPTION_FAILED");
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, expected: { spaceId: SPACE_B } }), "ENVELOPE_MISMATCH");
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, expected: { recipientMembershipId: STEWARD_ID } }), "ENVELOPE_MISMATCH");
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, envelope: { ...env, scopeId: CIRCLE_1 } }), "ENVELOPE_MISMATCH");
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, envelope: { ...env, keyEpoch: 0 } }), "INVALID_INPUT");

    const flipped = env.wrappedKey.slice();
    flipped[flipped.byteLength - 1] = (flipped[flipped.byteLength - 1] ?? 0) ^ 1;
    await expectCryptoError(() => unwrapScopeKeyEnvelope({ ...base, envelope: { ...env, wrappedKey: flipped } }), "INVALID_SIGNATURE");
    await expectCryptoError(
      () => unwrapScopeKeyEnvelope({ ...base, envelope: { ...env, wrappedKey: env.wrappedKey.subarray(0, 40) } }),
      "INVALID_FORMAT"
    );
    await expectCryptoError(
      () => unwrapScopeKeyEnvelope({ ...base, envelope: { ...env, signature: env.signature.subarray(0, 63) } }),
      "INVALID_SIGNATURE"
    );

    const legacy = await legacyV1Envelope({
      scopeKey,
      recipientEncPubSpki: member.encPubSpki,
      stewardSigPriv: steward.sig.privateKey,
    });
    const legacyKey = await unwrapScopeKeyEnvelope({ ...base, envelope: legacy });
    expect(legacyKey.extractable).toBe(false);
  });

  it("rotation rejects bad epochs and duplicate recipients", async () => {
    const steward = await generateIdentityKeyPair();
    const common = {
      spaceId: SPACE_A,
      scopeType: "space" as const,
      scopeId: SPACE_A,
      stewardMembershipId: STEWARD_ID,
      stewardSigPriv: steward.sig.privateKey,
    };
    const r = { membershipId: STEWARD_ID, encPubSpki: steward.encPubSpki };
    await expectCryptoError(() => rotateScopeEpoch({ ...common, nextEpoch: 0, recipients: [r] }), "INVALID_INPUT");
    await expectCryptoError(() => rotateScopeEpoch({ ...common, nextEpoch: 2, recipients: [] }), "INVALID_INPUT");
    await expectCryptoError(() => rotateScopeEpoch({ ...common, nextEpoch: 2, recipients: [r, r] }), "INVALID_INPUT");
  });
});

describe("L-3 keyring validation", () => {
  it("rejects bad epochs, wrong algorithms, and conflicting keys", async () => {
    const ring = new ScopeKeyring(SPACE_A, "space", SPACE_A);
    const k1 = await generateScopeKey();
    const k2 = await generateScopeKey();
    expect(() => ring.setKey(0, k1)).toThrowError(SyzCryptoError);
    expect(() => ring.setKey(1.5, k1)).toThrowError(SyzCryptoError);
    const hmac = await subtle.generateKey({ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    expect(() => ring.setKey(1, hmac)).toThrowError(SyzCryptoError);
    ring.setKey(1, k1);
    ring.setKey(1, k1); // idempotent
    try {
      ring.setKey(1, k2);
      expect.unreachable();
    } catch (err) {
      expect((err as SyzCryptoError).code).toBe("KEY_CONFLICT");
    }
    // Circle-scoped ciphertext cannot be opened by a space ring sharing the same key
    const circle = new ScopeKeyring(SPACE_A, "circle", CIRCLE_1);
    circle.setKey(1, k1);
    const ct = await circle.encryptCurrent("goal", GOAL_1, { t: 1 });
    await expectCryptoError(() => ring.decryptEpoch("goal", GOAL_1, 1, ct.ciphertext), "DECRYPTION_FAILED");
  });
});

describe("M-6 space recovery bundle validation", () => {
  async function craftBundle(recovery: Uint8Array, payload: unknown): Promise<Uint8Array> {
    const salt = randomBytes(32);
    const header = concatBytes([new Uint8Array([2]), salt]);
    const kek = await deriveKekFromHkdf(recovery, salt, "syz-v2-space-recovery");
    const iv = randomBytes(12);
    const ct = new Uint8Array(
      await subtle.encrypt(
        {
          name: "AES-GCM",
          iv: toArrayBuffer(iv),
          additionalData: toArrayBuffer(encodeFields(["syz-v2-space-recovery", SPACE_A, CIPHER_SUITE_V1, header])),
        },
        kek,
        toArrayBuffer(padPayload(utf8Encode(JSON.stringify(payload))))
      )
    );
    return concatBytes([header, iv, ct]);
  }

  it("round-trips v2 bundles and rejects malformed content", async () => {
    const { raw } = await generateRecoveryKey();
    const k = await generateScopeKey({ extractable: true });
    const bundle = await exportSpaceRecoveryBundle(
      SPACE_A,
      [
        { scopeType: "space", scopeId: SPACE_A, keyEpoch: 1, key: k },
        { scopeType: "circle", scopeId: CIRCLE_1, keyEpoch: 1, key: k },
      ],
      raw
    );
    expect(bundle[0]).toBe(3);
    expect(await importSpaceRecoveryBundle(SPACE_A, bundle, raw)).toHaveLength(2);
    await expectCryptoError(() => importSpaceRecoveryBundle(SPACE_A, bundle, randomBytes(32)), "DECRYPTION_FAILED");
    await expectCryptoError(
      () => exportSpaceRecoveryBundle(SPACE_A, [{ scopeType: "space", scopeId: SPACE_B, keyEpoch: 1, key: k }], raw),
      "INVALID_FORMAT"
    );

    // v3 wraps entries one by one; dropping or reordering them must still fail (M-4 review).
    const tamper = async (edit: (entries: unknown[]) => unknown[]) => {
      const head = bundle.subarray(0, 33);
      const json = JSON.parse(new TextDecoder().decode(bundle.subarray(33))) as { entries: unknown[] };
      json.entries = edit(json.entries);
      return concatBytes([head, utf8Encode(JSON.stringify(json))]);
    };
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await tamper((e) => e.slice(0, 1)), raw),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await tamper((e) => [...e].reverse()), raw),
      "DECRYPTION_FAILED"
    );
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await tamper(() => []), raw),
      "INVALID_FORMAT"
    );
    await expectCryptoError(() => exportSpaceRecoveryBundle(SPACE_A, [], raw), "INVALID_INPUT");

    const good = { v: 2, cipherSuite: CIPHER_SUITE_V1, spaceId: SPACE_A, exportedAt: "", entries: [] as unknown[] };
    const shortKey = { scopeType: "space", scopeId: SPACE_A, keyEpoch: 1, rawKeyB64: toBase64(randomBytes(16)) };
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await craftBundle(raw, { ...good, entries: [shortKey] }), raw),
      "INVALID_FORMAT"
    );
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await craftBundle(raw, { ...good, cipherSuite: "v9" }), raw),
      "INVALID_FORMAT"
    );
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await craftBundle(raw, { ...good, entries: "nope" }), raw),
      "INVALID_FORMAT"
    );
    const dup = { scopeType: "space", scopeId: SPACE_A, keyEpoch: 1, rawKeyB64: toBase64(randomBytes(32)) };
    await expectCryptoError(
      async () => importSpaceRecoveryBundle(SPACE_A, await craftBundle(raw, { ...good, entries: [dup, dup] }), raw),
      "INVALID_FORMAT"
    );
  });
});

describe("M-9 safety codes v2", () => {
  it("renders 30/60 digits, binds the space, and rejects invalid keys", async () => {
    const a = await generateIdentityKeyPair();
    const b = await generateIdentityKeyPair();
    const single = await computeSafetyCode({ spaceId: SPACE_A, encPubSpki: a.encPubSpki, sigPubSpki: a.sigPubSpki });
    expect(single).toMatch(/^\d{5}( \d{5}){5}$/);
    const otherSpace = await computeSafetyCode({ spaceId: SPACE_B, encPubSpki: a.encPubSpki, sigPubSpki: a.sigPubSpki });
    expect(otherSpace).not.toBe(single);
    const mutual = await computeMutualSafetyCode({
      spaceId: SPACE_A,
      aEncPubSpki: a.encPubSpki,
      aSigPubSpki: a.sigPubSpki,
      bEncPubSpki: b.encPubSpki,
      bSigPubSpki: b.sigPubSpki,
    });
    expect(mutual).toMatch(/^\d{5}( \d{5}){11}$/);
    expect(mutual.replace(/ /g, "")).toContain(single.replace(/ /g, ""));
    await expect(
      computeSafetyCode({ spaceId: SPACE_A, encPubSpki: randomBytes(91), sigPubSpki: a.sigPubSpki })
    ).rejects.toBeDefined();
  });
});

describe("M-7 IndexedDbKeyCache", () => {
  it("stores ciphertext, wipes per space, and recovers from a failed open", async () => {
    const cache = new IndexedDbKeyCache(`syz-test-${Math.random()}`);
    const record = {
      key: `u1:${SPACE_A}:snapshot`,
      spaceId: SPACE_A,
      entityType: "space_snapshot",
      entityId: SPACE_A,
      keyEpoch: 1,
      ciphertext: randomBytes(64),
      updatedAt: Date.now(),
    };
    await cache.putCiphertext(record);
    await cache.putCiphertext({ ...record, key: `u1:${SPACE_B}:snapshot`, spaceId: SPACE_B });
    expect(await cache.getCiphertextsBySpace(SPACE_A)).toHaveLength(1);
    await cache.wipeSpace(SPACE_A);
    expect(await cache.getCiphertextsBySpace(SPACE_A)).toHaveLength(0);
    expect(await cache.getCiphertextsBySpace(SPACE_B)).toHaveLength(1);
    await cache.wipeAll();
    expect(await cache.getCiphertextsBySpace(SPACE_B)).toHaveLength(0);

    const flaky = new IndexedDbKeyCache(`syz-flaky-${Math.random()}`);
    const realOpen = indexedDB.open.bind(indexedDB);
    const spy = vi.spyOn(indexedDB, "open").mockImplementationOnce(() => {
      throw new Error("simulated private-mode failure");
    });
    await expect(flaky.getCiphertextsBySpace(SPACE_A)).rejects.toThrow("simulated");
    spy.mockImplementation(realOpen);
    // The failed open must not poison later calls
    await expect(flaky.getCiphertextsBySpace(SPACE_A)).resolves.toEqual([]);
    spy.mockRestore();
  });
});
