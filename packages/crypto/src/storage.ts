import { openDB, type DBSchema, type IDBPDatabase } from "idb";
import { SyzCryptoError } from "./types.ts";

export interface CachedCiphertextRecord {
  key: string;
  spaceId: string;
  entityType: string;
  entityId: string;
  keyEpoch: number;
  ciphertext: Uint8Array;
  updatedAt: number;
}

export interface CachedDeviceKek {
  id: string;
  key: CryptoKey; // MUST be extractable === false
}

export interface KeyCacheStore {
  putDeviceKek(id: string, key: CryptoKey): Promise<void>;
  getDeviceKek(id: string): Promise<CryptoKey | undefined>;
  putCiphertext(record: CachedCiphertextRecord): Promise<void>;
  getCiphertextsBySpace(spaceId: string): Promise<CachedCiphertextRecord[]>;
  wipeSpace(spaceId: string): Promise<void>;
  wipeAll(): Promise<void>;
}

interface SyzCacheSchema extends DBSchema {
  device_keks: {
    key: string;
    value: CachedDeviceKek;
  };
  ciphertexts: {
    key: string;
    value: CachedCiphertextRecord;
    indexes: { by_space: string };
  };
}

/**
 * Browser IndexedDB cache holding ONLY:
 *  1) non-extractable Web Crypto KEK handles (for non-PRF device convenience)
 *  2) raw encrypted ciphertext envelopes (NEVER decrypted plaintext)
 */
export class IndexedDbKeyCache implements KeyCacheStore {
  private readonly dbName: string;
  private dbPromise: Promise<IDBPDatabase<SyzCacheSchema>> | null = null;

  constructor(dbName = "syz-e2ee-cache-v1") {
    this.dbName = dbName;
  }

  private getDb(): Promise<IDBPDatabase<SyzCacheSchema>> {
    if (!this.dbPromise) {
      const opening = openDB<SyzCacheSchema>(this.dbName, 1, {
        upgrade(db) {
          if (!db.objectStoreNames.contains("device_keks")) {
            db.createObjectStore("device_keks", { keyPath: "id" });
          }
          if (!db.objectStoreNames.contains("ciphertexts")) {
            const store = db.createObjectStore("ciphertexts", { keyPath: "key" });
            store.createIndex("by_space", "spaceId");
          }
        },
        // Another tab upgrading/deleting the DB, or the browser closing it, must not
        // leave us holding a dead handle forever.
        blocking: () => this.close(),
        terminated: () => {
          this.dbPromise = null;
        },
      });
      // A failed open (private mode, quota, blocked) must not poison every later call.
      const guarded: Promise<IDBPDatabase<SyzCacheSchema>> = opening.catch((err: unknown) => {
        if (this.dbPromise === guarded) this.dbPromise = null;
        throw err;
      });
      this.dbPromise = guarded;
    }
    return this.dbPromise;
  }

  /** Closes the connection; the next call reopens it. */
  close(): void {
    const pending = this.dbPromise;
    this.dbPromise = null;
    void pending?.then((db) => db.close()).catch(() => undefined);
  }

  async putDeviceKek(id: string, key: CryptoKey): Promise<void> {
    if (key.extractable) {
      throw new SyzCryptoError(
        "EXTRACTABLE_KEY_REJECTED",
        "Refusing to persist an extractable CryptoKey in IndexedDB"
      );
    }
    const db = await this.getDb();
    await db.put("device_keks", { id, key });
  }

  async getDeviceKek(id: string): Promise<CryptoKey | undefined> {
    const db = await this.getDb();
    const row = await db.get("device_keks", id);
    return row?.key;
  }

  async putCiphertext(record: CachedCiphertextRecord): Promise<void> {
    const db = await this.getDb();
    await db.put("ciphertexts", record);
  }

  async getCiphertextsBySpace(spaceId: string): Promise<CachedCiphertextRecord[]> {
    const db = await this.getDb();
    return db.getAllFromIndex("ciphertexts", "by_space", spaceId);
  }

  async wipeSpace(spaceId: string): Promise<void> {
    const db = await this.getDb();
    const tx = db.transaction("ciphertexts", "readwrite");
    const keys = await tx.store.index("by_space").getAllKeys(spaceId);
    for (const k of keys) {
      await tx.store.delete(k);
    }
    await tx.done;
  }

  async wipeAll(): Promise<void> {
    const db = await this.getDb();
    const tx = db.transaction(["device_keks", "ciphertexts"], "readwrite");
    await Promise.all([
      tx.objectStore("device_keks").clear(),
      tx.objectStore("ciphertexts").clear(),
    ]);
    await tx.done;
  }
}

export class MemoryKeyCache implements KeyCacheStore {
  private readonly keks = new Map<string, CryptoKey>();
  private readonly records = new Map<string, CachedCiphertextRecord>();

  async putDeviceKek(id: string, key: CryptoKey): Promise<void> {
    if (key.extractable) {
      throw new SyzCryptoError(
        "EXTRACTABLE_KEY_REJECTED",
        "Refusing to persist an extractable CryptoKey"
      );
    }
    this.keks.set(id, key);
  }

  async getDeviceKek(id: string): Promise<CryptoKey | undefined> {
    return this.keks.get(id);
  }

  async putCiphertext(record: CachedCiphertextRecord): Promise<void> {
    this.records.set(record.key, record);
  }

  async getCiphertextsBySpace(spaceId: string): Promise<CachedCiphertextRecord[]> {
    return Array.from(this.records.values()).filter((r) => r.spaceId === spaceId);
  }

  async wipeSpace(spaceId: string): Promise<void> {
    for (const [k, v] of this.records.entries()) {
      if (v.spaceId === spaceId) this.records.delete(k);
    }
  }

  async wipeAll(): Promise<void> {
    this.keks.clear();
    this.records.clear();
  }
}
