import type { IndexedDoc, SearchHit } from "./search-index.ts";
import type { SearchWorkerRequest, SearchWorkerResponse } from "../workers/search.worker.ts";

export class SearchWorkerClient {
  private readonly worker: Worker;
  private nextId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (hits: SearchHit[]) => void; reject: (err: Error) => void }
  >();

  constructor() {
    this.worker = new Worker(new URL("../workers/search.worker.ts", import.meta.url), {
      type: "module",
    });
    this.worker.onmessage = (event: MessageEvent<SearchWorkerResponse>) => {
      const msg = event.data;
      const entry = this.pending.get(msg.reqId);
      if (!entry) return;
      this.pending.delete(msg.reqId);
      if (msg.ok) entry.resolve(msg.hits ?? []);
      else entry.reject(new Error(msg.error));
    };
  }

  private call(payload: Omit<SearchWorkerRequest, "reqId">): Promise<SearchHit[]> {
    const reqId = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(reqId, { resolve, reject });
      this.worker.postMessage({ ...payload, reqId });
    });
  }

  replaceAll(docs: IndexedDoc[]): Promise<SearchHit[]> {
    return this.call({ type: "replaceAll", docs } as Omit<SearchWorkerRequest, "reqId">);
  }

  upsert(doc: IndexedDoc): Promise<SearchHit[]> {
    return this.call({ type: "upsert", doc } as Omit<SearchWorkerRequest, "reqId">);
  }

  remove(id: string): Promise<SearchHit[]> {
    return this.call({ type: "remove", id } as Omit<SearchWorkerRequest, "reqId">);
  }

  clear(): Promise<SearchHit[]> {
    return this.call({ type: "clear" });
  }

  search(query: string, limit?: number): Promise<SearchHit[]> {
    return this.call({ type: "search", query, limit } as Omit<SearchWorkerRequest, "reqId">);
  }

  findSimilarGoals(title: string, excludeId?: string, limit?: number): Promise<SearchHit[]> {
    return this.call({
      type: "similarGoals",
      title,
      excludeId,
      limit,
    } as Omit<SearchWorkerRequest, "reqId">);
  }

  terminate(): void {
    for (const entry of this.pending.values()) {
      entry.reject(new Error("Search worker terminated"));
    }
    this.pending.clear();
    this.worker.terminate();
  }
}
