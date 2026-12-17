import { SyzSearchIndex, type IndexedDoc, type SearchHit } from "../lib/search-index.ts";

export type SearchWorkerRequest =
  | { reqId: number; type: "replaceAll"; docs: IndexedDoc[] }
  | { reqId: number; type: "upsert"; doc: IndexedDoc }
  | { reqId: number; type: "remove"; id: string }
  | { reqId: number; type: "clear" }
  | { reqId: number; type: "search"; query: string; limit?: number }
  | { reqId: number; type: "similarGoals"; title: string; excludeId?: string; limit?: number };

export type SearchWorkerResponse =
  | { reqId: number; ok: true; hits?: SearchHit[] }
  | { reqId: number; ok: false; error: string };

const index = new SyzSearchIndex();

self.onmessage = (event: MessageEvent<SearchWorkerRequest>) => {
  const msg = event.data;
  try {
    switch (msg.type) {
      case "replaceAll":
        index.replaceAll(msg.docs);
        self.postMessage({ reqId: msg.reqId, ok: true } satisfies SearchWorkerResponse);
        break;
      case "upsert":
        index.upsert(msg.doc);
        self.postMessage({ reqId: msg.reqId, ok: true } satisfies SearchWorkerResponse);
        break;
      case "remove":
        index.remove(msg.id);
        self.postMessage({ reqId: msg.reqId, ok: true } satisfies SearchWorkerResponse);
        break;
      case "clear":
        index.clear();
        self.postMessage({ reqId: msg.reqId, ok: true } satisfies SearchWorkerResponse);
        break;
      case "search":
        self.postMessage({
          reqId: msg.reqId,
          ok: true,
          hits: index.search(msg.query, msg.limit),
        } satisfies SearchWorkerResponse);
        break;
      case "similarGoals":
        self.postMessage({
          reqId: msg.reqId,
          ok: true,
          hits: index.findSimilarGoals(msg.title, msg.excludeId, msg.limit),
        } satisfies SearchWorkerResponse);
        break;
    }
  } catch (err) {
    self.postMessage({
      reqId: msg.reqId,
      ok: false,
      error: err instanceof Error ? err.message : "Search worker error",
    } satisfies SearchWorkerResponse);
  }
};
