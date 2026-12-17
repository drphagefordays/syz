import MiniSearch from "minisearch";

export interface IndexedDoc {
  id: string;
  entityType: "goal" | "method" | "resource";
  title: string;
  body: string;
  tags: string;
  status: string;
}

export interface SearchHit {
  id: string;
  entityType: "goal" | "method" | "resource";
  title: string;
  status: string;
  score: number;
}

const SIMILARITY_STOPWORDS = new Set([
  "the", "and", "for", "with", "from", "into", "onto", "that", "this", "these",
  "those", "our", "your", "their", "its", "are", "was", "were", "will", "would",
  "can", "could", "should", "have", "has", "had", "get", "set", "make", "out",
  "about", "over", "under", "after", "before", "all", "new", "more", "some",
  "one", "two", "per", "via", "not", "but", "how", "who", "what", "when", "where",
]);

/**
 * In-memory client-side search & similar-goal index powered by MiniSearch.
 * Runs strictly over decrypted visible items (cannot leak restricted titles).
 */
export class SyzSearchIndex {
  private index: MiniSearch<IndexedDoc>;

  constructor() {
    this.index = this.createIndex();
  }

  private createIndex(): MiniSearch<IndexedDoc> {
    return new MiniSearch<IndexedDoc>({
      fields: ["title", "body", "tags"],
      storeFields: ["entityType", "title", "status"],
      searchOptions: {
        boost: { title: 3, tags: 2, body: 1 },
        fuzzy: 0.2,
        prefix: true,
      },
    });
  }

  replaceAll(docs: readonly IndexedDoc[]): void {
    this.index = this.createIndex();
    this.index.addAll(docs);
  }

  upsert(doc: IndexedDoc): void {
    if (this.index.has(doc.id)) {
      this.index.replace(doc);
    } else {
      this.index.add(doc);
    }
  }

  remove(id: string): void {
    if (this.index.has(id)) {
      this.index.discard(id);
    }
  }

  clear(): void {
    this.index.removeAll();
  }

  search(query: string, limit = 20): SearchHit[] {
    const trimmed = query.trim();
    if (!trimmed) return [];
    return this.index
      .search(trimmed)
      .slice(0, limit)
      .map((r) => ({
        id: String(r.id),
        entityType: r.entityType as IndexedDoc["entityType"],
        title: String(r.title),
        status: String(r.status),
        score: r.score,
      }));
  }

  /**
   * Returns top open/draft goals similar to a proposed TO title (overlap hint).
   * Replaces server-side pg_trgm under full client-side E2EE.
   */
  findSimilarGoals(candidateTitle: string, excludeId?: string, limit = 3): SearchHit[] {
    const trimmed = candidateTitle.trim();
    if (trimmed.length < 4) return [];
    const tokens = trimmed
      .toLowerCase()
      .split(/[^a-z0-9]+/i)
      .filter((t) => t.length >= 3 && !SIMILARITY_STOPWORDS.has(t));
    if (tokens.length === 0) return [];
    return this.index
      .search(tokens.join(" "), {
        fields: ["title"],
        fuzzy: 0.25,
        prefix: true,
        combineWith: "OR",
        filter: (res) =>
          res.entityType === "goal" &&
          String(res.id) !== excludeId &&
          res.status !== "archived" &&
          res.status !== "completed",
      })
      .filter((r) => r.score >= 1.0)
      .slice(0, limit)
      .map((r) => ({
        id: String(r.id),
        entityType: "goal",
        title: String(r.title),
        status: String(r.status),
        score: r.score,
      }));
  }
}
