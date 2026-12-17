export interface ParsedDraftTriad {
  goalTitle: string;
  methods: string[];
  resources: string[];
}

/**
 * Lightweight, zero-LLM client-side helper ("Conversation-First"):
 * Converts pasted chat messages or bullet notes into a draft TO / BY / USING suggestion.
 * Recognizes optional `TO:`, `BY:`, `USING:` prefixes; otherwise treats the first line
 * as the TO goal and remaining non-empty lines as candidate BY methods.
 */
export function parseNotesToDraftTriad(raw: string): ParsedDraftTriad {
  const lines = raw
    .split(/\r?\n/)
    .map((l) =>
      l
        .replace(/^\s*(?:(?:\d+[.)]|[-*•]|\[[ xX]\])\s*)+/, "")
        .trim()
    )
    .filter((l) => l.length > 0);

  let goalTitle = "";
  const methods: string[] = [];
  const seenMethods = new Set<string>();
  const resources: string[] = [];
  const seenResources = new Set<string>();

  const pushMethod = (val: string) => {
    const cleaned = val.trim();
    const key = cleaned.toLowerCase();
    if (!cleaned || seenMethods.has(key)) return;
    seenMethods.add(key);
    methods.push(cleaned);
  };

  const pushResource = (val: string) => {
    const cleaned = val.trim();
    const key = cleaned.toLowerCase();
    if (!cleaned || seenResources.has(key)) return;
    seenResources.add(key);
    resources.push(cleaned);
  };

  for (const line of lines) {
    const toMatch = line.match(/^to\s*:\s*(.+)$/i);
    if (toMatch?.[1]) {
      if (!goalTitle) goalTitle = toMatch[1].trim();
      continue;
    }
    const byMatch = line.match(/^by\s*:\s*(.+)$/i);
    if (byMatch?.[1]) {
      pushMethod(byMatch[1]);
      continue;
    }
    const usingMatch = line.match(/^(?:using|need|needs|tool)\s*:\s*(.+)$/i);
    if (usingMatch?.[1]) {
      for (const part of usingMatch[1].split(/[,;·]/)) {
        pushResource(part);
      }
      continue;
    }
    if (!goalTitle) goalTitle = line;
    else pushMethod(line);
  }

  return { goalTitle, methods, resources };
}
