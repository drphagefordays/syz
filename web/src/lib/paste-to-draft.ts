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
    .map((l) => l.replace(/^\s*[-*•]\s*/, "").trim())
    .filter((l) => l.length > 0);

  let goalTitle = "";
  const methods: string[] = [];
  const resources: string[] = [];

  for (const line of lines) {
    const toMatch = line.match(/^to\s*:\s*(.+)$/i);
    if (toMatch?.[1]) {
      if (!goalTitle) goalTitle = toMatch[1].trim();
      continue;
    }
    const byMatch = line.match(/^by\s*:\s*(.+)$/i);
    if (byMatch?.[1]) {
      methods.push(byMatch[1].trim());
      continue;
    }
    const usingMatch = line.match(/^(?:using|need|needs|tool)\s*:\s*(.+)$/i);
    if (usingMatch?.[1]) {
      for (const part of usingMatch[1].split(/[,;·]/)) {
        const cleaned = part.trim();
        if (cleaned) resources.push(cleaned);
      }
      continue;
    }
    if (!goalTitle) goalTitle = line;
    else methods.push(line);
  }

  return { goalTitle, methods, resources };
}
