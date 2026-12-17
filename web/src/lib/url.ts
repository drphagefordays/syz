/**
 * Validates an external reference URL and returns its normalized href only if
 * it uses the `http:` or `https:` scheme. Blocks `javascript:`, `data:`,
 * `file:`, `vbscript:`, and malformed URLs.
 */
export function safeExternalUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}
