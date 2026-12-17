const SECRET_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  { label: "lock code / PIN", regex: /\b(pin|passcode|lock\s*code|combo|door\s*code)\s*[:=#-]?\s*\d{3,8}\b/i },
  { label: "password", regex: /\b(password|passwd|pwd)\s*[:=#-]\s*\S+/i },
  { label: "API token or key", regex: /\b(sk-[a-zA-Z0-9]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16})\b/ },
  { label: "private key block", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
];

/**
 * Lightweight client-side heuristic warning against pasting live credentials
 * even inside E2EE fields (since any member can still screenshot their screen).
 */
export function detectPossibleSecret(text: string): string | null {
  for (const rule of SECRET_PATTERNS) {
    if (rule.regex.test(text)) {
      return rule.label;
    }
  }
  return null;
}
