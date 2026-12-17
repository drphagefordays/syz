/**
 * Lightweight client-side heuristic warning against pasting live credentials
 * even inside E2EE fields (any member can still read or screenshot them).
 *
 * M-10: every pattern uses bounded quantifiers and no adjacent unbounded
 * repetitions, so matching stays linear in the input length (no ReDoS), and the
 * list covers Syz's own recovery key plus current token formats.
 */
const CROCKFORD = "[0-9A-HJKMNP-TV-Z]";

const SECRET_PATTERNS: readonly { label: string; regex: RegExp }[] = [
  {
    label: "Syz recovery key",
    regex: new RegExp(`(?:^|[^0-9A-Z])(?:${CROCKFORD}{4}[- ]?){13}${CROCKFORD}{4}(?![0-9A-Z])`, "i"),
  },
  {
    label: "private key block",
    regex: /-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----/,
  },
  {
    label: "lock code / PIN",
    regex: /\b(?:pin|passcode|lock\s{0,3}code|combo|door\s{0,3}code)\s{0,4}[:=#-]?\s{0,4}\d{3,8}\b/i,
  },
  {
    label: "password",
    regex: /\b(?:password|passwd|passphrase|pwd)\s{0,4}[:=#-]\s{0,4}\S{1,200}/i,
  },
  {
    label: "URL with embedded password",
    regex: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s/:@]{1,128}:[^\s/@]{1,128}@/i,
  },
  {
    label: "API token or key",
    regex: new RegExp(
      [
        "\\bsk-(?:proj-|svcacct-|admin-|ant-)?[A-Za-z0-9_-]{20,256}", // OpenAI / Anthropic
        "\\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\\b", // GitHub classic
        "\\bgithub_pat_[A-Za-z0-9_]{20,255}\\b", // GitHub fine-grained
        "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b", // AWS access key id
        "\\bAIza[0-9A-Za-z_-]{35}\\b", // Google API key
        "\\bxox[abposr]-[A-Za-z0-9-]{10,200}", // Slack
        "\\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,200}\\b", // Stripe
        "\\bglpat-[0-9A-Za-z_-]{20,64}\\b", // GitLab
      ].join("|")
    ),
  },
  {
    label: "JSON Web Token",
    regex: /\beyJ[A-Za-z0-9_-]{8,4096}\.eyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}/,
  },
];

/** Upper bound on scanned characters; fields are far smaller in practice. */
const MAX_SCAN_CHARS = 1_000_000;

export function detectPossibleSecret(text: string): string | null {
  const input = text.length > MAX_SCAN_CHARS ? text.slice(0, MAX_SCAN_CHARS) : text;
  for (const rule of SECRET_PATTERNS) {
    if (rule.regex.test(input)) {
      return rule.label;
    }
  }
  return null;
}
