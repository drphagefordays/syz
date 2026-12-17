import { generateRecoveryKey } from "@syz/crypto";
import { describe, expect, it } from "vitest";
import { detectPossibleSecret } from "../src/lib/secret-guard.ts";

describe("M-10 secret guard", () => {
  it("flags Syz recovery keys and modern token formats", async () => {
    const { formatted } = await generateRecoveryKey();
    expect(detectPossibleSecret(`backup: ${formatted}`)).toBe("Syz recovery key");
    expect(detectPossibleSecret(formatted.toLowerCase())).toBe("Syz recovery key");
    const cases: [string, string][] = [
      ["sk-proj-" + "a".repeat(40), "API token or key"],
      ["sk-ant-api03-" + "b".repeat(40), "API token or key"],
      ["github_pat_" + "C".repeat(30), "API token or key"],
      ["ghp_" + "d".repeat(36), "API token or key"],
      ["AKIA" + "ABCDEFGHIJKLMNOP", "API token or key"],
      ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", "JSON Web Token"],
      ["-----BEGIN PGP PRIVATE KEY BLOCK-----", "private key block"],
      ["-----BEGIN OPENSSH PRIVATE KEY-----", "private key block"],
      ["https://alice:hunter2@example.org/repo", "URL with embedded password"],
      ["door code: 4821", "lock code / PIN"],
      ["password = Tr0ub4dor", "password"],
    ];
    for (const [text, label] of cases) {
      expect(detectPossibleSecret(text), text).toBe(label);
    }
    expect(detectPossibleSecret("Fix the shed door before winter")).toBeNull();
    expect(detectPossibleSecret("https://example.org/path?a=b")).toBeNull();
  });

  it("stays linear on adversarial inputs (no ReDoS)", () => {
    const attacks = [
      "-----BEGIN " + "A ".repeat(50_000),
      "pin" + " ".repeat(100_000) + "x",
      "password" + " ".repeat(100_000),
      "https://" + "a".repeat(100_000) + ":" + "b".repeat(100_000),
      "eyJ" + "a".repeat(100_000) + ".eyJ" + "a".repeat(100_000),
      "0000-".repeat(40_000),
    ];
    for (const text of attacks) {
      const t0 = performance.now();
      detectPossibleSecret(text);
      expect(performance.now() - t0).toBeLessThan(250);
    }
  });
});
