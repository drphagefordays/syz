import {
  Check,
  Copy,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Moon,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useVault } from "../../crypto/session.tsx";
import { copyToClipboard } from "../../lib/clipboard.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import type { SyzTheme } from "../../lib/theme.ts";
import { Badge, Button, Card, HelpTip, Input } from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";

function formatUnlockMethods(hasPrf: boolean, hasPassphrase: boolean): string {
  const parts: string[] = [];
  if (hasPrf) parts.push("Passkey");
  if (hasPassphrase) parts.push("local passphrase");
  parts.push("recovery key");
  if (parts.length === 1) return parts[0]!;
  if (parts.length === 2) return `${parts[0]} or ${parts[1]}`;
  return `${parts.slice(0, -1).join(", ")}, or ${parts[parts.length - 1]}`;
}

export function AuthScreen({
  theme,
  onToggleTheme,
}: {
  theme: SyzTheme;
  onToggleTheme: () => void;
}) {
  const {
    status,
    me,
    pendingRecoveryKey,
    serverReachable,
    acknowledgeRecoveryKey,
    registerPasskey,
    loginPasskey,
    unlockWithRecoveryKey,
    unlockWithPassphrase,
    signOut,
  } = useVault();

  const [mode, setMode] = useState<"signin" | "register">("register");
  const [passphrase, setPassphrase] = useState("");
  const [passphraseConfirm, setPassphraseConfirm] = useState("");
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [unlockInput, setUnlockInput] = useState("");
  const [showUnlock, setShowUnlock] = useState(false);
  const [unlockMethod, setUnlockMethod] = useState<"recovery" | "passphrase">("recovery");
  const [savedConfirmed, setSavedConfirmed] = useState(false);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (status === "locked" && me) {
      setUnlockMethod(me.key_backup_passphrase_b64 ? "passphrase" : "recovery");
      setUnlockInput("");
      setError(null);
    }
  }, [status, me]);

  // Warn before accidentally closing/reloading before saving the one-time recovery key
  useEffect(() => {
    if (!pendingRecoveryKey) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [pendingRecoveryKey]);

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (passphrase) {
      if (passphrase.length < 12) {
        setError("Optional fallback passphrase must be at least 12 characters.");
        return;
      }
      if (passphrase !== passphraseConfirm) {
        setError("Passphrases do not match.");
        return;
      }
    }
    setBusy(true);
    try {
      await registerPasskey(passphrase || undefined);
      setPassphrase("");
      setPassphraseConfirm("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey registration failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleLogin() {
    setError(null);
    setBusy(true);
    try {
      await loginPasskey();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Passkey sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlock(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      if (unlockMethod === "recovery") {
        await unlockWithRecoveryKey(unlockInput);
      } else {
        await unlockWithPassphrase(unlockInput);
      }
      setUnlockInput("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not unlock vault");
    } finally {
      setBusy(false);
    }
  }

  async function copyRecovery() {
    if (!pendingRecoveryKey) return;
    const ok = await copyToClipboard(pendingRecoveryKey);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } else {
      setError("Clipboard blocked — please select and copy the key manually or download it.");
    }
  }

  function downloadRecoveryTxt() {
    if (!pendingRecoveryKey) return;
    const content = [
      "Syz Personal 256-bit Identity Recovery Key",
      `Generated: ${new Date().toISOString()}`,
      `Host: ${window.location.origin}`,
      "",
      pendingRecoveryKey,
      "",
      "Keep this key offline or in a trusted password manager.",
      "Syz stores no email or password and cannot reset this key.",
    ].join("\n");
    const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "syz-recovery-key.txt";
    a.click();
    URL.revokeObjectURL(url);
  }

  const hostname = window.location.hostname;
  const isIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  const isLoopbackIp =
    hostname === "127.0.0.1" || hostname === "0.0.0.0" || hostname === "[::1]" || hostname === "::1";
  const localhostUrl = isLoopbackIp
    ? `${window.location.protocol}//localhost${window.location.port ? `:${window.location.port}` : ""}${window.location.pathname}${window.location.search}${window.location.hash}`
    : null;

  return (
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-10">
      <div className="absolute right-4 top-4 print:hidden">
        <Button variant="ghost" onClick={onToggleTheme} aria-label="Toggle theme">
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          <span className="text-xs">{theme === "dark" ? "Daylight" : "Cosmic"}</span>
        </Button>
      </div>

      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center print:hidden">
          <SyzLogo className="mb-3 h-12 w-12" />
          <div className="flex items-center gap-1.5">
            <h1 className="text-2xl font-semibold tracking-tight">Syz</h1>
            <HelpTip content={SYZ_GLOSSARY.syz} label="What does Syz mean?" />
          </div>
          <p className="mt-1 text-sm text-syz-muted">
            End-to-end encrypted coordination for collective action.
          </p>
        </div>

        {isIpAddress && (
          <Card className="border-syz-amber/60 bg-syz-amber/10 text-xs text-syz-amberInk print:hidden">
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-syz-amber" />
              <div className="space-y-1.5">
                <p className="font-semibold">Passkeys require a domain name, not an IP address</p>
                <p className="opacity-90">
                  Browsers reject WebAuthn on <code className="font-mono">{hostname}</code>.
                  {localhostUrl
                    ? " Open the localhost address instead:"
                    : " Access this server via its configured HTTPS domain (for example a Tailscale Funnel hostname)."}
                </p>
                {localhostUrl && (
                  <a
                    href={localhostUrl}
                    className="inline-block rounded-md border border-syz-amber/60 bg-syz-amber/20 px-2.5 py-1 font-mono text-[11px] font-medium hover:bg-syz-amber/30"
                  >
                    Open {localhostUrl}
                  </a>
                )}
              </div>
            </div>
          </Card>
        )}

        {!serverReachable && (
          <Card className="border-syz-amber/60 bg-syz-amber/10 text-xs text-syz-amberInk print:hidden">
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-syz-amber" />
              <div className="space-y-1">
                <p className="font-semibold">Server not reachable right now</p>
                <p className="opacity-90">
                  {status === "locked" && me
                    ? "You can still unlock your vault with your passphrase or recovery key to view cached snapshots offline."
                    : "Check your internet connection or ask your space steward if the host is online."}
                </p>
                <details className="pt-0.5">
                  <summary className="cursor-pointer font-medium hover:underline">
                    Self-host / operator instructions
                  </summary>
                  <p className="mt-1 opacity-90">
                    Start the stack with{" "}
                    <code className="font-mono">docker compose --profile full up</code> (or run
                    PostgreSQL 16 and <code className="font-mono">cargo run</code> in{" "}
                    <code className="font-mono">server/</code>).
                  </p>
                </details>
              </div>
            </div>
          </Card>
        )}

        {pendingRecoveryKey ? (
          <Card className="syz-print-card space-y-4 border-syz-cyan/60">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-syz-cyan print:hidden" />
              <h2 className="text-base font-semibold">Save your 256-bit recovery key</h2>
              <span className="print:hidden">
                <HelpTip content={SYZ_GLOSSARY.recoveryKey} label="About recovery keys" />
              </span>
            </div>
            <p className="text-xs leading-relaxed text-syz-muted">
              Syz stores <strong>no email address or password</strong> and cannot reset your
              encryption key. If you lose your Passkey device, this recovery key is the only way to
              unlock your encrypted identity backup.
            </p>
            <div className="select-all break-all rounded-lg border border-syz-border bg-syz-bg p-3 font-mono text-xs leading-6 tracking-wider text-syz-cyanInk">
              {pendingRecoveryKey}
            </div>
            {error && (
              <p role="alert" className="text-xs text-syz-magenta print:hidden">
                {error}
              </p>
            )}
            <div className="flex flex-wrap gap-2 print:hidden">
              <Button variant="secondary" className="flex-1" onClick={copyRecovery}>
                {copied ? (
                  <Check className="h-4 w-4 text-syz-emerald" />
                ) : (
                  <Copy className="h-4 w-4" />
                )}
                {copied ? "Copied" : "Copy key"}
              </Button>
              <Button variant="secondary" onClick={downloadRecoveryTxt}>
                <Download className="h-4 w-4" />
                Download .txt
              </Button>
              <Button variant="secondary" onClick={() => window.print()}>
                Print
              </Button>
            </div>
            <label className="flex cursor-pointer items-start gap-2 text-xs text-syz-muted print:hidden">
              <input
                type="checkbox"
                checked={savedConfirmed}
                onChange={(e) => setSavedConfirmed(e.target.checked)}
                className="mt-0.5 accent-syz-cyan"
              />
              <span>I have stored this recovery key offline or in a password manager.</span>
            </label>
            <Button
              className="w-full print:hidden"
              disabled={!savedConfirmed}
              onClick={acknowledgeRecoveryKey}
            >
              Continue to Syz
            </Button>
          </Card>
        ) : status === "locked" && me ? (
          <Card className="space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="h-5 w-5 text-syz-cyan" />
                <h2 className="text-base font-semibold">Vault locked</h2>
              </div>
              <Badge tone="neutral">{serverReachable ? "Signed in" : "Offline"}</Badge>
            </div>
            <p className="text-xs text-syz-muted">
              Your session is active, but encryption keys were cleared from memory. Unlock with your{" "}
              {formatUnlockMethods(
                Boolean(me.key_backup_prf_b64 && serverReachable),
                Boolean(me.key_backup_passphrase_b64)
              )}
              .
            </p>
            {me.key_backup_prf_b64 && serverReachable && (
              <Button variant="secondary" className="w-full" onClick={handleLogin} disabled={busy}>
                <KeyRound className="h-4 w-4" />
                {busy ? "Waiting for Passkey..." : "Unlock with Passkey"}
              </Button>
            )}
            {me.key_backup_passphrase_b64 && (
              <div
                role="tablist"
                aria-label="Unlock method"
                className="flex rounded-lg border border-syz-border bg-syz-bg p-1 text-xs"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={unlockMethod === "recovery"}
                  onClick={() => {
                    setUnlockMethod("recovery");
                    setUnlockInput("");
                    setShowUnlock(false);
                    setError(null);
                  }}
                  className={`flex-1 rounded-md py-1.5 font-medium ${
                    unlockMethod === "recovery" ? "bg-syz-surface2 text-syz-text" : "text-syz-muted"
                  }`}
                >
                  Recovery key
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={unlockMethod === "passphrase"}
                  onClick={() => {
                    setUnlockMethod("passphrase");
                    setUnlockInput("");
                    setShowUnlock(false);
                    setError(null);
                  }}
                  className={`flex-1 rounded-md py-1.5 font-medium ${
                    unlockMethod === "passphrase"
                      ? "bg-syz-surface2 text-syz-text"
                      : "text-syz-muted"
                  }`}
                >
                  Passphrase
                </button>
              </div>
            )}
            <form onSubmit={handleUnlock} className="space-y-3">
              <div className="relative">
                <Input
                  type={unlockMethod === "passphrase" && !showUnlock ? "password" : "text"}
                  value={unlockInput}
                  onChange={(e) => setUnlockInput(e.target.value)}
                  aria-label={
                    unlockMethod === "recovery" ? "256-bit recovery key" : "Fallback passphrase"
                  }
                  placeholder={
                    unlockMethod === "recovery"
                      ? "XXXX-XXXX-XXXX-..."
                      : "Enter fallback passphrase"
                  }
                  className={unlockMethod === "passphrase" ? "pr-10" : ""}
                  autoComplete="off"
                  required
                />
                {unlockMethod === "passphrase" && (
                  <button
                    type="button"
                    onClick={() => setShowUnlock((s) => !s)}
                    aria-label={showUnlock ? "Hide passphrase" : "Show passphrase"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-syz-muted hover:text-syz-text"
                  >
                    {showUnlock ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                )}
              </div>
              {error && (
                <p role="alert" className="text-xs text-syz-magenta">
                  {error}
                </p>
              )}
              <Button type="submit" className="w-full" disabled={busy}>
                <KeyRound className="h-4 w-4" />
                {busy ? "Unlocking..." : "Unlock vault"}
              </Button>
            </form>
            <Button variant="ghost" className="w-full text-xs" onClick={signOut}>
              Sign out and wipe local cache
            </Button>
          </Card>
        ) : (
          <Card className="space-y-4">
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="flex rounded-lg border border-syz-border bg-syz-bg p-1 text-xs"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === "register"}
                onClick={() => {
                  setMode("register");
                  setError(null);
                }}
                className={`flex-1 rounded-md py-1.5 font-medium ${
                  mode === "register" ? "bg-syz-surface2 text-syz-text" : "text-syz-muted"
                }`}
              >
                Create Passkey
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "signin"}
                onClick={() => {
                  setMode("signin");
                  setError(null);
                }}
                className={`flex-1 rounded-md py-1.5 font-medium ${
                  mode === "signin" ? "bg-syz-surface2 text-syz-text" : "text-syz-muted"
                }`}
              >
                Sign in
              </button>
            </div>

            {mode === "register" ? (
              <form onSubmit={handleRegister} className="space-y-3">
                <p className="text-xs leading-relaxed text-syz-muted">
                  No email address or real name required. Your browser generates your E2EE keys
                  locally and seals them to your Passkey and a 256-bit recovery key.
                </p>
                <div className="space-y-1.5">
                  <div className="flex items-start justify-between gap-1.5">
                    <label
                      className="text-xs font-medium text-syz-muted"
                      htmlFor="opt-pw"
                    >
                      Optional fallback passphrase (only needed if your Passkey cannot unlock the
                      vault on this browser)
                    </label>
                    <HelpTip content={SYZ_GLOSSARY.passphrase} label="About unlock passphrase" />
                  </div>
                  <div className="relative">
                    <Input
                      id="opt-pw"
                      type={showPassphrase ? "text" : "password"}
                      value={passphrase}
                      onChange={(e) => {
                        setPassphrase(e.target.value);
                        if (!e.target.value) setPassphraseConfirm("");
                      }}
                      placeholder="Optional, 12+ characters"
                      className="pr-10"
                      autoComplete="new-password"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassphrase((s) => !s)}
                      aria-label={showPassphrase ? "Hide passphrase" : "Show passphrase"}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-syz-muted hover:text-syz-text"
                    >
                      {showPassphrase ? (
                        <EyeOff className="h-4 w-4" />
                      ) : (
                        <Eye className="h-4 w-4" />
                      )}
                    </button>
                  </div>
                  {passphrase.length > 0 && (
                    <>
                      <p
                        className={`text-[11px] ${
                          passphrase.length >= 12 ? "text-syz-emeraldInk" : "text-syz-amberInk"
                        }`}
                      >
                        {passphrase.length} / 12 characters minimum
                      </p>
                      <Input
                        type={showPassphrase ? "text" : "password"}
                        value={passphraseConfirm}
                        onChange={(e) => setPassphraseConfirm(e.target.value)}
                        aria-label="Confirm unlock passphrase"
                        placeholder="Confirm passphrase"
                        autoComplete="new-password"
                        required
                      />
                    </>
                  )}
                </div>
                {error && (
                  <p role="alert" className="text-xs text-syz-magenta">
                    {error}
                  </p>
                )}
                <Button type="submit" className="w-full" disabled={busy || !serverReachable}>
                  <KeyRound className="h-4 w-4" />
                  {busy ? "Creating Passkey..." : "Create email-free Passkey"}
                </Button>
              </form>
            ) : (
              <div className="space-y-3">
                <p className="text-xs text-syz-muted">
                  Sign in with your existing device or hardware Passkey.
                </p>
                {error && (
                  <p role="alert" className="text-xs text-syz-magenta">
                    {error}
                  </p>
                )}
                <Button
                  className="w-full"
                  onClick={handleLogin}
                  disabled={busy || !serverReachable}
                >
                  <KeyRound className="h-4 w-4" />
                  {busy ? "Waiting for Passkey..." : "Sign in with Passkey"}
                </Button>
              </div>
            )}
          </Card>
        )}

        <p className="text-center text-[11px] text-syz-muted print:hidden">
          Phase 1 MVP · Build <span className="font-mono">{__SYZ_BUILD_HASH__}</span> · AGPL-3.0 ·
          Not yet independently audited for state-level threat models.
        </p>
      </div>
    </div>
  );
}
