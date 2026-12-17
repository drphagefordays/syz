import { Check, Copy, KeyRound, Lock, ShieldAlert, ShieldCheck, Sun, Moon } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useVault } from "../../crypto/session.tsx";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import type { SyzTheme } from "../../lib/theme.ts";
import { Badge, Button, Card, HelpTip, Input } from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";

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
  const [unlockInput, setUnlockInput] = useState("");
  const [unlockMethod, setUnlockMethod] = useState<"recovery" | "passphrase">("recovery");
  const [savedConfirmed, setSavedConfirmed] = useState(false);

  useEffect(() => {
    if (status === "locked" && me) {
      setUnlockMethod(me.key_backup_passphrase_b64 ? "passphrase" : "recovery");
      setError(null);
    }
  }, [status, me]);
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (passphrase && passphrase.length < 12) {
      setError("Optional fallback passphrase must be at least 12 characters.");
      return;
    }
    setBusy(true);
    try {
      await registerPasskey(passphrase || undefined);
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
    await navigator.clipboard.writeText(pendingRecoveryKey);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2500);
  }

  const hostname = window.location.hostname;
  const isIpAddress =
    /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
  const isLoopbackIp =
    hostname === "127.0.0.1" || hostname === "0.0.0.0" || hostname === "[::1]" || hostname === "::1";
  const localhostUrl = isLoopbackIp
    ? `${window.location.protocol}//localhost${window.location.port ? `:${window.location.port}` : ""}${window.location.pathname}${window.location.search}${window.location.hash}`
    : null;

  return (
    <div className="flex min-h-screen flex-col items-center justify-center px-4 py-10">
      <div className="absolute right-4 top-4">
        <Button variant="ghost" onClick={onToggleTheme} aria-label="Toggle theme">
          {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          <span className="text-xs">{theme === "dark" ? "Daylight" : "Cosmic"}</span>
        </Button>
      </div>

      <div className="w-full max-w-md space-y-6">
        <div className="flex flex-col items-center text-center">
          <SyzLogo className="mb-3 h-12 w-12" />
          <div className="flex items-center gap-2">
            <h1 className="text-2xl font-semibold tracking-tight">Syz</h1>
            <HelpTip content={SYZ_GLOSSARY.syz} label="What does Syz mean?" />
          </div>
          <p className="mt-1 text-sm text-syz-muted">
            End-to-end encrypted coordination for collective action.
          </p>
        </div>

        {isIpAddress && (
          <Card className="border-syz-amber/60 bg-syz-amber/10 text-xs text-syz-amberInk">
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
          <Card className="border-syz-amber/60 bg-syz-amber/10 text-xs text-syz-amberInk">
            <div className="flex items-start gap-2">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-syz-amber" />
              <div>
                <p className="font-semibold">Local Syz server not reachable</p>
                <p className="mt-1 opacity-90">
                  Start the stack with{" "}
                  <code className="font-mono">docker compose --profile full up</code> (or run
                  PostgreSQL 16 and <code className="font-mono">cargo run</code> in{" "}
                  <code className="font-mono">server/</code>) to register a Passkey or open a space.
                </p>
              </div>
            </div>
          </Card>
        )}

        {pendingRecoveryKey ? (
          <Card className="space-y-4 border-syz-cyan/60">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-syz-cyan" />
              <h2 className="text-base font-semibold">Save your 256-bit recovery key</h2>
              <HelpTip content={SYZ_GLOSSARY.recoveryKey} label="About recovery keys" />
            </div>
            <p className="text-xs leading-relaxed text-syz-muted">
              Syz stores <strong>no email address or password</strong> and cannot reset your
              encryption key. If you lose your Passkey device, this recovery key is the only way to
              unlock your encrypted identity backup.
            </p>
            <div className="rounded-lg border border-syz-border bg-syz-bg p-3 font-mono text-xs leading-6 tracking-wider text-syz-cyanInk select-all break-all">
              {pendingRecoveryKey}
            </div>
            <div className="flex gap-2">
              <Button variant="secondary" className="flex-1" onClick={copyRecovery}>
                {copied ? <Check className="h-4 w-4 text-syz-emerald" /> : <Copy className="h-4 w-4" />}
                {copied ? "Copied" : "Copy key"}
              </Button>
              <Button variant="secondary" onClick={() => window.print()}>
                Print
              </Button>
            </div>
            <label className="flex cursor-pointer items-start gap-2 text-xs text-syz-muted">
              <input
                type="checkbox"
                checked={savedConfirmed}
                onChange={(e) => setSavedConfirmed(e.target.checked)}
                className="mt-0.5 accent-syz-cyan"
              />
              <span>I have stored this recovery key offline or in a password manager.</span>
            </label>
            <Button
              className="w-full"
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
              <Badge tone="neutral">Signed in</Badge>
            </div>
            <p className="text-xs text-syz-muted">
              Your session is active, but encryption keys were cleared from memory. Unlock with your
              {me.key_backup_prf_b64 ? " Passkey," : ""}
              {me.key_backup_passphrase_b64 ? " local passphrase or" : ""} recovery key.
            </p>
            {me.key_backup_prf_b64 && (
              <Button variant="secondary" className="w-full" onClick={handleLogin} disabled={busy}>
                <KeyRound className="h-4 w-4" />
                {busy ? "Waiting for Passkey..." : "Unlock with Passkey"}
              </Button>
            )}
            {me.key_backup_passphrase_b64 && (
              <div className="flex rounded-lg border border-syz-border bg-syz-bg p-1 text-xs">
                <button
                  type="button"
                  onClick={() => setUnlockMethod("recovery")}
                  className={`flex-1 rounded-md py-1.5 font-medium ${
                    unlockMethod === "recovery" ? "bg-syz-surface2 text-syz-text" : "text-syz-muted"
                  }`}
                >
                  Recovery key
                </button>
                <button
                  type="button"
                  onClick={() => setUnlockMethod("passphrase")}
                  className={`flex-1 rounded-md py-1.5 font-medium ${
                    unlockMethod === "passphrase" ? "bg-syz-surface2 text-syz-text" : "text-syz-muted"
                  }`}
                >
                  Passphrase
                </button>
              </div>
            )}
            <form onSubmit={handleUnlock} className="space-y-3">
              <Input
                type={unlockMethod === "passphrase" ? "password" : "text"}
                value={unlockInput}
                onChange={(e) => setUnlockInput(e.target.value)}
                placeholder={
                  unlockMethod === "recovery"
                    ? "XXXX-XXXX-XXXX-..."
                    : "Enter fallback passphrase"
                }
                autoComplete="off"
                required
              />
              {error && <p className="text-xs text-syz-magenta">{error}</p>}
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
            <div className="flex rounded-lg border border-syz-border bg-syz-bg p-1 text-xs">
              <button
                type="button"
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
                <div className="space-y-1">
                  <label className="flex items-center gap-1.5 text-xs font-medium text-syz-muted" htmlFor="opt-pw">
                    <span>
                      Optional unlock passphrase (recommended — quickest way to unlock after refresh
                      or idle lock)
                    </span>
                    <HelpTip content={SYZ_GLOSSARY.passphrase} label="About unlock passphrase" />
                  </label>
                  <Input
                    id="opt-pw"
                    type="password"
                    value={passphrase}
                    onChange={(e) => setPassphrase(e.target.value)}
                    placeholder="Optional, 12+ characters"
                    autoComplete="new-password"
                  />
                </div>
                {error && <p className="text-xs text-syz-magenta">{error}</p>}
                <Button type="submit" className="w-full" disabled={busy}>
                  <KeyRound className="h-4 w-4" />
                  {busy ? "Creating Passkey..." : "Create email-free Passkey"}
                </Button>
              </form>
            ) : (
              <div className="space-y-3">
                <p className="text-xs text-syz-muted">
                  Sign in with your existing device or hardware Passkey.
                </p>
                {error && <p className="text-xs text-syz-magenta">{error}</p>}
                <Button className="w-full" onClick={handleLogin} disabled={busy}>
                  <KeyRound className="h-4 w-4" />
                  {busy ? "Waiting for Passkey..." : "Sign in with Passkey"}
                </Button>
              </div>
            )}
          </Card>
        )}

        <p className="text-center text-[11px] text-syz-muted/80">
          Phase 1 MVP · AGPL-3.0 · Not yet independently audited for state-level threat models.
        </p>
      </div>
    </div>
  );
}
