import * as Tooltip from "@radix-ui/react-tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { AuthScreen } from "./components/auth/AuthScreen.tsx";
import { SpacesHome } from "./components/spaces/SpacesHome.tsx";
import { SpaceShell } from "./components/spaces/SpaceShell.tsx";
import { ErrorBoundary } from "./components/ui/ErrorBoundary.tsx";
import { PwaUpdateBanner } from "./components/ui/PwaUpdateBanner.tsx";
import { SyzLogo } from "./components/ui/SyzLogo.tsx";
import {
  PENDING_INVITE_KEY,
  VaultProvider,
  parseInviteInput,
  useVault,
} from "./crypto/session.tsx";
import { applyTheme, readInitialTheme, type SyzTheme } from "./lib/theme.ts";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10_000,
    },
  },
});

function parseRoute(pathname: string): { activeSpaceId: string | null } {
  const spaceMatch = pathname.match(/^\/spaces\/([0-9a-f-]{36})/i);
  return { activeSpaceId: spaceMatch?.[1] ?? null };
}

/**
 * M-8 / C-1 step 1: invite links carry the token (and inviter signing-key fingerprint)
 * in the fragment (`/join/#<token>.<fingerprint>`, never sent to the server). Legacy
 * `/join/#<token>` and `/join/<token>` links still work. The fragment is moved into
 * tab-scoped sessionStorage and the address bar and history entry are scrubbed immediately.
 */
function captureInviteToken(): string | null {
  let raw: string | null = null;
  const { pathname, hash } = window.location;
  if (pathname === "/join" || pathname.startsWith("/join/")) {
    raw = hash.replace(/^#/, "") || pathname.match(/^\/join\/([^/?#]+)/)?.[1] || null;
    window.history.replaceState(null, "", "/");
  }
  try {
    if (raw) window.sessionStorage.setItem(PENDING_INVITE_KEY, raw);
    else raw = window.sessionStorage.getItem(PENDING_INVITE_KEY);
  } catch {
    // Storage unavailable; keep the in-memory token only
  }
  if (!raw) return null;
  const parsed = parseInviteInput(raw);
  if (!parsed) return null;
  return parsed.inviterFingerprint ? `${parsed.token}.${parsed.inviterFingerprint}` : parsed.token;
}

function AppRouter() {
  const { status, pendingRecoveryKey } = useVault();
  // Must run before `pathname` is read so the scrubbed path ("/") is what we route on.
  const [inviteToken] = useState<string | null>(captureInviteToken);
  const [theme, setTheme] = useState<SyzTheme>(readInitialTheme);
  const [pathname, setPathname] = useState(() => window.location.pathname);
  const hasMountedTheme = useRef(false);

  useEffect(() => {
    applyTheme(theme, hasMountedTheme.current);
    hasMountedTheme.current = true;
  }, [theme]);

  useEffect(() => {
    if (status === "signed_out") {
      queryClient.clear();
      if (window.location.pathname.startsWith("/spaces/")) {
        window.history.replaceState(null, "", "/");
        setPathname("/");
      }
    }
  }, [status]);

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname);
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  function navigate(nextPath: string) {
    if (window.location.pathname !== nextPath) {
      window.history.pushState(null, "", nextPath);
      setPathname(nextPath);
    }
  }

  function toggleTheme() {
    setTheme((t) => (t === "dark" ? "light" : "dark"));
  }

  if (status === "loading") {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <SyzLogo className="h-10 w-10 animate-pulse" />
      </div>
    );
  }

  if (status !== "unlocked" || pendingRecoveryKey) {
    return <AuthScreen theme={theme} onToggleTheme={toggleTheme} />;
  }

  const { activeSpaceId } = parseRoute(pathname);
  if (activeSpaceId) {
    return (
      <SpaceShell
        key={activeSpaceId}
        spaceId={activeSpaceId}
        onBack={() => navigate("/")}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

  return (
    <SpacesHome
      initialInviteToken={inviteToken}
      onOpenSpace={(id) => navigate(`/spaces/${id}`)}
      theme={theme}
      onToggleTheme={toggleTheme}
    />
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <Tooltip.Provider>
        <VaultProvider>
          <ErrorBoundary title="Syz encountered a display error">
            <AppRouter />
            <PwaUpdateBanner />
          </ErrorBoundary>
        </VaultProvider>
      </Tooltip.Provider>
    </QueryClientProvider>
  );
}
