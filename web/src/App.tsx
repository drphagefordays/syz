import * as Tooltip from "@radix-ui/react-tooltip";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { AuthScreen } from "./components/auth/AuthScreen.tsx";
import { SpacesHome } from "./components/spaces/SpacesHome.tsx";
import { SpaceShell } from "./components/spaces/SpaceShell.tsx";
import { ErrorBoundary } from "./components/ui/ErrorBoundary.tsx";
import { SyzLogo } from "./components/ui/SyzLogo.tsx";
import { VaultProvider, useVault } from "./crypto/session.tsx";
import { applyTheme, readInitialTheme, type SyzTheme } from "./lib/theme.ts";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      staleTime: 10_000,
    },
  },
});

function parseRoute(pathname: string): {
  activeSpaceId: string | null;
  inviteToken: string | null;
} {
  const spaceMatch = pathname.match(/^\/spaces\/([0-9a-f-]{36})/i);
  if (spaceMatch?.[1]) return { activeSpaceId: spaceMatch[1], inviteToken: null };
  const inviteMatch = pathname.match(/^\/join\/([^/?#]+)/);
  if (inviteMatch?.[1]) return { activeSpaceId: null, inviteToken: inviteMatch[1] };
  return { activeSpaceId: null, inviteToken: null };
}

function AppRouter() {
  const { status, pendingRecoveryKey } = useVault();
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

  const { activeSpaceId, inviteToken } = parseRoute(pathname);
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
          </ErrorBoundary>
        </VaultProvider>
      </Tooltip.Provider>
    </QueryClientProvider>
  );
}
