import { RefreshCw, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Button } from "./Primitives.tsx";

/**
 * I-2: surfaces service-worker updates explicitly instead of silently swapping JS
 * under `autoUpdate`. Listens directly to `navigator.serviceWorker` so no extra
 * runtime dependency (`workbox-window`) is required.
 */
export function PwaUpdateBanner() {
  const [waitingWorker, setWaitingWorker] = useState<ServiceWorker | null>(null);

  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    let active = true;
    let reloading = false;

    const onControllerChange = () => {
      if (!reloading) {
        reloading = true;
        window.location.reload();
      }
    };
    navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);

    void navigator.serviceWorker.getRegistration().then((reg) => {
      if (!active || !reg) return;
      if (reg.waiting && navigator.serviceWorker.controller) {
        setWaitingWorker(reg.waiting);
      }
      const watchInstalling = (sw: ServiceWorker | null) => {
        if (!sw) return;
        sw.addEventListener("statechange", () => {
          if (active && sw.state === "installed" && navigator.serviceWorker.controller) {
            setWaitingWorker(sw);
          }
        });
      };
      watchInstalling(reg.installing);
      reg.addEventListener("updatefound", () => watchInstalling(reg.installing));
    });

    return () => {
      active = false;
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
    };
  }, []);

  if (!waitingWorker) return null;

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-4 left-4 z-50 flex max-w-sm items-center gap-3 rounded-xl border border-syz-cyan/50 bg-syz-surface p-3 text-xs text-syz-text shadow-lg print:hidden"
    >
      <RefreshCw className="h-4 w-4 shrink-0 text-syz-cyan" />
      <div className="flex-1">
        <p className="font-medium">New version of Syz available</p>
        <p className="text-[11px] text-syz-muted">
          Running build <span className="font-mono">{__SYZ_BUILD_HASH__}</span>. Reload when ready.
        </p>
      </div>
      <Button
        className="px-2.5 py-1 text-xs"
        onClick={() => {
          waitingWorker.postMessage({ type: "SKIP_WAITING" });
        }}
      >
        Reload
      </Button>
      <button
        type="button"
        aria-label="Dismiss update notice"
        onClick={() => setWaitingWorker(null)}
        className="rounded p-1 text-syz-muted hover:text-syz-text"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}
