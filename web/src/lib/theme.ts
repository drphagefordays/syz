export type SyzTheme = "dark" | "light";

const STORAGE_KEY = "syz-ui-theme";

export function readInitialTheme(): SyzTheme {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // Ignore storage restriction (e.g. private browsing)
  }
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: light)").matches) {
    return "light";
  }
  return "dark";
}

let suppressTimer: number | null = null;

export function applyTheme(theme: SyzTheme, suppressTransitions = false): void {
  const root = document.documentElement;
  if (suppressTransitions) {
    root.classList.add("theme-switching");
    if (suppressTimer !== null) window.clearTimeout(suppressTimer);
  }
  if (theme === "dark") {
    root.classList.add("dark");
    document.body.classList.add("syz-cosmos");
  } else {
    root.classList.remove("dark");
    document.body.classList.remove("syz-cosmos");
  }
  if (suppressTransitions) {
    // Force reflow so the new theme paints before re-enabling transitions.
    void root.offsetHeight;
    suppressTimer = window.setTimeout(() => {
      root.classList.remove("theme-switching");
      suppressTimer = null;
    }, 80);
  }
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) {
    meta.setAttribute("content", theme === "dark" ? "#070B14" : "#F8FAFC");
  }
  try {
    window.localStorage.setItem(STORAGE_KEY, theme);
  } catch {
    // Ignore
  }
}
