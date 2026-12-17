export type SyzTheme = "dark" | "light";

const STORAGE_KEY = "syz-ui-theme";

export function readInitialTheme(): SyzTheme {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "dark" || saved === "light") return saved;
  } catch {
    // Ignore storage restriction (e.g. private browsing)
  }
  return "dark";
}

export function applyTheme(theme: SyzTheme): void {
  const root = document.documentElement;
  if (theme === "dark") {
    root.classList.add("dark");
    document.body.classList.add("syz-cosmos");
  } else {
    root.classList.remove("dark");
    document.body.classList.remove("syz-cosmos");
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
