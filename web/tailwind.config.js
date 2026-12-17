/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  darkMode: ["class"],
  theme: {
    extend: {
      colors: {
        syz: {
          bg: "rgb(var(--syz-bg-rgb) / <alpha-value>)",
          surface: "rgb(var(--syz-surface-rgb) / <alpha-value>)",
          surface2: "rgb(var(--syz-surface-2-rgb) / <alpha-value>)",
          border: "rgb(var(--syz-border-rgb) / <alpha-value>)",
          "border-strong": "rgb(var(--syz-border-strong-rgb) / <alpha-value>)",
          text: "rgb(var(--syz-text-rgb) / <alpha-value>)",
          muted: "rgb(var(--syz-muted-rgb) / <alpha-value>)",
          cyan: "rgb(var(--syz-cyan-rgb) / <alpha-value>)",
          cyanInk: "rgb(var(--syz-cyan-ink-rgb) / <alpha-value>)",
          amber: "rgb(var(--syz-amber-rgb) / <alpha-value>)",
          amberInk: "rgb(var(--syz-amber-ink-rgb) / <alpha-value>)",
          magenta: "rgb(var(--syz-magenta-rgb) / <alpha-value>)",
          magentaInk: "rgb(var(--syz-magenta-ink-rgb) / <alpha-value>)",
          emerald: "rgb(var(--syz-emerald-rgb) / <alpha-value>)",
          emeraldInk: "rgb(var(--syz-emerald-ink-rgb) / <alpha-value>)",
        },
      },
      fontFamily: {
        sans: [
          "Inter",
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "BlinkMacSystemFont",
          "Segoe UI",
          "sans-serif",
        ],
        mono: [
          "JetBrains Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Consolas",
          "monospace",
        ],
      },
    },
  },
  plugins: [],
};
