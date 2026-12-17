export function SyzLogo({ className = "h-8 w-8" }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 40 40"
      fill="none"
      aria-hidden="true"
      className={className}
    >
      <circle cx="20" cy="20" r="17" stroke="currentColor" strokeOpacity="0.18" strokeWidth="1.5" />
      <path
        d="M20 5 A15 15 0 0 1 32.99 27.5"
        stroke="var(--syz-cyan)"
        strokeWidth="3.2"
        strokeLinecap="round"
      />
      <path
        d="M32.99 27.5 A15 15 0 0 1 7.01 27.5"
        stroke="var(--syz-amber)"
        strokeWidth="3.2"
        strokeLinecap="round"
      />
      <path
        d="M7.01 27.5 A15 15 0 0 1 20 5"
        stroke="var(--syz-magenta)"
        strokeWidth="3.2"
        strokeLinecap="round"
      />
      <circle cx="20" cy="20" r="3" fill="var(--syz-cyan)" />
    </svg>
  );
}
