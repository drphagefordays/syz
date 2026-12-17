export interface BriefingItem {
  goalId: string;
  methodTitle: string;
  goalTitle: string;
  /** North-Star intent trail from immediate goal up to top-level outcome. */
  breadcrumb: string[];
  estimatedMinutes: number | null;
  accessTags: string[];
  visibility: "space" | "circle" | "restricted";
  isGap: boolean;
  readiness: "ready" | "blocked_upstream" | "objection_held" | "needs_inputs";
}

/**
 * Formats a compact plain-text briefing for pasting into Signal or WhatsApp.
 * Strictly excludes `circle` and `restricted` items by default so circle-encrypted
 * or sensitive operations never leak onto an external chat or clipboard silently.
 */
export function formatPlainTextBriefing(params: {
  spaceName: string;
  originUrl: string;
  spaceId: string;
  items: readonly BriefingItem[];
  includeRestricted?: boolean;
}): string {
  const allowed = params.items.filter(
    (i) => params.includeRestricted || i.visibility === "space"
  );
  const readyGaps = allowed.filter((i) => i.readiness === "ready" && i.isGap);
  const blockers = allowed.filter((i) => i.readiness !== "ready");

  const lines: string[] = [`${params.spaceName} — Syz Briefing`];
  lines.push("");

  if (readyGaps.length > 0) {
    lines.push("READY & NEEDS HANDS:");
    for (const item of readyGaps) {
      const meta: string[] = [];
      if (item.estimatedMinutes) meta.push(`~${item.estimatedMinutes}m`);
      if (item.accessTags.length > 0) meta.push(item.accessTags.join(", "));
      const suffix = meta.length > 0 ? ` (${meta.join(" · ")})` : "";
      const trail =
        item.breadcrumb.length > 1
          ? ` [${item.breadcrumb.join(" -> ")}]`
          : item.goalTitle
            ? ` [${item.goalTitle}]`
            : "";
      lines.push(`- ${item.methodTitle}${suffix}${trail}`);
      lines.push(`  ${params.originUrl}/spaces/${params.spaceId}?goal=${item.goalId}`);
    }
  } else {
    lines.push("No unclaimed ready steps right now.");
  }

  if (blockers.length > 0) {
    lines.push("");
    lines.push("BLOCKED / NEEDS ATTENTION:");
    for (const b of blockers.slice(0, 8)) {
      const label =
        b.readiness === "objection_held"
          ? "objection"
          : b.readiness === "blocked_upstream"
            ? "blocked upstream"
            : "needs inputs";
      lines.push(`- [${label}] ${b.goalTitle}`);
    }
    if (blockers.length > 8) {
      lines.push(`...and ${blockers.length - 8} more`);
    }
  }

  return lines.join("\n");
}
