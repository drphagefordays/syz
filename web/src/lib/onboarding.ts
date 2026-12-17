import type { MemberRole } from "../api/types.ts";

export type OnboardingStepId =
  | "open_or_draft_goal"
  | "shape_method_using"
  | "publish_or_commit"
  | "zoom_map"
  | "explore_governance"
  | "backup_steward";

export type OnboardingPhase = "welcome" | "checklist" | "dismissed";

export interface OnboardingState {
  phase: OnboardingPhase;
  completedSteps: OnboardingStepId[];
  collapsed: boolean;
}

export interface OnboardingStepDef {
  id: OnboardingStepId;
  title: string;
  description: string;
  ctaLabel: string;
}

const STORAGE_PREFIX = "syz-onboarding-v1:";

export type StorageLike = Pick<Storage, "getItem" | "setItem" | "removeItem" | "key" | "length">;

function defaultStorage(): StorageLike | null {
  try {
    return typeof window !== "undefined" ? window.localStorage : null;
  } catch {
    return null;
  }
}

export function onboardingStorageKey(spaceId: string, membershipId: string): string {
  return `${STORAGE_PREFIX}${spaceId}:${membershipId}`;
}

export function createInitialOnboardingState(): OnboardingState {
  return {
    phase: "welcome",
    completedSteps: [],
    collapsed: false,
  };
}

const VALID_STEPS = new Set<OnboardingStepId>([
  "open_or_draft_goal",
  "shape_method_using",
  "publish_or_commit",
  "zoom_map",
  "explore_governance",
  "backup_steward",
]);

export function readOnboardingState(
  spaceId: string,
  membershipId: string,
  storage: StorageLike | null = defaultStorage()
): OnboardingState | null {
  if (!storage) return null;
  try {
    const raw = storage.getItem(onboardingStorageKey(spaceId, membershipId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<OnboardingState>;
    const phase: OnboardingPhase =
      parsed.phase === "welcome" || parsed.phase === "checklist" || parsed.phase === "dismissed"
        ? parsed.phase
        : "welcome";
    const completedSteps = Array.isArray(parsed.completedSteps)
      ? parsed.completedSteps.filter(
          (s): s is OnboardingStepId => typeof s === "string" && VALID_STEPS.has(s as OnboardingStepId)
        )
      : [];
    return {
      phase,
      completedSteps: Array.from(new Set(completedSteps)),
      collapsed: Boolean(parsed.collapsed),
    };
  } catch {
    return null;
  }
}

export function saveOnboardingState(
  spaceId: string,
  membershipId: string,
  state: OnboardingState,
  storage: StorageLike | null = defaultStorage()
): void {
  if (!storage) return;
  try {
    storage.setItem(onboardingStorageKey(spaceId, membershipId), JSON.stringify(state));
  } catch {
    // Ignore storage quota or private-mode restrictions
  }
}

export function clearAllOnboardingState(
  storage: StorageLike | null = defaultStorage()
): void {
  if (!storage) return;
  try {
    const keysToRemove: string[] = [];
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k && k.startsWith(STORAGE_PREFIX)) {
        keysToRemove.push(k);
      }
    }
    for (const k of keysToRemove) {
      storage.removeItem(k);
    }
  } catch {
    // Ignore storage access errors
  }
}

export function getOnboardingSteps(
  role: MemberRole,
  activeStewardCount: number
): OnboardingStepDef[] {
  if (role === "observer") {
    return [
      {
        id: "open_or_draft_goal",
        title: "Inspect a Node",
        description:
          "Open any TO item from Ready or All goals to see its upstream blockers, BY steps, and USING inputs.",
        ctaLabel: "Open Node",
      },
      {
        id: "zoom_map",
        title: "Zoom out on the map",
        description:
          "Switch to Syzygy to trace dependency links, or Galaxy to see goals sized by downstream impact.",
        ctaLabel: "Open Syzygy",
      },
      {
        id: "explore_governance",
        title: "Browse Circles & Objections",
        description:
          "Visit Circles or open Questions & Objections on any node to see how decisions and blockers are tracked.",
        ctaLabel: "Open Circles",
      },
    ];
  }

  const steps: OnboardingStepDef[] = [
    {
      id: "open_or_draft_goal",
      title: "Open or draft a TO",
      description:
        "Enter any outcome in the TO: bar (or click Paste notes for bullet lines), or open an existing item. You can remove a placeholder anytime with Delete (undoable).",
      ctaLabel: "Go to Ready",
    },
    {
      id: "shape_method_using",
      title: "Shape a BY & USING",
      description:
        "In Node, add at least one BY step and attach a USING input (or check No resource needed). Any missing USING can click Turn into TO.",
      ctaLabel: "Open Node",
    },
    {
      id: "publish_or_commit",
      title: "Publish or commit",
      description:
        "Click Publish to Executing on a scoped draft, or click Commit on any ready step — you can always Step back anytime.",
      ctaLabel: "View Ready",
    },
    {
      id: "zoom_map",
      title: "Zoom out on the map",
      description:
        "Switch to Syzygy to trace upstream-to-downstream links, or Galaxy to spot high-impact nodes.",
      ctaLabel: "Open Syzygy",
    },
    {
      id: "explore_governance",
      title: "Explore Objections & Circles",
      description:
        "Questions and Concerns never block work; a Paramount Objection pauses a node until resolved. Visit Circles to see how subgroups route escalations.",
      ctaLabel: "Open Circles",
    },
  ];

  if (role === "steward" && activeStewardCount === 1) {
    steps.push({
      id: "backup_steward",
      title: "Add a backup steward or recovery key",
      description:
        "You are currently the only steward. Appoint a second steward or export an offline Space Recovery Key so one lost device cannot lock this space.",
      ctaLabel: "Open Members",
    });
  }

  return steps;
}
