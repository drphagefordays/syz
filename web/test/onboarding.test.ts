import { describe, expect, it } from "vitest";
import {
  clearAllOnboardingState,
  createInitialOnboardingState,
  getOnboardingSteps,
  readOnboardingState,
  saveOnboardingState,
  type StorageLike,
} from "../src/lib/onboarding.ts";

function createMemoryStorage(): StorageLike {
  const map = new Map<string, string>();
  return {
    get length() {
      return map.size;
    },
    getItem: (k) => map.get(k) ?? null,
    setItem: (k, v) => {
      map.set(k, v);
    },
    removeItem: (k) => {
      map.delete(k);
    },
    key: (i) => Array.from(map.keys())[i] ?? null,
  };
}

describe("onboarding state and role-aware steps", () => {
  it("returns 5 standard steps for members and adds sole-steward bonus only when alone", () => {
    const memberSteps = getOnboardingSteps("member", 1);
    expect(memberSteps).toHaveLength(5);
    expect(memberSteps.some((s) => s.id === "backup_steward")).toBe(false);

    const soleStewardSteps = getOnboardingSteps("steward", 1);
    expect(soleStewardSteps).toHaveLength(6);
    expect(soleStewardSteps.at(-1)?.id).toBe("backup_steward");

    const multiStewardSteps = getOnboardingSteps("steward", 2);
    expect(multiStewardSteps).toHaveLength(5);
    expect(multiStewardSteps.some((s) => s.id === "backup_steward")).toBe(false);
  });

  it("returns a 3-step read-only checklist for observers", () => {
    const observerSteps = getOnboardingSteps("observer", 1);
    expect(observerSteps.map((s) => s.id)).toEqual([
      "open_or_draft_goal",
      "zoom_map",
      "explore_governance",
    ]);
  });

  it("persists and deduplicates completed steps per (spaceId, membershipId)", () => {
    const store = createMemoryStorage();
    expect(readOnboardingState("s1", "m1", store)).toBeNull();

    const initial = createInitialOnboardingState();
    expect(initial.phase).toBe("welcome");

    saveOnboardingState(
      "s1",
      "m1",
      {
        phase: "checklist",
        completedSteps: ["zoom_map", "zoom_map", "open_or_draft_goal"],
        collapsed: true,
      },
      store
    );

    expect(readOnboardingState("s1", "m1", store)).toEqual({
      phase: "checklist",
      completedSteps: ["zoom_map", "open_or_draft_goal"],
      collapsed: true,
    });
    expect(readOnboardingState("s1", "m2", store)).toBeNull();
  });

  it("clears only onboarding keys without touching unrelated storage keys", () => {
    const store = createMemoryStorage();
    store.setItem("syz-theme", "dark");
    saveOnboardingState("s1", "m1", createInitialOnboardingState(), store);
    saveOnboardingState("s2", "m2", { phase: "dismissed", completedSteps: [], collapsed: false }, store);

    clearAllOnboardingState(store);

    expect(store.getItem("syz-theme")).toBe("dark");
    expect(readOnboardingState("s1", "m1", store)).toBeNull();
    expect(readOnboardingState("s2", "m2", store)).toBeNull();
    expect(store.length).toBe(1);
  });
});
