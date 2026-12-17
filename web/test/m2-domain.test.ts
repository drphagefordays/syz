import {
  CIPHER_SUITE_V1,
  ScopeKeyring,
  fromBase64,
  generateScopeKey,
  toBase64,
} from "@syz/crypto";
import { describe, expect, it } from "vitest";
import type {
  DecryptedGoalPayload,
  GoalDto,
  UpstreamSkeletonResponseDto,
} from "../src/api/types.ts";
import { buildCloneChecklist, buildEncryptedCloneBatch } from "../src/domain/clone.ts";
import { formatPlainTextBriefing } from "../src/lib/briefing.ts";
import { buildSanitizedPatternExport } from "../src/lib/export.ts";
import { parseNotesToDraftTriad } from "../src/lib/paste-to-draft.ts";
import { SyzSearchIndex } from "../src/lib/search-index.ts";
import { detectPossibleSecret } from "../src/lib/secret-guard.ts";

const SPACE_ID = "11111111-1111-4111-8111-111111111111";
const G_SHED = "00000000-0000-4000-8000-000000000001";
const G_SAPLINGS = "00000000-0000-4000-8000-000000000002";
const G_PLANT = "00000000-0000-4000-8000-000000000003";
const G_WATER = "00000000-0000-4000-8000-000000000004";
const G_SUNDAY = "00000000-0000-4000-8000-000000000005";
const R_SHOVEL = "10000000-0000-4000-8000-000000000001";
const R_TREES = "10000000-0000-4000-8000-000000000002";
const M_PLANT = "20000000-0000-4000-8000-000000000001";
const M_ALT = "20000000-0000-4000-8000-000000000002";
const M_SUNDAY = "20000000-0000-4000-8000-000000000003";

async function mkGoalDto(
  ring: ScopeKeyring,
  id: string,
  title: string,
  status: GoalDto["status"]
): Promise<GoalDto> {
  const { keyEpoch, ciphertext } = await ring.encryptCurrent("goal", id, {
    title,
    description: "",
    intent_context: "",
  });
  return {
    id,
    space_id: SPACE_ID,
    circle_id: null,
    visibility: "space",
    status,
    derived_readiness: "ready",
    urgency: "normal",
    due_at: null,
    downstream_impact: 0,
    key_epoch: keyEpoch,
    cipher_suite: CIPHER_SUITE_V1,
    payload_ct_b64: toBase64(ciphertext),
    created_by: "99999999-9999-4999-8999-999999999999",
    version: 1,
    created_at: new Date().toISOString(),
    updated_at: new Date().toISOString(),
    completed_at: null,
    is_linked_upstream: false,
  };
}

describe("client-side E2EE upstream subgraph cloning", () => {
  it("unchecks completed shared infra, preserves diamond DAGs, reuses shared tools, resets consumables, and re-encrypts at current epoch", async () => {
    const ring = new ScopeKeyring(SPACE_ID, "space", SPACE_ID);
    ring.setKey(1, await generateScopeKey({ extractable: false }));

    const gShed = await mkGoalDto(ring, G_SHED, "Build shed", "completed");
    const gSaplings = await mkGoalDto(ring, G_SAPLINGS, "Pick up saplings", "completed");
    const gPlant = await mkGoalDto(ring, G_PLANT, "Plant trees", "completed");
    const gWater = await mkGoalDto(ring, G_WATER, "Water bed", "completed");
    const gSunday = await mkGoalDto(ring, G_SUNDAY, "Tend garden", "active");

    const rShovelCt = await ring.encryptCurrent("resource", R_SHOVEL, {
      title: "Shovel",
      quantity_label: "1",
      notes: "",
    });
    const rTreesCt = await ring.encryptCurrent("resource", R_TREES, {
      title: "Saplings",
      quantity_label: "12",
      notes: "",
    });
    const mPlantCt = await ring.encryptCurrent("method", M_PLANT, {
      title: "Dig and plant",
      description: "",
      access_tags: ["in-person"],
      skill_tags: [],
    });
    const mAltCt = await ring.encryptCurrent("method", M_ALT, {
      title: "Hire landscaper",
      description: "",
      access_tags: [],
      skill_tags: [],
    });
    const mSundayCt = await ring.encryptCurrent("method", M_SUNDAY, {
      title: "Wrap-up walk",
      description: "",
      access_tags: [],
      skill_tags: [],
    });

    // Rotate ring to epoch 2 to verify clones re-encrypt at the NEW epoch!
    ring.setKey(2, await generateScopeKey({ extractable: false }));

    // Diamond: G_SAPLINGS -> G_PLANT, G_SAPLINGS -> G_WATER, G_PLANT -> G_SUNDAY, G_WATER -> G_SUNDAY
    const skeleton: UpstreamSkeletonResponseDto = {
      root_goal_id: G_SUNDAY,
      goals: [gShed, gSaplings, gPlant, gWater, gSunday],
      methods: [
        {
          id: M_PLANT,
          goal_id: G_PLANT,
          status: "completed",
          no_resource_needed: false,
          estimated_minutes: 45,
          capacity_min: 1,
          capacity_max: 3,
          sort_order: 0,
          key_epoch: mPlantCt.keyEpoch,
          payload_ct_b64: toBase64(mPlantCt.ciphertext),
        },
        {
          id: M_ALT,
          goal_id: G_PLANT,
          status: "proposed_alt", // Must NOT be cloned
          no_resource_needed: true,
          estimated_minutes: null,
          capacity_min: 1,
          capacity_max: null,
          sort_order: 1,
          key_epoch: mAltCt.keyEpoch,
          payload_ct_b64: toBase64(mAltCt.ciphertext),
        },
        {
          id: M_SUNDAY,
          goal_id: G_SUNDAY,
          status: "active_required",
          no_resource_needed: true,
          estimated_minutes: 15,
          capacity_min: 1,
          capacity_max: null,
          sort_order: 0,
          key_epoch: mSundayCt.keyEpoch,
          payload_ct_b64: toBase64(mSundayCt.ciphertext),
        },
      ],
      resources: [
        {
          id: R_SHOVEL,
          scope_goal_id: G_SHED,
          is_shared: true,
          payload_scope: "space",
          payload_scope_id: SPACE_ID,
          kind: "reusable_tool",
          status: "available",
          produced_by_goal_id: G_SHED,
          key_epoch: rShovelCt.keyEpoch,
          payload_ct_b64: toBase64(rShovelCt.ciphertext),
        },
        {
          id: R_TREES,
          scope_goal_id: G_SAPLINGS,
          is_shared: false,
          payload_scope: "space",
          payload_scope_id: SPACE_ID,
          kind: "consumable",
          status: "available",
          produced_by_goal_id: G_SAPLINGS,
          key_epoch: rTreesCt.keyEpoch,
          payload_ct_b64: toBase64(rTreesCt.ciphertext),
        },
      ],
      method_resource_links: [
        { method_id: M_PLANT, resource_id: R_SHOVEL, role: "uses", is_required: true },
        { method_id: M_PLANT, resource_id: R_TREES, role: "consumes", is_required: true },
      ],
      edges: [
        { upstream_goal_id: G_SHED, downstream_goal_id: G_PLANT, edge_type: "feeds" },
        { upstream_goal_id: G_SAPLINGS, downstream_goal_id: G_PLANT, edge_type: "feeds" },
        { upstream_goal_id: G_SAPLINGS, downstream_goal_id: G_WATER, edge_type: "feeds" },
        { upstream_goal_id: G_PLANT, downstream_goal_id: G_SUNDAY, edge_type: "feeds" },
        { upstream_goal_id: G_WATER, downstream_goal_id: G_SUNDAY, edge_type: "feeds" },
      ],
      has_unreadable_upstream: false,
    };

    const checklist = buildCloneChecklist(skeleton);
    expect(checklist.find((c) => c.goalId === G_SHED)?.defaultSelected).toBe(false);
    expect(checklist.find((c) => c.goalId === G_SAPLINGS)?.defaultSelected).toBe(true);
    expect(checklist.find((c) => c.goalId === G_SUNDAY)?.defaultSelected).toBe(true);

    const selected = new Set(checklist.filter((c) => c.defaultSelected).map((c) => c.goalId));
    const batch = await buildEncryptedCloneBatch({
      skeleton,
      selectedGoalIds: selected,
      startValidAsExecuting: true,
      spaceKeyring: ring,
      rootTitleSuffix: " (Next Sunday)",
    });

    // 4 cloned goals (G_SHED excluded), 4 diamond edges preserved without duplicating G_SAPLINGS
    expect(batch.goals).toHaveLength(4);
    expect(batch.edges).toHaveLength(4);
    const uniqueGoalIds = new Set(batch.goals.map((g) => g.id));
    expect(uniqueGoalIds.size).toBe(4);
    for (const g of batch.goals) {
      expect(g.key_epoch).toBe(2);
    }

    // Only R_TREES (consumable) is cloned and reset to `needed`; R_SHOVEL (shared tool) is reused!
    expect(batch.new_resources).toHaveLength(1);
    expect(batch.new_resources[0]!.kind).toBe("consumable");
    expect(batch.new_resources[0]!.status).toBe("needed");
    expect(batch.method_resource_links.some((l) => l.resource_id === R_SHOVEL)).toBe(true);

    // proposed_alt method dropped; completed method reset to active_required
    expect(batch.methods).toHaveLength(2);
    expect(batch.methods.every((m) => m.status === "active_required")).toBe(true);

    // Valid goals (G_PLANT + G_SUNDAY) spawn as active; unscoped (G_SAPLINGS + G_WATER) stay draft
    const activeCount = batch.goals.filter((g) => g.requested_status === "active").length;
    const draftCount = batch.goals.filter((g) => g.requested_status === "draft").length;
    expect(activeCount).toBe(2);
    expect(draftCount).toBe(2);

    // Decrypt cloned root goal with new epoch & new AAD
    const decryptedTitles = await Promise.all(
      batch.goals.map((g) =>
        ring.decryptEpoch<DecryptedGoalPayload>("goal", g.id, g.key_epoch, fromBase64(g.payload_ct_b64))
      )
    );
    expect(decryptedTitles.some((t) => t.title === "Tend garden (Next Sunday)")).toBe(true);
  });
});

describe("sanitized pattern export, briefing, search, secret-guard & paste-to-draft", () => {
  it("strips aliases, UUIDs, notes, vault URLs, and restricted goals from sanitized export", () => {
    const pattern = buildSanitizedPatternExport({
      patternTitle: "Garden Workday",
      goals: [
        {
          id: G_SUNDAY,
          title: "Tend garden",
          description: "Weekly care",
          intentContext: "Keep plot alive",
          status: "active",
          urgency: "normal",
          visibility: "space",
          createdByAlias: "SECRET_ALIAS_RIVER",
        },
        {
          id: G_SHED,
          title: "RESTRICTED_LEGAL_PLAN",
          description: "",
          intentContext: "",
          status: "active",
          urgency: "urgent",
          visibility: "restricted",
        },
      ],
      methods: [
        {
          id: M_SUNDAY,
          goalId: G_SUNDAY,
          title: "Water beds",
          description: "",
          status: "active_required",
          noResourceNeeded: false,
          estimatedMinutes: 20,
          accessTags: ["in-person"],
          skillTags: [],
          claimantAliases: ["SECRET_ALIAS_SAM"],
        },
      ],
      resources: [
        {
          id: R_SHOVEL,
          title: "Shed key vault",
          kind: "permission_ref",
          quantityLabel: "",
          notes: "PRIVATE_OPERATIONAL_NOTE_42",
          externalRefUrl: "https://vault.example.org/item/999",
          custodianAlias: "SECRET_ALIAS_LEX",
          producedByGoalId: null,
          isShared: true,
        },
      ],
      links: [{ methodId: M_SUNDAY, resourceId: R_SHOVEL, role: "requires_access", isRequired: true }],
      edges: [],
    });

    const json = JSON.stringify(pattern);
    expect(json).not.toContain(G_SUNDAY);
    expect(json).not.toContain("SECRET_ALIAS_RIVER");
    expect(json).not.toContain("SECRET_ALIAS_SAM");
    expect(json).not.toContain("SECRET_ALIAS_LEX");
    expect(json).not.toContain("RESTRICTED_LEGAL_PLAN");
    expect(json).not.toContain("PRIVATE_OPERATIONAL_NOTE_42");
    expect(json).not.toContain("vault.example.org");
    expect(pattern.goals).toHaveLength(1);
    expect(pattern.goals[0]!.ref).toBe("g1");
  });

  it("excludes restricted items from Copy Briefing by default", () => {
    const text = formatPlainTextBriefing({
      spaceName: "Maple Garden",
      originUrl: "http://localhost:8080",
      spaceId: SPACE_ID,
      items: [
        {
          goalId: G_SUNDAY,
          methodTitle: "Buy gloves",
          goalTitle: "Set up shed",
          breadcrumb: ["Set up shed", "Tend garden"],
          estimatedMinutes: 20,
          accessTags: ["needs car"],
          visibility: "space",
          isGap: true,
          readiness: "ready",
        },
        {
          goalId: G_SHED,
          methodTitle: "HIDDEN_ACTION",
          goalTitle: "HIDDEN_GOAL",
          breadcrumb: [],
          estimatedMinutes: 10,
          accessTags: [],
          visibility: "restricted",
          isGap: true,
          readiness: "ready",
        },
      ],
    });
    expect(text).toContain("Buy gloves");
    expect(text).toContain("Set up shed -> Tend garden");
    expect(text).not.toContain("HIDDEN_ACTION");
  });

  it("finds similar open goals via client-side MiniSearch and ignores completed ones", () => {
    const idx = new SyzSearchIndex();
    idx.replaceAll([
      { id: "g1", entityType: "goal", title: "Set up garden maintenance shed", body: "", tags: "", status: "active" },
      { id: "g2", entityType: "goal", title: "Set up garden compost bin", body: "", tags: "", status: "completed" },
      { id: "g3", entityType: "goal", title: "Organize tenant legal clinic", body: "", tags: "", status: "active" },
    ]);
    const hits = idx.findSimilarGoals("garden shed setup");
    expect(hits.map((h) => h.id)).toEqual(["g1"]);
  });

  it("detects possible pasted secrets and parses pasted chat notes into draft triads", () => {
    expect(detectPossibleSecret("door code: 4829")).toBe("lock code / PIN");
    expect(detectPossibleSecret("password=hunter2")).toBe("password");
    expect(detectPossibleSecret("Shared Bitwarden folder ref (ask Sam)")).toBeNull();

    const parsed = parseNotesToDraftTriad(`
      - TO: tend the garden on Sunday
      - BY: dig beds
      - BY: plant saplings
      - USING: shovel, hose · gloves
    `);
    expect(parsed).toEqual({
      goalTitle: "tend the garden on Sunday",
      methods: ["dig beds", "plant saplings"],
      resources: ["shovel", "hose", "gloves"],
    });
  });
});
