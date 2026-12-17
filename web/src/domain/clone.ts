import { fromBase64, toBase64, type ScopeKeyring } from "@syz/crypto";
import type {
  CloneBatchRequestDto,
  DecryptedGoalPayload,
  DecryptedMethodPayload,
  DecryptedResourcePayload,
  GoalDto,
  UpstreamSkeletonResponseDto,
} from "../api/types.ts";

export interface CloneChecklistItem {
  goalId: string;
  isRoot: boolean;
  defaultSelected: boolean;
  reason: string;
}

/**
 * Computes default clone preview checklist selections:
 *  - Root goal is always selected.
 *  - Unchecks `completed` upstream goals whose sole outputs are shared reusable_tool /
 *    space / permission_ref infrastructure (so one-time shed setups are not duplicated).
 *  - Pre-checks goals producing consumables or unshared local resources, or non-completed goals.
 */
export function buildCloneChecklist(
  skeleton: UpstreamSkeletonResponseDto
): CloneChecklistItem[] {
  const resourcesByProducer = new Map<string, UpstreamSkeletonResponseDto["resources"]>();
  for (const r of skeleton.resources) {
    if (!r.produced_by_goal_id) continue;
    const list = resourcesByProducer.get(r.produced_by_goal_id) ?? [];
    list.push(r);
    resourcesByProducer.set(r.produced_by_goal_id, list);
  }

  return skeleton.goals.map((g: GoalDto) => {
    const isRoot = g.id === skeleton.root_goal_id;
    if (isRoot) {
      return { goalId: g.id, isRoot: true, defaultSelected: true, reason: "Selected root goal" };
    }
    const produced = resourcesByProducer.get(g.id) ?? [];
    const onlyCompletedSharedInfra =
      g.status === "completed" &&
      produced.length > 0 &&
      produced.every(
        (r) =>
          r.is_shared &&
          (r.kind === "reusable_tool" || r.kind === "space" || r.kind === "permission_ref")
      );
    if (onlyCompletedSharedInfra) {
      return {
        goalId: g.id,
        isRoot: false,
        defaultSelected: false,
        reason: "Completed one-time shared infrastructure (reused)",
      };
    }
    return {
      goalId: g.id,
      isRoot: false,
      defaultSelected: true,
      reason: produced.some((r) => r.kind === "consumable")
        ? "Produces consumable (reset to needed)"
        : "Upstream dependency",
    };
  });
}

export interface BuildCloneBatchOptions {
  skeleton: UpstreamSkeletonResponseDto;
  selectedGoalIds: ReadonlySet<string>;
  startValidAsExecuting: boolean;
  spaceKeyring: ScopeKeyring;
  circleKeyrings?: ReadonlyMap<string, ScopeKeyring>;
  /** Optional suffix appended to cloned root goal title (e.g. " (next)"). */
  rootTitleSuffix?: string;
}

export interface BuiltCloneBatch {
  batch: CloneBatchRequestDto;
  newRootGoalId: string;
}

/**
 * Decrypts the selected visible upstream subgraph, builds a diamond-preserving
 * `oldId -> newUuid` map, reuses shared non-consumable resources, resets consumable
 * clones (and outputs of cloned producer goals) to `needed`, and re-encrypts all
 * payloads under each item's current scope epoch (space or circle).
 * Restricted upstream nodes outside `skeleton.goals` are never cloned.
 */
export async function buildEncryptedCloneBatch(
  opts: BuildCloneBatchOptions
): Promise<BuiltCloneBatch> {
  const { skeleton, selectedGoalIds, startValidAsExecuting, spaceKeyring, circleKeyrings } = opts;
  const selectedGoals = skeleton.goals.filter((g) => selectedGoalIds.has(g.id));
  const goalsById = new Map(skeleton.goals.map((g) => [g.id, g]));
  const resourcesById = new Map(skeleton.resources.map((r) => [r.id, r]));

  const requireGoalRing = (g: GoalDto): {
    ring: ScopeKeyring;
    scopeType: "space" | "circle";
    scopeId: string;
  } => {
    if (g.visibility === "space" || !g.circle_id) {
      return { ring: spaceKeyring, scopeType: "space", scopeId: spaceKeyring.spaceId };
    }
    const cRing = circleKeyrings?.get(g.circle_id);
    if (!cRing) {
      throw new Error(
        `Missing encryption key for circle ${g.circle_id.slice(0, 8)} — cannot clone circle-scoped goal.`
      );
    }
    return { ring: cRing, scopeType: "circle", scopeId: g.circle_id };
  };

  // Diamond-preserving goal ID map (every old goal gets exactly one new UUID).
  const goalIdMap = new Map<string, string>();
  for (const g of selectedGoals) {
    goalIdMap.set(g.id, crypto.randomUUID());
  }

  const rootGoal = goalsById.get(skeleton.root_goal_id);
  const newRootGoalId = goalIdMap.get(skeleton.root_goal_id) ?? selectedGoals.map((g) => goalIdMap.get(g.id)!)[0];
  if (!newRootGoalId) {
    throw new Error("Select at least one goal to clone.");
  }

  // Decide which resources are cloned vs. reused.
  const resIdMap = new Map<string, string>();
  const newResources: CloneBatchRequestDto["new_resources"] = [];

  for (const r of skeleton.resources) {
    const scopeSelected = r.scope_goal_id !== null && goalIdMap.has(r.scope_goal_id);
    const producerSelected =
      r.produced_by_goal_id !== null && goalIdMap.has(r.produced_by_goal_id);
    if (!scopeSelected && !producerSelected && !r.is_shared) continue;

    if (r.is_shared && r.kind !== "consumable") {
      // Reuse shared durable tool / space / artifact / permission_ref / general directly.
      resIdMap.set(r.id, r.id);
      continue;
    }

    if (!scopeSelected && !producerSelected) {
      // Shared consumable from outside the selected set -> keep linked without cloning.
      resIdMap.set(r.id, r.id);
      continue;
    }

    const srcRing =
      r.payload_scope === "circle"
        ? circleKeyrings?.get(r.payload_scope_id) ?? null
        : spaceKeyring;
    if (!srcRing) {
      throw new Error(
        `Missing circle key ${r.payload_scope_id.slice(0, 8)} — cannot decrypt resource for cloning.`
      );
    }

    const targetOrigGoalId =
      (scopeSelected && r.scope_goal_id) ||
      (producerSelected && r.produced_by_goal_id) ||
      rootGoal?.id ||
      selectedGoals[0]!.id;
    const targetOrigGoal = goalsById.get(targetOrigGoalId);
    const dstScope = targetOrigGoal
      ? requireGoalRing(targetOrigGoal)
      : { ring: spaceKeyring, scopeType: "space" as const, scopeId: spaceKeyring.spaceId };
    const mappedScopeGoal = goalIdMap.get(targetOrigGoalId) ?? newRootGoalId;

    const newResId = crypto.randomUUID();
    resIdMap.set(r.id, newResId);

    const decrypted = await srcRing.decryptEpoch<DecryptedResourcePayload>(
      "resource",
      r.id,
      r.key_epoch,
      fromBase64(r.payload_ct_b64)
    );
    const { keyEpoch, ciphertext } = await dstScope.ring.encryptCurrent(
      "resource",
      newResId,
      decrypted
    );

    const mappedProducer =
      r.produced_by_goal_id && goalIdMap.has(r.produced_by_goal_id)
        ? goalIdMap.get(r.produced_by_goal_id)!
        : null;
    const shouldResetToNeeded = r.kind === "consumable" || mappedProducer !== null;

    newResources.push({
      id: newResId,
      scope_goal_id: mappedScopeGoal,
      payload_scope: dstScope.scopeType,
      payload_scope_id: dstScope.scopeId,
      kind: r.kind,
      status: shouldResetToNeeded ? "needed" : r.status,
      produced_by_goal_id: mappedProducer,
      key_epoch: keyEpoch,
      payload_ct_b64: toBase64(ciphertext),
    });
  }

  // Clone agreed methods (active_required or completed -> reset to active_required).
  const methodIdMap = new Map<string, string>();
  const clonedMethods: CloneBatchRequestDto["methods"] = [];
  const methodsByNewGoal = new Map<string, CloneBatchRequestDto["methods"]>();
  for (const m of skeleton.methods) {
    const newGoalId = goalIdMap.get(m.goal_id);
    if (!newGoalId) continue;
    if (m.status !== "active_required" && m.status !== "completed") continue;

    const parentGoal = goalsById.get(m.goal_id);
    const { ring } = parentGoal
      ? requireGoalRing(parentGoal)
      : { ring: spaceKeyring };

    const newMethodId = crypto.randomUUID();
    methodIdMap.set(m.id, newMethodId);

    const decrypted = await ring.decryptEpoch<DecryptedMethodPayload>(
      "method",
      m.id,
      m.key_epoch,
      fromBase64(m.payload_ct_b64)
    );
    const { keyEpoch, ciphertext } = await ring.encryptCurrent(
      "method",
      newMethodId,
      decrypted
    );

    const cloned: CloneBatchRequestDto["methods"][number] = {
      id: newMethodId,
      goal_id: newGoalId,
      status: "active_required",
      no_resource_needed: m.no_resource_needed,
      estimated_minutes: m.estimated_minutes,
      capacity_min: m.capacity_min,
      capacity_max: m.capacity_max,
      sort_order: m.sort_order,
      key_epoch: keyEpoch,
      payload_ct_b64: toBase64(ciphertext),
    };
    clonedMethods.push(cloned);
    const list = methodsByNewGoal.get(newGoalId);
    if (list) list.push(cloned);
    else methodsByNewGoal.set(newGoalId, [cloned]);
  }

  // Clone method-resource links (drop links pointing to unselected non-shared local resources).
  const mrrLinks: CloneBatchRequestDto["method_resource_links"] = [];
  const methodsWithResource = new Set<string>();
  for (const link of skeleton.method_resource_links) {
    const newMethodId = methodIdMap.get(link.method_id);
    if (!newMethodId) continue;
    const mapped = resIdMap.get(link.resource_id);
    if (!mapped) {
      const origRes = resourcesById.get(link.resource_id);
      if (!origRes?.is_shared) continue;
    }
    const mappedResId = mapped ?? link.resource_id;
    mrrLinks.push({
      method_id: newMethodId,
      resource_id: mappedResId,
      role: link.role,
      is_required: link.is_required,
    });
    methodsWithResource.add(newMethodId);
  }

  // Clone explicit goal edges within the selected subgraph (preserving diamonds).
  const seenEdges = new Set<string>();
  const clonedEdges: CloneBatchRequestDto["edges"] = [];
  for (const e of skeleton.edges) {
    const up = goalIdMap.get(e.upstream_goal_id);
    const dn = goalIdMap.get(e.downstream_goal_id);
    if (!up || !dn) continue;
    const dedupe = `${up}:${dn}:${e.edge_type}`;
    if (seenEdges.has(dedupe)) continue;
    seenEdges.add(dedupe);
    clonedEdges.push({
      upstream_goal_id: up,
      downstream_goal_id: dn,
      edge_type: e.edge_type,
    });
  }

  // Encrypt goals and decide requested_status (publish-strict eligibility).
  const clonedGoals: CloneBatchRequestDto["goals"] = [];
  for (const g of selectedGoals) {
    const newGoalId = goalIdMap.get(g.id)!;
    const { ring } = requireGoalRing(g);
    const decrypted = await ring.decryptEpoch<DecryptedGoalPayload>(
      "goal",
      g.id,
      g.key_epoch,
      fromBase64(g.payload_ct_b64)
    );
    const nextPayload: DecryptedGoalPayload =
      g.id === skeleton.root_goal_id && opts.rootTitleSuffix
        ? { ...decrypted, title: `${decrypted.title}${opts.rootTitleSuffix}` }
        : decrypted;

    const { keyEpoch, ciphertext } = await ring.encryptCurrent(
      "goal",
      newGoalId,
      nextPayload
    );

    const goalMethods = methodsByNewGoal.get(newGoalId) ?? [];
    const satisfiesPublishStrict =
      goalMethods.length > 0 &&
      goalMethods.every((m) => m.no_resource_needed || methodsWithResource.has(m.id));

    clonedGoals.push({
      id: newGoalId,
      circle_id: g.circle_id,
      visibility: g.visibility,
      requested_status: startValidAsExecuting && satisfiesPublishStrict ? "active" : "draft",
      urgency: g.urgency,
      key_epoch: keyEpoch,
      payload_ct_b64: toBase64(ciphertext),
    });
  }

  return {
    newRootGoalId,
    batch: {
      goals: clonedGoals,
      new_resources: newResources,
      methods: clonedMethods,
      method_resource_links: mrrLinks,
      edges: clonedEdges,
    },
  };
}
