import { fromBase64, type ScopeKeyring } from "@syz/crypto";
import type {
  AnonymousStubDto,
  DecryptedGoalPayload,
  DecryptedMethodPayload,
  DecryptedResourcePayload,
  DerivedReadiness,
  GoalStatus,
  GraphGoalDto,
  GraphMethodDto,
  GraphResourceDto,
  SpaceGraphSnapshotDto,
} from "../api/types.ts";

export interface DecryptedGoal extends GraphGoalDto {
  payload: DecryptedGoalPayload;
}

export interface DecryptedMethod extends GraphMethodDto {
  payload: DecryptedMethodPayload;
}

export interface DecryptedResource extends GraphResourceDto {
  payload: DecryptedResourcePayload;
}

export interface DecryptedGraph {
  currentSpaceEpoch: number;
  goals: DecryptedGoal[];
  goalsById: Map<string, DecryptedGoal>;
  methods: DecryptedMethod[];
  resources: DecryptedResource[];
  resourcesById: Map<string, DecryptedResource>;
  links: SpaceGraphSnapshotDto["links"];
  edges: SpaceGraphSnapshotDto["edges"];
  contributions: SpaceGraphSnapshotDto["contributions"];
  anonymousStubs: AnonymousStubDto[];
}

export function statusDisplayLabel(status: GoalStatus): string {
  switch (status) {
    case "draft":
      return "Exploring";
    case "active":
      return "Executing";
    case "completed":
      return "Completed";
    case "paused":
    case "hibernated":
    case "archived":
      return "Hibernating";
  }
}

export function readinessLabel(r: DerivedReadiness): {
  text: string;
  tone: "cyan" | "amber" | "magenta" | "emerald" | "neutral";
} {
  switch (r) {
    case "ready":
      return { text: "Ready", tone: "cyan" };
    case "needs_inputs":
      return { text: "Needs inputs", tone: "amber" };
    case "blocked_upstream":
      return { text: "Blocked upstream", tone: "magenta" };
    case "objection_held":
      return { text: "Objection held", tone: "magenta" };
    case "paused":
      return { text: "Paused", tone: "neutral" };
    case "done":
      return { text: "Done", tone: "emerald" };
  }
}

export async function decryptGraphSnapshot(
  snapshot: SpaceGraphSnapshotDto,
  spaceKeyring: ScopeKeyring,
  circleKeyrings: Map<string, ScopeKeyring>
): Promise<DecryptedGraph> {
  const ringForGoal = (g: GraphGoalDto): ScopeKeyring | null =>
    g.visibility === "space" || !g.circle_id
      ? spaceKeyring
      : circleKeyrings.get(g.circle_id) ?? null;

  const goals: DecryptedGoal[] = await Promise.all(
    snapshot.goals.map(async (g) => {
      const ring = ringForGoal(g);
      let payload: DecryptedGoalPayload = {
        title: ring ? "(Encrypted — missing epoch key)" : "(Missing circle key)",
        description: "",
        intent_context: "",
      };
      if (ring && ring.hasEpoch(g.key_epoch)) {
        try {
          payload = await ring.decryptEpoch<DecryptedGoalPayload>(
            "goal",
            g.id,
            g.key_epoch,
            fromBase64(g.payload_ct_b64)
          );
        } catch {
          payload.title = "(Unable to decrypt)";
        }
      }
      return { ...g, payload };
    })
  );
  const goalsById = new Map(goals.map((g) => [g.id, g]));

  const methods: DecryptedMethod[] = await Promise.all(
    snapshot.methods.map(async (m) => {
      const parent = goalsById.get(m.goal_id);
      // H-4: a method inherits its goal's key scope. If the goal is not visible we do not
      // know that scope, so never guess the Space Key (that would mis-bind the AAD scope
      // and leak "decrypt attempts" across scopes); show it as locked instead.
      const ring = parent ? ringForGoal(parent) : null;
      let payload: DecryptedMethodPayload = {
        title: ring ? "(Encrypted — missing epoch key)" : "(Missing circle key)",
        description: "",
        access_tags: [],
        skill_tags: [],
      };
      if (ring && ring.hasEpoch(m.key_epoch)) {
        try {
          payload = await ring.decryptEpoch<DecryptedMethodPayload>(
            "method",
            m.id,
            m.key_epoch,
            fromBase64(m.payload_ct_b64)
          );
        } catch {
          payload.title = "(Unable to decrypt)";
        }
      }
      return { ...m, payload };
    })
  );

  const resources: DecryptedResource[] = await Promise.all(
    snapshot.resources.map(async (r) => {
      const ring =
        r.payload_scope === "circle"
          ? circleKeyrings.get(r.payload_scope_id) ?? null
          : spaceKeyring;
      let payload: DecryptedResourcePayload = {
        title: ring ? "(Encrypted — missing epoch key)" : "(Missing circle key)",
        quantity_label: "",
        notes: "",
      };
      if (ring && ring.hasEpoch(r.key_epoch)) {
        try {
          payload = await ring.decryptEpoch<DecryptedResourcePayload>(
            "resource",
            r.id,
            r.key_epoch,
            fromBase64(r.payload_ct_b64)
          );
        } catch {
          payload.title = "(Unable to decrypt)";
        }
      }
      return { ...r, payload };
    })
  );
  const resourcesById = new Map(resources.map((r) => [r.id, r]));

  return {
    currentSpaceEpoch: snapshot.current_space_epoch,
    goals,
    goalsById,
    methods,
    resources,
    resourcesById,
    links: snapshot.links,
    edges: snapshot.edges,
    contributions: snapshot.contributions,
    anonymousStubs: snapshot.anonymous_stubs,
  };
}

/**
 * Returns deduplicated upstream goal IDs for `goalId`, combining both explicit
 * `edges` and implicit `produced_by_goal_id` links from resources used by `goalId`'s methods.
 */
export function getEffectiveUpstreamGoalIds(graph: DecryptedGraph, goalId: string): string[] {
  const upstream = new Set<string>();
  for (const e of graph.edges) {
    if (e.downstream_goal_id === goalId && e.upstream_goal_id !== goalId) {
      upstream.add(e.upstream_goal_id);
    }
  }
  const methodIds = new Set(graph.methods.filter((m) => m.goal_id === goalId).map((m) => m.id));
  for (const l of graph.links) {
    if (!methodIds.has(l.method_id)) continue;
    const res = graph.resourcesById.get(l.resource_id);
    if (res?.produced_by_goal_id && res.produced_by_goal_id !== goalId) {
      upstream.add(res.produced_by_goal_id);
    }
  }
  return Array.from(upstream);
}

/**
 * Returns deduplicated downstream goal IDs for `goalId`, combining explicit
 * `edges` and implicit links where a method consumes a resource produced by `goalId`.
 */
export function getEffectiveDownstreamGoalIds(graph: DecryptedGraph, goalId: string): string[] {
  const downstream = new Set<string>();
  for (const e of graph.edges) {
    if (e.upstream_goal_id === goalId && e.downstream_goal_id !== goalId) {
      downstream.add(e.downstream_goal_id);
    }
  }
  const producedResIds = new Set(
    graph.resources.filter((r) => r.produced_by_goal_id === goalId).map((r) => r.id)
  );
  if (producedResIds.size > 0) {
    const methodsById = new Map(graph.methods.map((m) => [m.id, m]));
    for (const l of graph.links) {
      if (!producedResIds.has(l.resource_id)) continue;
      const m = methodsById.get(l.method_id);
      if (m && m.goal_id !== goalId) {
        downstream.add(m.goal_id);
      }
    }
  }
  return Array.from(downstream);
}

/** Returns all transitive downstream goal IDs (excluding `goalId`) to prevent cycle links. */
export function getAllDescendantGoalIds(graph: DecryptedGraph, goalId: string): Set<string> {
  const descendants = new Set<string>();
  const queue = getEffectiveDownstreamGoalIds(graph, goalId);
  while (queue.length > 0) {
    const cur = queue.shift()!;
    if (cur === goalId || descendants.has(cur)) continue;
    descendants.add(cur);
    for (const next of getEffectiveDownstreamGoalIds(graph, cur)) {
      if (!descendants.has(next)) queue.push(next);
    }
  }
  return descendants;
}

/** Walks downstream `feeds`/`depends_on` edges (and `produced_by_goal_id` links) for the North-Star trail. */
export function getNorthStarBreadcrumb(graph: DecryptedGraph, goalId: string, maxDepth = 4): string[] {
  const trail: string[] = [];
  const visited = new Set<string>();
  const methodsById = new Map(graph.methods.map((m) => [m.id, m]));
  let cur: string | undefined = goalId;
  while (cur && !visited.has(cur) && trail.length < maxDepth) {
    visited.add(cur);
    const g = graph.goalsById.get(cur);
    if (!g) break;
    trail.push(g.payload.title);
    const nextEdge = graph.edges.find(
      (e) =>
        e.upstream_goal_id === cur &&
        (e.edge_type === "feeds" || e.edge_type === "depends_on") &&
        !visited.has(e.downstream_goal_id)
    );
    if (nextEdge) {
      cur = nextEdge.downstream_goal_id;
      continue;
    }
    const producedIds = new Set(
      graph.resources.filter((r) => r.produced_by_goal_id === cur).map((r) => r.id)
    );
    let nextImplicit: string | undefined;
    for (const l of graph.links) {
      if (!producedIds.has(l.resource_id)) continue;
      const m = methodsById.get(l.method_id);
      if (m && m.goal_id !== cur && !visited.has(m.goal_id) && graph.goalsById.has(m.goal_id)) {
        nextImplicit = m.goal_id;
        break;
      }
    }
    cur = nextImplicit;
  }
  return trail;
}

/**
 * Flags members who are sole custodians of >= 3 active resources OR sole committed
 * contributor on >= 3 bottleneck (downstream_impact > 0) methods.
 */
export function computeBusFactorMembers(graph: DecryptedGraph): Set<string> {
  const custodyCounts = new Map<string, number>();
  for (const r of graph.resources) {
    if (r.custodian_membership_id && r.status !== "unavailable" && r.status !== "depleted") {
      custodyCounts.set(
        r.custodian_membership_id,
        (custodyCounts.get(r.custodian_membership_id) ?? 0) + 1
      );
    }
  }
  const committedByMethod = new Map<string, string[]>();
  for (const c of graph.contributions) {
    if (c.status !== "committed") continue;
    const list = committedByMethod.get(c.method_id);
    if (list) list.push(c.membership_id);
    else committedByMethod.set(c.method_id, [c.membership_id]);
  }
  const soleBottleneckCounts = new Map<string, number>();
  for (const m of graph.methods) {
    if (m.status !== "active_required") continue;
    const g = graph.goalsById.get(m.goal_id);
    if (!g || g.downstream_impact === 0) continue;
    const committed = committedByMethod.get(m.id);
    if (committed && committed.length === 1) {
      const mid = committed[0]!;
      soleBottleneckCounts.set(mid, (soleBottleneckCounts.get(mid) ?? 0) + 1);
    }
  }
  const flagged = new Set<string>();
  for (const [mid, cnt] of custodyCounts) if (cnt >= 3) flagged.add(mid);
  for (const [mid, cnt] of soleBottleneckCounts) if (cnt >= 3) flagged.add(mid);
  return flagged;
}

/** Returns true if a committed member hasn't been seen in > 14 days (gentle check-in badge). */
export function isStaleCommitment(lastSeenDay: string): boolean {
  const ts = Date.parse(`${lastSeenDay}T00:00:00Z`);
  if (Number.isNaN(ts)) return false;
  const ageDays = (Date.now() - ts) / (1000 * 60 * 60 * 24);
  return ageDays > 14;
}
