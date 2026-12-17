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
  const ringForGoal = (g: GraphGoalDto) =>
    g.visibility === "space" || !g.circle_id
      ? spaceKeyring
      : circleKeyrings.get(g.circle_id) ?? spaceKeyring;

  const goals: DecryptedGoal[] = await Promise.all(
    snapshot.goals.map(async (g) => {
      const ring = ringForGoal(g);
      let payload: DecryptedGoalPayload = {
        title: "(Encrypted — missing epoch key)",
        description: "",
        intent_context: "",
      };
      if (ring.hasEpoch(g.key_epoch)) {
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
      const ring = parent ? ringForGoal(parent) : spaceKeyring;
      let payload: DecryptedMethodPayload = {
        title: "(Encrypted method)",
        description: "",
        access_tags: [],
        skill_tags: [],
      };
      if (ring.hasEpoch(m.key_epoch)) {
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
          ? circleKeyrings.get(r.payload_scope_id) ?? spaceKeyring
          : spaceKeyring;
      let payload: DecryptedResourcePayload = {
        title: "(Encrypted resource)",
        quantity_label: "",
        notes: "",
      };
      if (ring.hasEpoch(r.key_epoch)) {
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

/** Walks downstream `feeds`/`depends_on` edges to construct the North-Star intent trail. */
export function getNorthStarBreadcrumb(graph: DecryptedGraph, goalId: string, maxDepth = 4): string[] {
  const trail: string[] = [];
  const visited = new Set<string>();
  let cur: string | undefined = goalId;
  while (cur && !visited.has(cur) && trail.length < maxDepth) {
    visited.add(cur);
    const g = graph.goalsById.get(cur);
    if (!g) break;
    trail.push(g.payload.title);
    const nextEdge = graph.edges.find(
      (e) =>
        e.upstream_goal_id === cur &&
        (e.edge_type === "feeds" || e.edge_type === "depends_on")
    );
    cur = nextEdge?.downstream_goal_id;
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
    if (r.custodian_membership_id && r.status !== "unavailable") {
      custodyCounts.set(
        r.custodian_membership_id,
        (custodyCounts.get(r.custodian_membership_id) ?? 0) + 1
      );
    }
  }
  const soleBottleneckCounts = new Map<string, number>();
  for (const m of graph.methods) {
    if (m.status !== "active_required") continue;
    const g = graph.goalsById.get(m.goal_id);
    if (!g || g.downstream_impact === 0) continue;
    const committed = graph.contributions.filter(
      (c) => c.method_id === m.id && c.status === "committed"
    );
    if (committed.length === 1) {
      const mid = committed[0]!.membership_id;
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
