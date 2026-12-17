import type {
  GoalEdgeType,
  MethodStatus,
  RequirementRole,
  ResourceKind,
  UrgencyLevel,
} from "../api/types.ts";

export interface ExportableGoal {
  id: string;
  title: string;
  description: string;
  intentContext: string;
  status: string;
  urgency: UrgencyLevel;
  visibility: "space" | "circle" | "restricted";
  createdByAlias?: string;
}

export interface ExportableMethod {
  id: string;
  goalId: string;
  title: string;
  description: string;
  status: MethodStatus;
  noResourceNeeded: boolean;
  estimatedMinutes: number | null;
  accessTags: string[];
  skillTags: string[];
  claimantAliases?: string[];
}

export interface ExportableResource {
  id: string;
  title: string;
  kind: ResourceKind;
  quantityLabel: string;
  notes: string;
  externalRefUrl?: string;
  custodianAlias?: string;
  producedByGoalId: string | null;
  isShared: boolean;
}

export interface ExportableLink {
  methodId: string;
  resourceId: string;
  role: RequirementRole;
  isRequired: boolean;
}

export interface ExportableEdge {
  upstreamGoalId: string;
  downstreamGoalId: string;
  edgeType: GoalEdgeType;
}

export interface FullSpaceExport {
  format: "syz-space-export-v1";
  exportedAt: string;
  spaceName: string;
  goals: ExportableGoal[];
  methods: ExportableMethod[];
  resources: ExportableResource[];
  links: ExportableLink[];
  edges: ExportableEdge[];
}

export interface SanitizedPatternExport {
  format: "syz-pattern-v1";
  exportedAt: string;
  patternTitle: string;
  note: string;
  goals: {
    ref: string;
    title: string;
    description: string;
    intentContext: string;
    urgency: UrgencyLevel;
  }[];
  methods: {
    ref: string;
    goalRef: string;
    title: string;
    description: string;
    noResourceNeeded: boolean;
    estimatedMinutes: number | null;
    accessTags: string[];
    skillTags: string[];
  }[];
  resources: {
    ref: string;
    title: string;
    kind: ResourceKind;
    quantityLabel: string;
    producedByGoalRef: string | null;
    isShared: boolean;
  }[];
  links: {
    methodRef: string;
    resourceRef: string;
    role: RequirementRole;
    isRequired: boolean;
  }[];
  edges: {
    upstreamRef: string;
    downstreamRef: string;
    edgeType: GoalEdgeType;
  }[];
}

/**
 * Full client-side JSON export (pseudonymous aliases only — zero emails or keys).
 */
export function buildFullSpaceExport(params: {
  spaceName: string;
  goals: ExportableGoal[];
  methods: ExportableMethod[];
  resources: ExportableResource[];
  links: ExportableLink[];
  edges: ExportableEdge[];
}): FullSpaceExport {
  return {
    format: "syz-space-export-v1",
    exportedAt: new Date().toISOString(),
    ...params,
  };
}

/**
 * Sanitized pattern export ("Federalized User"):
 * Strips ALL UUIDs (replaces with opaque `g1/m1/r1` refs), ALL member aliases,
 * claims, custodians, `external_ref_url`, `notes` (which may hold operational details),
 * and excludes `circle` and `restricted` goals so communities can safely share a
 * reusable TO / BY / USING strategy with another organization.
 */
export function buildSanitizedPatternExport(params: {
  patternTitle: string;
  goals: ExportableGoal[];
  methods: ExportableMethod[];
  resources: ExportableResource[];
  links: ExportableLink[];
  edges: ExportableEdge[];
}): SanitizedPatternExport {
  const safeGoals = params.goals.filter((g) => g.visibility === "space");
  const goalRefs = new Map<string, string>();
  safeGoals.forEach((g, idx) => goalRefs.set(g.id, `g${idx + 1}`));

  const safeMethods = params.methods.filter(
    (m) =>
      goalRefs.has(m.goalId) &&
      (m.status === "active_required" || m.status === "completed")
  );
  const methodRefs = new Map<string, string>();
  safeMethods.forEach((m, idx) => methodRefs.set(m.id, `m${idx + 1}`));

  const referencedResIds = new Set<string>();
  for (const l of params.links) {
    if (methodRefs.has(l.methodId)) referencedResIds.add(l.resourceId);
  }
  const safeResources = params.resources.filter(
    (r) =>
      referencedResIds.has(r.id) ||
      (r.producedByGoalId !== null && goalRefs.has(r.producedByGoalId))
  );
  const resRefs = new Map<string, string>();
  safeResources.forEach((r, idx) => resRefs.set(r.id, `r${idx + 1}`));

  return {
    format: "syz-pattern-v1",
    exportedAt: new Date().toISOString(),
    patternTitle: params.patternTitle,
    note: "Sanitized Syz strategy pattern. Member aliases, IDs, claims, notes, vault URLs, and circle/restricted goals have been stripped.",
    goals: safeGoals.map((g) => ({
      ref: goalRefs.get(g.id)!,
      title: g.title,
      description: g.description,
      intentContext: g.intentContext,
      urgency: g.urgency,
    })),
    methods: safeMethods.map((m) => ({
      ref: methodRefs.get(m.id)!,
      goalRef: goalRefs.get(m.goalId)!,
      title: m.title,
      description: m.description,
      noResourceNeeded: m.noResourceNeeded,
      estimatedMinutes: m.estimatedMinutes,
      accessTags: [...m.accessTags],
      skillTags: [...m.skillTags],
    })),
    resources: safeResources.map((r) => ({
      ref: resRefs.get(r.id)!,
      title: r.title,
      kind: r.kind,
      quantityLabel: r.quantityLabel,
      producedByGoalRef:
        r.producedByGoalId && goalRefs.has(r.producedByGoalId)
          ? goalRefs.get(r.producedByGoalId)!
          : null,
      isShared: r.isShared,
    })),
    links: params.links
      .filter((l) => methodRefs.has(l.methodId) && resRefs.has(l.resourceId))
      .map((l) => ({
        methodRef: methodRefs.get(l.methodId)!,
        resourceRef: resRefs.get(l.resourceId)!,
        role: l.role,
        isRequired: l.isRequired,
      })),
    edges: params.edges
      .filter((e) => goalRefs.has(e.upstreamGoalId) && goalRefs.has(e.downstreamGoalId))
      .map((e) => ({
        upstreamRef: goalRefs.get(e.upstreamGoalId)!,
        downstreamRef: goalRefs.get(e.downstreamGoalId)!,
        edgeType: e.edgeType,
      })),
  };
}
