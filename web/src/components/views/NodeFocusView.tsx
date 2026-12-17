import {
  AlertOctagon,
  ArrowRight,
  Calendar,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Flame,
  Hand,
  KeyRound,
  Lock,
  MessageSquareWarning,
  Package,
  PauseCircle,
  Pencil,
  PlayCircle,
  Plus,
  Share2,
  Trash2,
  Unlink,
  X,
} from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import type {
  ContributionStatus,
  GoalStatus,
  MethodStatus,
  ResourceKind,
  ResourceStatus,
  UrgencyLevel,
  VisibilityTier,
} from "../../api/types.ts";
import {
  getAllDescendantGoalIds,
  getEffectiveDownstreamGoalIds,
  getEffectiveUpstreamGoalIds,
  readinessLabel,
  statusDisplayLabel,
  type DecryptedGoal,
  type DecryptedGraph,
  type DecryptedMethod,
  type DecryptedResource,
} from "../../domain/graph-state.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { detectPossibleSecret } from "../../lib/secret-guard.ts";
import { safeExternalUrl } from "../../lib/url.ts";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  HelpTip,
  Input,
  ModalDialog,
} from "../ui/Primitives.tsx";

const ACCESS_TAG_PRESETS = [
  "remote / async",
  "in-person",
  "needs car",
  "low energy",
  "physical lifting",
];

function toDateInputValue(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function NodeFocusView({
  goal,
  graph,
  circles,
  aliases,
  canEdit,
  isOffline,
  isSteward,
  myMembershipId,
  onSelectGoal,
  onOpenObjections,
  onOpenClone,
  onExportPattern,
  onPublishGoal,
  onTransitionStatus,
  onChangeUrgency,
  onUpdateGoal,
  onChangeGoalVisibility,
  onAddMethod,
  onUpdateMethod,
  onDeleteMethod,
  onClaimMethod,
  onAddResource,
  onUpdateResource,
  onDeleteResource,
  onUnlinkResource,
  onLinkExistingResource,
  onShareResource,
  onToggleResourceStatus,
  onPromoteResource,
  onAddUpstreamEdge,
  onDeleteEdge,
  onSoftDeleteGoal,
  onShredGoal,
}: {
  goal: DecryptedGoal;
  graph: DecryptedGraph;
  circles: readonly { id: string; name: string; isRestricted: boolean; hasKey: boolean }[];
  aliases: Readonly<Record<string, string>>;
  canEdit: boolean;
  isOffline: boolean;
  isSteward: boolean;
  myMembershipId: string;
  onSelectGoal: (goalId: string) => void;
  onOpenObjections: () => void;
  onOpenClone: () => void;
  onExportPattern: () => void;
  onPublishGoal: () => Promise<void>;
  onTransitionStatus: (status: GoalStatus) => Promise<void>;
  onChangeUrgency: (urgency: UrgencyLevel) => Promise<void>;
  onUpdateGoal: (input: {
    title: string;
    description: string;
    intentContext: string;
    dueAt: string | null;
  }) => Promise<void>;
  onChangeGoalVisibility: (visibility: VisibilityTier, circleId: string | null) => Promise<void>;
  onAddMethod: (input: {
    title: string;
    status: MethodStatus;
    estimatedMinutes: number | null;
    noResourceNeeded: boolean;
    accessTags: string[];
  }) => Promise<void>;
  onUpdateMethod: (
    methodId: string,
    version: number,
    patch: {
      status?: MethodStatus;
      noResourceNeeded?: boolean;
      title?: string;
      description?: string;
      estimatedMinutes?: number | null;
      accessTags?: string[];
      capacityMin?: number;
      capacityMax?: number | null;
    }
  ) => Promise<void>;
  onDeleteMethod: (methodId: string) => Promise<void>;
  onClaimMethod: (methodId: string, status: ContributionStatus) => Promise<void>;
  onAddResource: (
    methodId: string,
    input: {
      title: string;
      kind: ResourceKind;
      quantityLabel?: string;
      notes?: string;
      externalRefUrl?: string;
    }
  ) => Promise<void>;
  onUpdateResource: (
    resourceId: string,
    version: number,
    input: {
      title: string;
      kind: ResourceKind;
      status: ResourceStatus;
      quantityLabel: string;
      notes: string;
      externalRefUrl?: string;
    }
  ) => Promise<void>;
  onDeleteResource: (resourceId: string) => Promise<void>;
  onUnlinkResource: (methodId: string, resourceId: string) => Promise<void>;
  onLinkExistingResource: (methodId: string, resourceId: string) => Promise<void>;
  onShareResource: (resourceId: string, version: number) => Promise<void>;
  onToggleResourceStatus: (
    resourceId: string,
    version: number,
    next: ResourceStatus
  ) => Promise<void>;
  onPromoteResource: (resourceId: string, goalTitle: string) => Promise<void>;
  onAddUpstreamEdge: (upstreamGoalId: string) => Promise<void>;
  onDeleteEdge: (edgeId: string) => Promise<void>;
  onSoftDeleteGoal: () => Promise<void>;
  onShredGoal: () => Promise<void>;
}) {
  // Goal inline edit state
  const [editingGoal, setEditingGoal] = useState(false);
  const [goalTitleDraft, setGoalTitleDraft] = useState(goal.payload.title);
  const [goalDescDraft, setGoalDescDraft] = useState(goal.payload.description);
  const [goalIntentDraft, setGoalIntentDraft] = useState(goal.payload.intent_context);
  const [goalDueDraft, setGoalDueDraft] = useState(toDateInputValue(goal.due_at));

  // New method state
  const [methodTitle, setMethodTitle] = useState("");
  const [methodStatus, setMethodStatus] = useState<MethodStatus>("active_required");
  const [methodMins, setMethodMins] = useState("");
  const [noRes, setNoRes] = useState(false);
  const [selectedTags, setSelectedTags] = useState<string[]>([]);

  // Inline method edit state
  const [editingMethodId, setEditingMethodId] = useState<string | null>(null);
  const [mTitleDraft, setMTitleDraft] = useState("");
  const [mDescDraft, setMDescDraft] = useState("");
  const [mStatusDraft, setMStatusDraft] = useState<MethodStatus>("active_required");
  const [mMinsDraft, setMMinsDraft] = useState("");
  const [mCapMinDraft, setMCapMinDraft] = useState("1");
  const [mCapMaxDraft, setMCapMaxDraft] = useState("");
  const [mTagsDraft, setMTagsDraft] = useState<string[]>([]);

  // New resource state
  const [resTargetMethod, setResTargetMethod] = useState<string | null>(null);
  const [resTitle, setResTitle] = useState("");
  const [resKind, setResKind] = useState<ResourceKind>("reusable_tool");
  const [resQty, setResQty] = useState("");
  const [resNotes, setResNotes] = useState("");
  const [resUrl, setResUrl] = useState("");

  // Inline resource edit state
  const [editingResId, setEditingResId] = useState<string | null>(null);
  const [rTitleDraft, setRTitleDraft] = useState("");
  const [rKindDraft, setRKindDraft] = useState<ResourceKind>("reusable_tool");
  const [rStatusDraft, setRStatusDraft] = useState<ResourceStatus>("needed");
  const [rQtyDraft, setRQtyDraft] = useState("");
  const [rNotesDraft, setRNotesDraft] = useState("");
  const [rUrlDraft, setRUrlDraft] = useState("");

  // Dialogs
  const [promoteTarget, setPromoteTarget] = useState<{
    resourceId: string;
    title: string;
  } | null>(null);
  const [confirmState, setConfirmState] = useState<
    | { kind: "share"; resourceId: string; version: number; title: string }
    | { kind: "shred_goal" }
    | null
  >(null);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const rl = readinessLabel(goal.derived_readiness);
  const methods = useMemo(
    () => graph.methods.filter((m) => m.goal_id === goal.id),
    [graph.methods, goal.id]
  );
  const sharedResources = useMemo(
    () => graph.resources.filter((r) => r.is_shared),
    [graph.resources]
  );

  const upstreamGoalIds = useMemo(
    () => getEffectiveUpstreamGoalIds(graph, goal.id),
    [graph, goal.id]
  );
  const downstreamGoalIds = useMemo(
    () => getEffectiveDownstreamGoalIds(graph, goal.id),
    [graph, goal.id]
  );
  const descendantGoalIds = useMemo(
    () => getAllDescendantGoalIds(graph, goal.id),
    [graph, goal.id]
  );
  const upstreamSet = useMemo(() => new Set(upstreamGoalIds), [upstreamGoalIds]);

  const explicitUpstreamEdgeByGoal = useMemo(() => {
    const map = new Map<string, string>();
    for (const e of graph.edges) {
      if (e.downstream_goal_id === goal.id) map.set(e.upstream_goal_id, e.id);
    }
    return map;
  }, [graph.edges, goal.id]);

  const explicitDownstreamEdgeByGoal = useMemo(() => {
    const map = new Map<string, string>();
    for (const e of graph.edges) {
      if (e.upstream_goal_id === goal.id) map.set(e.downstream_goal_id, e.id);
    }
    return map;
  }, [graph.edges, goal.id]);

  const contribsByMethod = useMemo(() => {
    const map = new Map<string, DecryptedGraph["contributions"]>();
    for (const c of graph.contributions) {
      const list = map.get(c.method_id);
      if (list) list.push(c);
      else map.set(c.method_id, [c]);
    }
    return map;
  }, [graph.contributions]);

  const anonymousStubs = graph.anonymousStubs.filter((s) => s.downstream_goal_id === goal.id);
  const candidateUpstreams = graph.goals.filter(
    (g) => g.id !== goal.id && !upstreamSet.has(g.id) && !descendantGoalIds.has(g.id)
  );
  const secretHit = detectPossibleSecret(`${resTitle} ${resNotes} ${resUrl}`);
  const editSecretHit = detectPossibleSecret(`${rTitleDraft} ${rNotesDraft} ${rUrlDraft}`);

  // Publish readiness checklist (mirrors backend publish-strict invariant)
  const requiredMethods = methods.filter((m) => m.status === "active_required");
  const linksByMethod = useMemo(() => {
    const map = new Map<string, DecryptedGraph["links"]>();
    for (const l of graph.links) {
      const list = map.get(l.method_id);
      if (list) list.push(l);
      else map.set(l.method_id, [l]);
    }
    return map;
  }, [graph.links]);
  const unscopedRequiredMethods = requiredMethods.filter(
    (m) => !m.no_resource_needed && (linksByMethod.get(m.id)?.length ?? 0) === 0
  );
  const isPublishReady = requiredMethods.length > 0 && unscopedRequiredMethods.length === 0;

  async function run(fn: () => Promise<void>) {
    setError(null);
    setBusy(true);
    try {
      await fn();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Action failed");
    } finally {
      setBusy(false);
    }
  }

  function startEditGoal() {
    setGoalTitleDraft(goal.payload.title);
    setGoalDescDraft(goal.payload.description);
    setGoalIntentDraft(goal.payload.intent_context);
    setGoalDueDraft(toDateInputValue(goal.due_at));
    setEditingGoal(true);
  }

  async function handleSaveGoal(e: FormEvent) {
    e.preventDefault();
    if (!goalTitleDraft.trim()) return;
    await run(async () => {
      const dueIso = goalDueDraft ? new Date(`${goalDueDraft}T12:00:00`).toISOString() : null;
      await onUpdateGoal({
        title: goalTitleDraft.trim(),
        description: goalDescDraft.trim(),
        intentContext: goalIntentDraft.trim(),
        dueAt: dueIso,
      });
      setEditingGoal(false);
    });
  }

  function startEditMethod(m: DecryptedMethod) {
    setEditingMethodId(m.id);
    setMTitleDraft(m.payload.title);
    setMDescDraft(m.payload.description);
    setMStatusDraft(m.status);
    setMMinsDraft(m.estimated_minutes !== null ? String(m.estimated_minutes) : "");
    setMCapMinDraft(String(m.capacity_min));
    setMCapMaxDraft(m.capacity_max !== null ? String(m.capacity_max) : "");
    setMTagsDraft([...m.payload.access_tags]);
  }

  async function handleSaveMethod(e: FormEvent, m: DecryptedMethod) {
    e.preventDefault();
    if (!mTitleDraft.trim()) return;
    const capMin = Math.max(1, Number(mCapMinDraft) || 1);
    const capMax = mCapMaxDraft.trim() ? Math.max(capMin, Number(mCapMaxDraft)) : null;
    await run(async () => {
      await onUpdateMethod(m.id, m.version, {
        title: mTitleDraft.trim(),
        description: mDescDraft.trim(),
        status: mStatusDraft,
        estimatedMinutes: mMinsDraft.trim() ? Math.max(1, Number(mMinsDraft)) : null,
        capacityMin: capMin,
        capacityMax: capMax,
        accessTags: mTagsDraft,
      });
      setEditingMethodId(null);
    });
  }

  function startEditResource(r: DecryptedResource) {
    setEditingResId(r.id);
    setRTitleDraft(r.payload.title);
    setRKindDraft(r.kind);
    setRStatusDraft(r.status);
    setRQtyDraft(r.payload.quantity_label);
    setRNotesDraft(r.payload.notes);
    setRUrlDraft(r.payload.external_ref_url ?? "");
  }

  async function handleSaveResource(e: FormEvent, r: DecryptedResource) {
    e.preventDefault();
    if (!rTitleDraft.trim()) return;
    const rawUrl = rUrlDraft.trim();
    let validatedUrl: string | undefined;
    if (rawUrl) {
      const safe = safeExternalUrl(rawUrl);
      if (!safe) {
        setError("External reference URL must start with http:// or https://.");
        return;
      }
      validatedUrl = safe;
    }
    await run(async () => {
      await onUpdateResource(r.id, r.version, {
        title: rTitleDraft.trim(),
        kind: rKindDraft,
        status: rStatusDraft,
        quantityLabel: rQtyDraft.trim(),
        notes: rNotesDraft.trim(),
        externalRefUrl: rKindDraft === "permission_ref" ? validatedUrl : undefined,
      });
      setEditingResId(null);
    });
  }

  async function handleAddMethod(e: FormEvent) {
    e.preventDefault();
    if (!methodTitle.trim()) return;
    await run(async () => {
      await onAddMethod({
        title: methodTitle.trim(),
        status: methodStatus,
        estimatedMinutes: methodMins ? Math.max(1, Number(methodMins)) : null,
        noResourceNeeded: noRes,
        accessTags: selectedTags,
      });
      setMethodTitle("");
      setMethodMins("");
      setNoRes(false);
      setSelectedTags([]);
    });
  }

  async function handleAddResource(e: FormEvent) {
    e.preventDefault();
    if (!resTargetMethod || !resTitle.trim()) return;
    const rawUrl = resKind === "permission_ref" ? resUrl.trim() : "";
    let validatedUrl: string | undefined;
    if (rawUrl) {
      const safe = safeExternalUrl(rawUrl);
      if (!safe) {
        setError("External reference URL must start with http:// or https://.");
        return;
      }
      validatedUrl = safe;
    }
    await run(async () => {
      await onAddResource(resTargetMethod, {
        title: resTitle.trim(),
        kind: resKind,
        quantityLabel: resQty.trim() || undefined,
        notes: resNotes.trim() || undefined,
        externalRefUrl: validatedUrl,
      });
      setResTitle("");
      setResKind("reusable_tool");
      setResQty("");
      setResNotes("");
      setResUrl("");
      setResTargetMethod(null);
    });
  }

  const canShred = canEdit && (isSteward || goal.created_by === myMembershipId);
  const canReopen =
    goal.status === "completed" ||
    goal.status === "paused" ||
    goal.status === "hibernated" ||
    goal.status === "archived";
  const selectableCircles = circles.filter((c) => c.hasKey || c.id === goal.circle_id);
  const scopeValue =
    goal.visibility === "space" || !goal.circle_id
      ? "space"
      : `${goal.visibility}:${goal.circle_id}`;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-syz-muted">
        <span className="font-medium tracking-wider">
          UPSTREAM (Inputs / Blockers) → CURRENT NODE → DOWNSTREAM (Feeds)
        </span>
        <div className="flex flex-wrap gap-1.5">
          <Button variant="secondary" className="px-2.5 py-1.5 text-xs" onClick={onOpenObjections}>
            <MessageSquareWarning className="h-3.5 w-3.5" />
            Questions & Objections
            {goal.open_question_count > 0 && (
              <Badge tone="cyan">{goal.open_question_count} Q</Badge>
            )}
            {goal.open_objection_count > 0 && (
              <Badge tone="magenta">{goal.open_objection_count}</Badge>
            )}
          </Button>
          <div className="inline-flex items-center gap-1">
            <Button
              variant="secondary"
              className="px-2.5 py-1.5 text-xs"
              disabled={isOffline}
              onClick={onOpenClone}
            >
              <Copy className="h-3.5 w-3.5" />
              Clone
            </Button>
            <HelpTip content={SYZ_GLOSSARY.cloneSubgraph} label="About Clone" />
          </div>
          <div className="inline-flex items-center gap-1">
            <Button variant="secondary" className="px-2.5 py-1.5 text-xs" onClick={onExportPattern}>
              <Download className="h-3.5 w-3.5" />
              Export pattern
            </Button>
            <HelpTip content={SYZ_GLOSSARY.exportPattern} label="About Export pattern" />
          </div>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2 text-xs text-syz-magentaInk"
        >
          {error}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-12">
        {/* LEFT: UPSTREAM */}
        <div className="space-y-3 lg:col-span-3">
          <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-syz-muted">
            <span>Upstream ({upstreamGoalIds.length + anonymousStubs.length})</span>
            <HelpTip content={SYZ_GLOSSARY.upstream} label="About upstream dependencies" />
          </h2>
          {upstreamGoalIds.map((uid) => {
            const ug = graph.goalsById.get(uid);
            if (!ug) return null;
            const url = readinessLabel(ug.derived_readiness);
            const edgeId = explicitUpstreamEdgeByGoal.get(uid);
            return (
              <div
                key={uid}
                className="flex items-center justify-between gap-1 rounded-xl border border-syz-border bg-syz-surface p-2 text-xs hover:border-syz-cyan"
              >
                <button
                  type="button"
                  onClick={() => onSelectGoal(uid)}
                  className="flex min-w-0 flex-1 items-center justify-between gap-2 p-1 text-left"
                >
                  <div className="min-w-0">
                    <p className="truncate font-medium text-syz-text">{ug.payload.title}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <Badge tone={url.tone}>{url.text}</Badge>
                      {!edgeId && <span className="text-[10px] text-syz-muted">via USING</span>}
                    </div>
                  </div>
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-syz-muted" />
                </button>
                {canEdit && edgeId && (
                  <button
                    type="button"
                    disabled={busy || isOffline}
                    aria-label={`Remove upstream link to ${ug.payload.title}`}
                    onClick={() => void run(() => onDeleteEdge(edgeId))}
                    className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-syz-muted hover:bg-syz-surface2 hover:text-syz-magenta disabled:opacity-50"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}
          {anonymousStubs.map((stub) => (
            <div
              key={stub.stub_id}
              className="flex items-center gap-2 rounded-xl border-2 border-dashed border-syz-magenta/60 bg-syz-surface p-3 text-xs text-syz-magentaInk"
            >
              <Lock className="h-4 w-4 shrink-0 text-syz-magenta" />
              <div>
                <p className="font-medium">Blocked by a restricted dependency</p>
                <p className="text-[10px] opacity-80">
                  Circle hidden · {stub.is_done ? "Done" : "In progress"}
                </p>
              </div>
            </div>
          ))}
          {canEdit && candidateUpstreams.length > 0 && (
            <select
              defaultValue=""
              disabled={busy || isOffline}
              onChange={(e) => {
                if (e.target.value) {
                  void run(() => onAddUpstreamEdge(e.target.value));
                  e.target.value = "";
                }
              }}
              className="w-full rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs text-syz-text"
              aria-label="Link upstream dependency"
            >
              <option value="">+ Link upstream blocker…</option>
              {candidateUpstreams.map((cg) => (
                <option key={cg.id} value={cg.id}>
                  {cg.payload.title}
                </option>
              ))}
            </select>
          )}
        </div>

        {/* CENTER: TO / BY / USING */}
        <Card className="order-first space-y-4 border-2 border-syz-cyan/70 lg:order-none lg:col-span-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex items-center gap-0.5">
                  <Badge tone="cyan">TO</Badge>
                  <HelpTip content={SYZ_GLOSSARY.TO} label="About TO goals" />
                </span>
                <span className="inline-flex items-center gap-0.5">
                  <Badge tone="neutral">{statusDisplayLabel(goal.status)}</Badge>
                  <HelpTip
                    content={
                      goal.status === "draft"
                        ? SYZ_GLOSSARY.exploring
                        : goal.status === "active"
                          ? SYZ_GLOSSARY.executing
                          : goal.status === "completed"
                            ? SYZ_GLOSSARY.completed
                            : SYZ_GLOSSARY.hibernating
                    }
                    label="About goal status"
                  />
                </span>
                <Badge tone={rl.tone}>{rl.text}</Badge>
                {goal.visibility !== "space" && (
                  <Badge tone="magenta">
                    <Lock className="h-3 w-3" />
                    {goal.visibility}
                  </Badge>
                )}
                {goal.has_recorded_dissent && (
                  <Badge tone="magenta">
                    <AlertOctagon className="h-3 w-3" />
                    Proceeded under dissent
                  </Badge>
                )}
              </div>
              {canEdit && (
                <div className="flex flex-wrap items-center gap-1.5">
                  {selectableCircles.length > 0 && (
                    <select
                      value={scopeValue}
                      disabled={busy || isOffline}
                      aria-label="Goal visibility and circle scope"
                      onChange={(e) => {
                        const val = e.target.value;
                        if (val === "space") {
                          void run(() => onChangeGoalVisibility("space", null));
                        } else {
                          const [vis, cid] = val.split(":") as [VisibilityTier, string];
                          void run(() => onChangeGoalVisibility(vis, cid));
                        }
                      }}
                      className="max-w-[160px] rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-[11px]"
                    >
                      <option value="space">Space (all members)</option>
                      {selectableCircles.map((c) => {
                        const vis: VisibilityTier = c.isRestricted ? "restricted" : "circle";
                        return (
                          <option
                            key={c.id}
                            value={`${vis}:${c.id}`}
                            disabled={!c.hasKey}
                          >
                            {c.isRestricted ? "🔒 " : ""}
                            {c.name}
                          </option>
                        );
                      })}
                    </select>
                  )}
                  <div className="inline-flex items-center gap-0.5">
                    <select
                      value={goal.urgency}
                      disabled={busy || isOffline}
                      onChange={(e) =>
                        void run(() => onChangeUrgency(e.target.value as UrgencyLevel))
                      }
                      className="rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-[11px]"
                      aria-label="Urgency"
                    >
                      <option value="normal">Normal (72h)</option>
                      <option value="time_sensitive">Time-sensitive (48h)</option>
                      <option value="urgent">Urgent (24h / fast dissent)</option>
                    </select>
                    <HelpTip content={SYZ_GLOSSARY.urgency} label="About urgency timeboxes" />
                  </div>
                </div>
              )}
            </div>

            {editingGoal ? (
              <form
                onSubmit={handleSaveGoal}
                className="space-y-2 rounded-lg border border-syz-border bg-syz-bg p-3"
              >
                <Input
                  value={goalTitleDraft}
                  onChange={(e) => setGoalTitleDraft(e.target.value)}
                  aria-label="Goal title"
                  placeholder="TO goal title"
                  required
                />
                <textarea
                  rows={2}
                  value={goalDescDraft}
                  onChange={(e) => setGoalDescDraft(e.target.value)}
                  aria-label="Goal description"
                  placeholder="Description / details (optional, encrypted)"
                  className="w-full rounded-lg border border-syz-border-strong bg-syz-surface px-3 py-1.5 text-xs text-syz-text placeholder:text-syz-muted focus:border-syz-cyan focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-syz-cyan"
                />
                <Input
                  value={goalIntentDraft}
                  onChange={(e) => setGoalIntentDraft(e.target.value)}
                  aria-label="Intent or why this matters"
                  placeholder="Intent / why this matters (optional, encrypted)"
                  className="text-xs"
                />
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <label className="text-syz-muted" htmlFor="goal-due-input">
                    Target date:
                  </label>
                  <Input
                    id="goal-due-input"
                    type="date"
                    value={goalDueDraft}
                    onChange={(e) => setGoalDueDraft(e.target.value)}
                    className="w-auto py-1 text-xs"
                  />
                  {goalDueDraft && (
                    <button
                      type="button"
                      onClick={() => setGoalDueDraft("")}
                      className="text-[11px] text-syz-muted underline"
                    >
                      Clear
                    </button>
                  )}
                </div>
                <div className="flex justify-end gap-2">
                  <Button
                    variant="ghost"
                    className="px-2.5 py-1 text-xs"
                    onClick={() => setEditingGoal(false)}
                  >
                    Cancel
                  </Button>
                  <Button type="submit" className="px-3 py-1 text-xs" disabled={busy || isOffline}>
                    Save goal
                  </Button>
                </div>
              </form>
            ) : (
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <h2 className="text-lg font-semibold text-syz-text">{goal.payload.title}</h2>
                  {canEdit && (
                    <Button
                      variant="ghost"
                      className="shrink-0 px-2 py-1 text-xs"
                      disabled={busy || isOffline}
                      onClick={startEditGoal}
                      aria-label="Edit goal details"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      Edit
                    </Button>
                  )}
                </div>
                {goal.payload.description && (
                  <p className="text-xs leading-relaxed text-syz-muted">
                    {goal.payload.description}
                  </p>
                )}
                {goal.payload.intent_context && (
                  <p className="rounded-lg bg-syz-bg px-2.5 py-1.5 text-[11px] text-syz-muted">
                    <strong className="text-syz-text">Why:</strong> {goal.payload.intent_context}
                  </p>
                )}
                {goal.due_at && (
                  <p className="inline-flex items-center gap-1 text-[11px] text-syz-muted">
                    <Calendar className="h-3 w-3 text-syz-cyan" />
                    Target: {new Date(goal.due_at).toLocaleDateString()}
                  </p>
                )}
              </div>
            )}

            {canEdit && (
              <div className="space-y-2 pt-1">
                <div className="flex flex-wrap gap-1.5">
                  {goal.status === "draft" && (
                    <Button
                      className="px-3 py-1.5 text-xs"
                      disabled={busy || isOffline || !isPublishReady}
                      onClick={() => run(onPublishGoal)}
                    >
                      <PlayCircle className="h-3.5 w-3.5" />
                      Publish to Executing
                    </Button>
                  )}
                  {goal.status === "active" && (
                    <>
                      <Button
                        className="px-3 py-1.5 text-xs"
                        disabled={busy || isOffline}
                        onClick={() => run(() => onTransitionStatus("completed"))}
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        Mark completed
                      </Button>
                      <Button
                        variant="secondary"
                        className="px-3 py-1.5 text-xs"
                        disabled={busy || isOffline}
                        onClick={() => run(() => onTransitionStatus("paused"))}
                      >
                        <PauseCircle className="h-3.5 w-3.5" />
                        Hibernate / pause
                      </Button>
                    </>
                  )}
                  {canReopen && (
                    <Button
                      variant="secondary"
                      className="px-3 py-1.5 text-xs"
                      disabled={busy || isOffline}
                      onClick={() => run(() => onTransitionStatus("active"))}
                    >
                      Reopen
                    </Button>
                  )}
                </div>

                {goal.status === "draft" && !isPublishReady && (
                  <div className="rounded-lg border border-syz-border bg-syz-bg px-3 py-2 text-[11px] text-syz-muted">
                    <p className="font-medium text-syz-text">Ready to publish checklist:</p>
                    <ul className="mt-1 space-y-0.5">
                      <li className={requiredMethods.length > 0 ? "text-syz-emeraldInk" : ""}>
                        {requiredMethods.length > 0 ? "✓" : "○"} At least one Required (AND) BY step
                      </li>
                      <li
                        className={
                          requiredMethods.length > 0 && unscopedRequiredMethods.length === 0
                            ? "text-syz-emeraldInk"
                            : ""
                        }
                      >
                        {requiredMethods.length > 0 && unscopedRequiredMethods.length === 0
                          ? "✓"
                          : "○"}{" "}
                        Each Required step has a USING input or &ldquo;No resource needed&rdquo;
                        {unscopedRequiredMethods.length > 0
                          ? ` (${unscopedRequiredMethods.length} left)`
                          : ""}
                      </li>
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="space-y-3 border-t border-syz-border pt-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs font-semibold uppercase tracking-wider text-syz-muted">
                BY — Methods ({methods.length})
              </span>
              <HelpTip content={SYZ_GLOSSARY.BY} label="About BY methods" />
              <span className="ml-auto inline-flex items-center gap-0.5 text-[11px] text-syz-muted">
                <span>USING</span>
                <HelpTip
                  content={`${SYZ_GLOSSARY.USING} ${SYZ_GLOSSARY.shareResource} ${SYZ_GLOSSARY.promoteResource}`}
                  label="About USING inputs, sharing, and Turn into TO"
                />
              </span>
            </div>

            {methods.map((m) => {
              const links = linksByMethod.get(m.id) ?? [];
              const linkedResIds = new Set(links.map((l) => l.resource_id));
              const reusableShared = sharedResources.filter((sr) => !linkedResIds.has(sr.id));
              const isAlt = m.status === "proposed_alt";
              const isEditingM = editingMethodId === m.id;
              const contribs = contribsByMethod.get(m.id) ?? [];
              const committed = contribs.filter((c) => c.status === "committed");
              const mine = contribs.find((c) => c.membership_id === myMembershipId)?.status;
              const committedNames = committed.map(
                (c) => aliases[c.membership_id] ?? `Member ${c.membership_id.slice(0, 8)}`
              );

              return (
                <div
                  key={m.id}
                  className={`space-y-2 rounded-xl border p-3 text-xs ${
                    isAlt
                      ? "border-dashed border-syz-border bg-syz-bg/60"
                      : "border-syz-border bg-syz-bg"
                  }`}
                >
                  {isEditingM ? (
                    <form onSubmit={(e) => handleSaveMethod(e, m)} className="space-y-2">
                      <Input
                        value={mTitleDraft}
                        onChange={(e) => setMTitleDraft(e.target.value)}
                        aria-label="Method title"
                        className="py-1 text-xs"
                        required
                      />
                      <Input
                        value={mDescDraft}
                        onChange={(e) => setMDescDraft(e.target.value)}
                        aria-label="Method notes"
                        placeholder="Optional notes"
                        className="py-1 text-xs"
                      />
                      <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
                        <select
                          value={mStatusDraft}
                          onChange={(e) => setMStatusDraft(e.target.value as MethodStatus)}
                          aria-label="Method status"
                          className="rounded-lg border border-syz-border-strong bg-syz-surface px-2 py-1 text-xs"
                        >
                          <option value="active_required">Required (AND)</option>
                          <option value="proposed_alt">Alternative (OR)</option>
                          <option value="completed">Completed</option>
                          <option value="superseded">Superseded</option>
                          <option value="dropped">Dropped</option>
                        </select>
                        <Input
                          type="number"
                          min={1}
                          value={mMinsDraft}
                          onChange={(e) => setMMinsDraft(e.target.value)}
                          aria-label="Estimated minutes"
                          placeholder="min"
                          className="py-1 text-xs"
                        />
                        <Input
                          type="number"
                          min={1}
                          value={mCapMinDraft}
                          onChange={(e) => setMCapMinDraft(e.target.value)}
                          aria-label="Minimum people"
                          placeholder="min ppl"
                          className="py-1 text-xs"
                        />
                        <Input
                          type="number"
                          min={1}
                          value={mCapMaxDraft}
                          onChange={(e) => setMCapMaxDraft(e.target.value)}
                          aria-label="Maximum people"
                          placeholder="max ppl"
                          className="py-1 text-xs"
                        />
                      </div>
                      <div className="flex flex-wrap gap-1">
                        {ACCESS_TAG_PRESETS.map((tag) => {
                          const on = mTagsDraft.includes(tag);
                          return (
                            <button
                              key={tag}
                              type="button"
                              onClick={() =>
                                setMTagsDraft(
                                  on ? mTagsDraft.filter((t) => t !== tag) : [...mTagsDraft, tag]
                                )
                              }
                              className={`rounded-full border px-2 py-0.5 text-[10px] ${
                                on
                                  ? "border-syz-cyan bg-syz-cyan/15 text-syz-cyanInk"
                                  : "border-syz-border text-syz-muted"
                              }`}
                            >
                              {tag}
                            </button>
                          );
                        })}
                      </div>
                      <div className="flex justify-end gap-1.5">
                        <Button
                          variant="ghost"
                          className="px-2 py-1 text-xs"
                          onClick={() => setEditingMethodId(null)}
                        >
                          Cancel
                        </Button>
                        <Button type="submit" className="px-2.5 py-1 text-xs" disabled={busy}>
                          Save step
                        </Button>
                      </div>
                    </form>
                  ) : (
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="font-semibold text-syz-text">{m.payload.title}</p>
                        {m.payload.description && (
                          <p className="mt-0.5 text-[11px] text-syz-muted">
                            {m.payload.description}
                          </p>
                        )}
                        <div className="mt-1 flex flex-wrap gap-1">
                          <Badge
                            tone={isAlt ? "amber" : m.status === "completed" ? "emerald" : "cyan"}
                          >
                            {m.status === "active_required"
                              ? "Required (AND)"
                              : m.status === "proposed_alt"
                                ? "Alternative (OR)"
                                : m.status}
                          </Badge>
                          {m.estimated_minutes !== null && (
                            <Badge tone="neutral">{m.estimated_minutes}m</Badge>
                          )}
                          {(m.capacity_min > 1 || m.capacity_max !== null) && (
                            <Badge tone="neutral">
                              {committed.length}/{m.capacity_min}
                              {m.capacity_max !== null ? `–${m.capacity_max}` : "+"} ppl
                            </Badge>
                          )}
                          {m.payload.access_tags.map((t) => (
                            <span
                              key={t}
                              className="rounded bg-syz-surface2 px-1.5 py-0.5 text-[10px] text-syz-muted"
                            >
                              {t}
                            </span>
                          ))}
                        </div>
                        {committedNames.length > 0 && (
                          <p className="mt-1 text-[10px] text-syz-muted">
                            Committed: {committedNames.join(", ")}
                          </p>
                        )}
                      </div>
                      {canEdit && (
                        <div className="flex flex-wrap items-center gap-1">
                          {m.status === "active_required" && (
                            <Button
                              variant={mine === "committed" ? "ghost" : "secondary"}
                              className="px-2 py-1 text-[11px]"
                              disabled={busy || isOffline}
                              onClick={() =>
                                run(() =>
                                  onClaimMethod(
                                    m.id,
                                    mine === "committed" ? "stepped_back" : "committed"
                                  )
                                )
                              }
                            >
                              <Hand className="h-3 w-3" />
                              {mine === "committed" ? "Step back" : "Commit"}
                            </Button>
                          )}
                          {m.status === "proposed_alt" && (
                            <Button
                              variant="secondary"
                              className="px-2 py-1 text-[11px]"
                              disabled={busy || isOffline}
                              onClick={() =>
                                run(() =>
                                  onUpdateMethod(m.id, m.version, { status: "active_required" })
                                )
                              }
                            >
                              Adopt (AND)
                            </Button>
                          )}
                          {m.status === "active_required" && (
                            <Button
                              variant="ghost"
                              className="px-2 py-1 text-[11px]"
                              disabled={busy || isOffline}
                              onClick={() =>
                                run(() => onUpdateMethod(m.id, m.version, { status: "completed" }))
                              }
                            >
                              Complete step
                            </Button>
                          )}
                          {m.status === "completed" && (
                            <Button
                              variant="ghost"
                              className="px-2 py-1 text-[11px]"
                              disabled={busy || isOffline}
                              onClick={() =>
                                run(() =>
                                  onUpdateMethod(m.id, m.version, { status: "active_required" })
                                )
                              }
                            >
                              Reopen
                            </Button>
                          )}
                          <button
                            type="button"
                            disabled={busy || isOffline}
                            aria-label={`Edit step ${m.payload.title}`}
                            onClick={() => startEditMethod(m)}
                            className="inline-flex h-6 w-6 items-center justify-center rounded text-syz-muted hover:bg-syz-surface2 hover:text-syz-text disabled:opacity-50"
                          >
                            <Pencil className="h-3 w-3" />
                          </button>
                          <button
                            type="button"
                            disabled={busy || isOffline}
                            aria-label={`Delete step ${m.payload.title}`}
                            onClick={() => void run(() => onDeleteMethod(m.id))}
                            className="inline-flex h-6 w-6 items-center justify-center rounded text-syz-muted hover:bg-syz-surface2 hover:text-syz-magenta disabled:opacity-50"
                          >
                            <Trash2 className="h-3 w-3" />
                          </button>
                        </div>
                      )}
                    </div>
                  )}

                  {/* USING resources */}
                  <div className="space-y-1.5 pl-2">
                    {links.map((l) => {
                      const r = graph.resourcesById.get(l.resource_id);
                      if (!r) return null;
                      const ResIcon = r.kind === "permission_ref" ? KeyRound : Package;
                      const safeHref = safeExternalUrl(r.payload.external_ref_url);
                      const isEditingR = editingResId === r.id;

                      if (isEditingR) {
                        return (
                          <form
                            key={r.id}
                            onSubmit={(e) => handleSaveResource(e, r)}
                            className="space-y-2 rounded-lg border border-syz-amber/60 bg-syz-surface p-2.5"
                          >
                            <div className="grid grid-cols-2 gap-1.5">
                              <Input
                                value={rTitleDraft}
                                onChange={(e) => setRTitleDraft(e.target.value)}
                                aria-label="Resource name"
                                className="py-1 text-xs"
                                required
                              />
                              <select
                                value={rKindDraft}
                                onChange={(e) => {
                                  const next = e.target.value as ResourceKind;
                                  setRKindDraft(next);
                                  if (next !== "permission_ref") setRUrlDraft("");
                                }}
                                aria-label="Resource kind"
                                className="rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-xs"
                              >
                                <option value="reusable_tool">Reusable tool</option>
                                <option value="consumable">Consumable</option>
                                <option value="artifact">Artifact / doc</option>
                                <option value="space">Space / facility</option>
                                <option value="permission_ref">Access ref (no secrets!)</option>
                                <option value="general">General</option>
                              </select>
                            </div>
                            <div className="grid grid-cols-2 gap-1.5">
                              <Input
                                value={rQtyDraft}
                                onChange={(e) => setRQtyDraft(e.target.value)}
                                aria-label="Quantity label"
                                placeholder="Quantity (optional)"
                                className="py-1 text-xs"
                              />
                              <select
                                value={rStatusDraft}
                                onChange={(e) => setRStatusDraft(e.target.value as ResourceStatus)}
                                aria-label="Resource status"
                                className="rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-xs"
                              >
                                <option value="needed">needed</option>
                                <option value="available">available</option>
                                <option value="in_use">in_use</option>
                                <option value="depleted">depleted</option>
                                <option value="unavailable">unavailable</option>
                              </select>
                            </div>
                            <Input
                              value={rNotesDraft}
                              onChange={(e) => setRNotesDraft(e.target.value)}
                              aria-label="Resource notes"
                              placeholder="Notes (optional)"
                              className="py-1 text-xs"
                            />
                            {rKindDraft === "permission_ref" && (
                              <Input
                                type="url"
                                value={rUrlDraft}
                                onChange={(e) => setRUrlDraft(e.target.value)}
                                aria-label="External vault URL"
                                placeholder="https://... (never paste PIN/password)"
                                className="py-1 text-xs"
                              />
                            )}
                            {editSecretHit && (
                              <p className="text-[11px] text-syz-magenta">
                                Warning: looks like a {editSecretHit}. Store credentials in an
                                external vault instead.
                              </p>
                            )}
                            <div className="flex justify-end gap-1.5">
                              <Button
                                variant="ghost"
                                className="px-2 py-1 text-xs"
                                onClick={() => setEditingResId(null)}
                              >
                                Cancel
                              </Button>
                              <Button type="submit" className="px-2.5 py-1 text-xs" disabled={busy}>
                                Save USING
                              </Button>
                            </div>
                          </form>
                        );
                      }

                      return (
                        <div
                          key={r.id}
                          className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 ${
                            r.status === "available"
                              ? "border-dotted border-syz-amber/70 bg-syz-amber/5"
                              : "border-dashed border-syz-magenta/70 bg-syz-magenta/5"
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <ResIcon className="h-3.5 w-3.5 shrink-0 text-syz-amber" />
                              <span className="truncate font-medium text-syz-text">
                                {r.payload.title}
                              </span>
                              {r.payload.quantity_label && (
                                <span className="text-[10px] text-syz-text">
                                  ×{r.payload.quantity_label}
                                </span>
                              )}
                              <span className="text-[10px] text-syz-muted">
                                ({r.kind}
                                {r.is_shared ? " · shared" : ""})
                              </span>
                              {safeHref && (
                                <a
                                  href={safeHref}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="text-syz-cyan hover:underline"
                                  aria-label={`Open external reference for ${r.payload.title}`}
                                >
                                  <ExternalLink className="h-3 w-3" />
                                </a>
                              )}
                            </div>
                            {r.payload.notes && (
                              <p className="mt-0.5 text-[10px] text-syz-muted">{r.payload.notes}</p>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            {canEdit && (
                              <select
                                value={r.status}
                                disabled={busy || isOffline}
                                aria-label={`Status for ${r.payload.title}`}
                                onChange={(e) =>
                                  void run(() =>
                                    onToggleResourceStatus(
                                      r.id,
                                      r.version,
                                      e.target.value as ResourceStatus
                                    )
                                  )
                                }
                                className="rounded border border-syz-border-strong bg-syz-surface px-1.5 py-0.5 text-[10px] text-syz-text"
                              >
                                <option value="needed">needed</option>
                                <option value="available">available</option>
                                <option value="in_use">in_use</option>
                                <option value="depleted">depleted</option>
                                <option value="unavailable">unavailable</option>
                              </select>
                            )}
                            {canEdit && !r.is_shared && (
                              <button
                                type="button"
                                disabled={busy || isOffline}
                                title={SYZ_GLOSSARY.shareResource}
                                onClick={() =>
                                  setConfirmState({
                                    kind: "share",
                                    resourceId: r.id,
                                    version: r.version,
                                    title: r.payload.title,
                                  })
                                }
                                className="inline-flex items-center gap-0.5 rounded border border-syz-border px-1.5 py-0.5 text-[10px] text-syz-amber hover:border-syz-amber"
                              >
                                <Share2 className="h-2.5 w-2.5" />
                                Share
                              </button>
                            )}
                            {canEdit && !r.produced_by_goal_id && r.status !== "available" && (
                              <button
                                type="button"
                                disabled={busy || isOffline}
                                title={SYZ_GLOSSARY.promoteResource}
                                onClick={() =>
                                  setPromoteTarget({
                                    resourceId: r.id,
                                    title: `Obtain: ${r.payload.title}`,
                                  })
                                }
                                className="rounded border border-syz-cyan/60 px-1.5 py-0.5 text-[10px] text-syz-cyan hover:bg-syz-cyan/15"
                              >
                                Turn into TO
                              </button>
                            )}
                            {r.produced_by_goal_id && (
                              <button
                                type="button"
                                onClick={() => onSelectGoal(r.produced_by_goal_id!)}
                                className="text-[10px] text-syz-cyan underline"
                              >
                                View producer TO
                              </button>
                            )}
                            {canEdit && (
                              <>
                                <button
                                  type="button"
                                  disabled={busy || isOffline}
                                  aria-label={`Edit ${r.payload.title}`}
                                  onClick={() => startEditResource(r)}
                                  className="inline-flex h-5 w-5 items-center justify-center rounded text-syz-muted hover:text-syz-text"
                                >
                                  <Pencil className="h-2.5 w-2.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy || isOffline}
                                  aria-label={`Unlink ${r.payload.title}`}
                                  title="Unlink from this step"
                                  onClick={() => void run(() => onUnlinkResource(m.id, r.id))}
                                  className="inline-flex h-5 w-5 items-center justify-center rounded text-syz-muted hover:text-syz-amber"
                                >
                                  <Unlink className="h-2.5 w-2.5" />
                                </button>
                                <button
                                  type="button"
                                  disabled={busy || isOffline}
                                  aria-label={`Delete ${r.payload.title}`}
                                  title="Move resource to trash"
                                  onClick={() => void run(() => onDeleteResource(r.id))}
                                  className="inline-flex h-5 w-5 items-center justify-center rounded text-syz-muted hover:text-syz-magenta"
                                >
                                  <Trash2 className="h-2.5 w-2.5" />
                                </button>
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                    {canEdit && (
                      <div className="flex flex-wrap items-center gap-2 pt-1 text-[11px]">
                        <button
                          type="button"
                          disabled={busy || isOffline}
                          onClick={() => setResTargetMethod(resTargetMethod === m.id ? null : m.id)}
                          className="text-syz-amber hover:underline"
                        >
                          + Add USING
                        </button>
                        {reusableShared.length > 0 && (
                          <select
                            defaultValue=""
                            disabled={busy || isOffline}
                            onChange={(e) => {
                              if (e.target.value) {
                                void run(() => onLinkExistingResource(m.id, e.target.value));
                                e.target.value = "";
                              }
                            }}
                            className="rounded border border-syz-border-strong bg-syz-surface px-1.5 py-0.5 text-[11px]"
                            aria-label="Reuse shared resource"
                          >
                            <option value="">+ Reuse shared…</option>
                            {reusableShared.map((sr) => (
                              <option key={sr.id} value={sr.id}>
                                {sr.payload.title}
                              </option>
                            ))}
                          </select>
                        )}
                        <span className="ml-auto inline-flex items-center gap-0.5 text-syz-muted">
                          <label className="inline-flex cursor-pointer items-center gap-1">
                            <input
                              type="checkbox"
                              checked={m.no_resource_needed}
                              disabled={busy || isOffline}
                              onChange={(e) =>
                                void run(() =>
                                  onUpdateMethod(m.id, m.version, {
                                    noResourceNeeded: e.target.checked,
                                  })
                                )
                              }
                              className="accent-syz-cyan"
                            />
                            No resource needed
                          </label>
                          <HelpTip
                            content={SYZ_GLOSSARY.noResourceNeeded}
                            label="About No resource needed"
                          />
                        </span>
                      </div>
                    )}
                    {resTargetMethod === m.id && (
                      <form
                        onSubmit={handleAddResource}
                        className="mt-2 space-y-2 rounded-lg border border-syz-amber/50 bg-syz-surface p-2.5"
                      >
                        <div className="grid grid-cols-2 gap-1.5">
                          <Input
                            value={resTitle}
                            onChange={(e) => setResTitle(e.target.value)}
                            aria-label="New USING name"
                            placeholder="USING name (e.g. shovel)"
                            className="py-1 text-xs"
                            required
                          />
                          <select
                            value={resKind}
                            aria-label="New USING kind"
                            onChange={(e) => {
                              const next = e.target.value as ResourceKind;
                              setResKind(next);
                              if (next !== "permission_ref") setResUrl("");
                            }}
                            className="rounded-lg border border-syz-border-strong bg-syz-bg px-2 py-1 text-xs"
                          >
                            <option value="reusable_tool">Reusable tool</option>
                            <option value="consumable">Consumable</option>
                            <option value="artifact">Artifact / doc</option>
                            <option value="space">Space / facility</option>
                            <option value="permission_ref">Access ref (no secrets!)</option>
                            <option value="general">General</option>
                          </select>
                        </div>
                        <div className="grid grid-cols-2 gap-1.5">
                          <Input
                            value={resQty}
                            onChange={(e) => setResQty(e.target.value)}
                            aria-label="Quantity (optional)"
                            placeholder="Quantity (optional)"
                            className="py-1 text-xs"
                          />
                          <Input
                            value={resNotes}
                            onChange={(e) => setResNotes(e.target.value)}
                            aria-label="Notes (optional)"
                            placeholder="Notes (optional)"
                            className="py-1 text-xs"
                          />
                        </div>
                        {resKind === "permission_ref" && (
                          <Input
                            type="url"
                            value={resUrl}
                            onChange={(e) => setResUrl(e.target.value)}
                            aria-label="External vault URL"
                            placeholder="https://... (optional, never paste PIN/password)"
                            className="py-1 text-xs"
                          />
                        )}
                        {secretHit && (
                          <p className="text-[11px] text-syz-magenta">
                            Warning: looks like a {secretHit}. Store credentials in an external
                            vault and reference it here instead.
                          </p>
                        )}
                        <div className="flex justify-end gap-1.5">
                          <Button
                            type="button"
                            variant="ghost"
                            className="px-2 py-1 text-xs"
                            onClick={() => setResTargetMethod(null)}
                          >
                            Cancel
                          </Button>
                          <Button type="submit" className="px-2.5 py-1 text-xs" disabled={busy}>
                            Save USING
                          </Button>
                        </div>
                      </form>
                    )}
                  </div>
                </div>
              );
            })}

            {canEdit && (
              <form
                onSubmit={handleAddMethod}
                className="space-y-2 rounded-xl border border-dashed border-syz-border bg-syz-bg/60 p-3 text-xs"
              >
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    value={methodTitle}
                    onChange={(e) => setMethodTitle(e.target.value)}
                    disabled={isOffline}
                    aria-label="New BY method title"
                    placeholder="Add BY method..."
                    className="min-w-0 flex-1 py-1.5 text-xs"
                    required
                  />
                  <select
                    value={methodStatus}
                    onChange={(e) => setMethodStatus(e.target.value as MethodStatus)}
                    aria-label="New BY method type"
                    className="shrink-0 rounded-lg border border-syz-border-strong bg-syz-surface px-2 py-1.5 text-xs"
                  >
                    <option value="active_required">Required (AND)</option>
                    <option value="proposed_alt">Alternative (OR)</option>
                  </select>
                  <Input
                    type="number"
                    min={1}
                    value={methodMins}
                    onChange={(e) => setMethodMins(e.target.value)}
                    aria-label="Estimated minutes"
                    placeholder="min"
                    className="w-full shrink-0 py-1.5 text-xs sm:w-20"
                  />
                </div>
                <div className="flex flex-wrap items-center gap-1">
                  {ACCESS_TAG_PRESETS.map((tag) => {
                    const on = selectedTags.includes(tag);
                    return (
                      <button
                        key={tag}
                        type="button"
                        onClick={() =>
                          setSelectedTags(
                            on ? selectedTags.filter((t) => t !== tag) : [...selectedTags, tag]
                          )
                        }
                        className={`rounded-full border px-2 py-0.5 text-[10px] ${
                          on
                            ? "border-syz-cyan bg-syz-cyan/15 text-syz-cyanInk"
                            : "border-syz-border text-syz-muted"
                        }`}
                      >
                        {tag}
                      </button>
                    );
                  })}
                  <span className="ml-auto inline-flex items-center gap-0.5 text-[11px] text-syz-muted">
                    <label className="inline-flex cursor-pointer items-center gap-1">
                      <input
                        type="checkbox"
                        checked={noRes}
                        onChange={(e) => setNoRes(e.target.checked)}
                        className="accent-syz-cyan"
                      />
                      No resource needed
                    </label>
                    <HelpTip
                      content={SYZ_GLOSSARY.noResourceNeeded}
                      label="About No resource needed"
                    />
                  </span>
                </div>
                <Button
                  type="submit"
                  variant="secondary"
                  className="px-3 py-1.5 text-xs"
                  disabled={busy || isOffline}
                >
                  <Plus className="h-3.5 w-3.5" />
                  Add BY
                </Button>
              </form>
            )}
          </div>

          {canEdit && (
            <div className="flex flex-wrap justify-end gap-2 border-t border-syz-border pt-3">
              <Button
                variant="ghost"
                className="px-2.5 py-1 text-xs text-syz-muted"
                disabled={busy || isOffline}
                onClick={() => run(onSoftDeleteGoal)}
              >
                <Trash2 className="h-3.5 w-3.5" />
                Delete (undoable)
              </Button>
              {canShred && (
                <div className="inline-flex items-center gap-0.5">
                  <Button
                    variant="ghost"
                    className="px-2.5 py-1 text-xs text-syz-magenta"
                    disabled={busy || isOffline}
                    onClick={() => setConfirmState({ kind: "shred_goal" })}
                  >
                    <Flame className="h-3.5 w-3.5" />
                    Shred now
                  </Button>
                  <HelpTip content={SYZ_GLOSSARY.shredGoal} label="About Delete vs Shred now" />
                </div>
              )}
            </div>
          )}
        </Card>

        {/* RIGHT: DOWNSTREAM */}
        <div className="space-y-3 lg:col-span-3">
          <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-syz-muted">
            <span>Downstream ({downstreamGoalIds.length})</span>
            <HelpTip content={SYZ_GLOSSARY.downstream} label="About downstream dependencies" />
          </h2>
          {downstreamGoalIds.map((did) => {
            const dg = graph.goalsById.get(did);
            if (!dg) return null;
            const drl = readinessLabel(dg.derived_readiness);
            const edgeId = explicitDownstreamEdgeByGoal.get(did);
            return (
              <div
                key={did}
                className="flex items-center justify-between gap-1 rounded-xl border border-syz-border bg-syz-surface p-2 text-xs hover:border-syz-cyan"
              >
                <button
                  type="button"
                  onClick={() => onSelectGoal(did)}
                  className="flex min-w-0 flex-1 items-center gap-2 p-1 text-left"
                >
                  <ArrowRight className="h-3.5 w-3.5 shrink-0 text-syz-cyan" />
                  <div className="min-w-0">
                    <p className="truncate font-medium text-syz-text">{dg.payload.title}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      <Badge tone={drl.tone}>{drl.text}</Badge>
                      {!edgeId && <span className="text-[10px] text-syz-muted">via USING</span>}
                    </div>
                  </div>
                </button>
                {canEdit && edgeId && (
                  <button
                    type="button"
                    disabled={busy || isOffline}
                    aria-label={`Remove downstream link to ${dg.payload.title}`}
                    onClick={() => void run(() => onDeleteEdge(edgeId))}
                    className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-syz-muted hover:bg-syz-surface2 hover:text-syz-magenta disabled:opacity-50"
                  >
                    <X className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}
          {downstreamGoalIds.length === 0 && (
            <p className="rounded-xl border border-dashed border-syz-border p-3 text-xs text-syz-muted">
              No downstream goals yet — this is a top-level outcome.
            </p>
          )}
        </div>
      </div>

      {/* Turn into TO editable title modal */}
      <ModalDialog
        open={promoteTarget !== null}
        onOpenChange={(next) => {
          if (!next) setPromoteTarget(null);
        }}
        title="Turn USING resource into an upstream TO goal"
        description="Creates a linked Exploring goal that produces this missing input."
        className="max-w-md"
        footer={
          <>
            <Button
              variant="secondary"
              className="px-3 py-1.5 text-xs"
              disabled={busy}
              onClick={() => setPromoteTarget(null)}
            >
              Cancel
            </Button>
            <Button
              className="px-3 py-1.5 text-xs"
              disabled={busy || !promoteTarget?.title.trim()}
              onClick={() => {
                if (!promoteTarget) return;
                void run(async () => {
                  await onPromoteResource(promoteTarget.resourceId, promoteTarget.title.trim());
                  setPromoteTarget(null);
                });
              }}
            >
              Create TO goal
            </Button>
          </>
        }
      >
        <Input
          value={promoteTarget?.title ?? ""}
          onChange={(e) =>
            setPromoteTarget((prev) => (prev ? { ...prev, title: e.target.value } : null))
          }
          aria-label="New upstream TO goal title"
          placeholder="Upstream TO goal title"
        />
      </ModalDialog>

      <ConfirmDialog
        open={confirmState !== null}
        onOpenChange={(next) => {
          if (!next) setConfirmState(null);
        }}
        title={confirmState?.kind === "shred_goal" ? "Permanently shred goal?" : "Share resource with space?"}
        description={
          confirmState?.kind === "shred_goal"
            ? `Permanently shred "${goal.payload.title}" and its unshared local resources? This cannot be undone.`
            : confirmState
              ? `Share "${confirmState.title}" with the entire space? Its title and notes will be re-encrypted under the Space Key.`
              : ""
        }
        confirmLabel={confirmState?.kind === "shred_goal" ? "Shred permanently" : "Share with space"}
        variant={confirmState?.kind === "shred_goal" ? "danger" : "primary"}
        busy={busy}
        onConfirm={() => {
          if (!confirmState) return;
          if (confirmState.kind === "shred_goal") {
            return run(async () => {
              await onShredGoal();
              setConfirmState(null);
            });
          }
          return run(async () => {
            await onShareResource(confirmState.resourceId, confirmState.version);
            setConfirmState(null);
          });
        }}
      />
    </div>
  );
}
