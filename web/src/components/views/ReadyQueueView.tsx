import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ClipboardPaste,
  Clock,
  Copy,
  Hand,
  Plus,
  Search,
} from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import type { ContributionStatus, ResourceStatus, UrgencyLevel } from "../../api/types.ts";
import {
  computeBusFactorMembers,
  getNorthStarBreadcrumb,
  isStaleCommitment,
  readinessLabel,
  statusDisplayLabel,
  type DecryptedGraph,
} from "../../domain/graph-state.ts";
import { formatPlainTextBriefing, type BriefingItem } from "../../lib/briefing.ts";
import { copyToClipboard } from "../../lib/clipboard.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { SyzSearchIndex } from "../../lib/search-index.ts";
import { Badge, Button, Card, HelpTip, InfoTip, Input } from "../ui/Primitives.tsx";

type QueueFilter = "ready" | "needs_scoping" | "blocked" | "all";
type GoalSort = "updated" | "impact" | "urgency" | "title";

const URGENCY_RANK: Record<UrgencyLevel, number> = {
  urgent: 0,
  time_sensitive: 1,
  normal: 2,
};

export function ReadyQueueView({
  spaceId,
  spaceName,
  myMembershipId,
  canEdit,
  isOffline,
  graph,
  aliases,
  onQuickCreateGoal,
  onOpenPasteModal,
  onSelectGoal,
  onClaimMethod,
  onCompleteMethod,
  onUpdateResourceStatus,
}: {
  spaceId: string;
  spaceName: string;
  myMembershipId: string;
  canEdit: boolean;
  isOffline: boolean;
  graph: DecryptedGraph;
  aliases: Readonly<Record<string, string>>;
  onQuickCreateGoal: (title: string) => Promise<void>;
  onOpenPasteModal: () => void;
  onSelectGoal: (goalId: string) => void;
  onClaimMethod: (
    methodId: string,
    status: ContributionStatus
  ) => Promise<{ resource_id: string; is_shared: boolean; status: ResourceStatus; version: number }[]>;
  onCompleteMethod: (methodId: string, version: number) => Promise<void>;
  onUpdateResourceStatus: (resourceId: string, version: number, status: ResourceStatus) => Promise<void>;
}) {
  const [quickTitle, setQuickTitle] = useState("");
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState<QueueFilter>("ready");
  const [maxMinutes, setMaxMinutes] = useState<number>(0);
  const [gapsOnly, setGapsOnly] = useState(false);
  const [hideCompletedGoals, setHideCompletedGoals] = useState(false);
  const [urgencyFilter, setUrgencyFilter] = useState<"all" | UrgencyLevel>("all");
  const [goalSort, setGoalSort] = useState<GoalSort>("updated");
  const [query, setQuery] = useState("");
  const [copiedBriefing, setCopiedBriefing] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingMethodIds, setPendingMethodIds] = useState<Set<string>>(new Set());
  const [pendingResIds, setPendingResIds] = useState<Set<string>>(new Set());
  const [consumablePrompt, setConsumablePrompt] = useState<
    { resource_id: string; is_shared: boolean; version: number; title: string }[]
  >([]);

  const methodsById = useMemo(
    () => new Map(graph.methods.map((m) => [m.id, m])),
    [graph.methods]
  );

  const contribsByMethod = useMemo(() => {
    const map = new Map<string, DecryptedGraph["contributions"]>();
    for (const c of graph.contributions) {
      const list = map.get(c.method_id);
      if (list) list.push(c);
      else map.set(c.method_id, [c]);
    }
    return map;
  }, [graph.contributions]);

  const goalIdsByResource = useMemo(() => {
    const map = new Map<string, Set<string>>();
    const add = (resId: string, goalId: string) => {
      let s = map.get(resId);
      if (!s) {
        s = new Set();
        map.set(resId, s);
      }
      s.add(goalId);
    };
    for (const r of graph.resources) {
      if (r.scope_goal_id) add(r.id, r.scope_goal_id);
      if (r.produced_by_goal_id) add(r.id, r.produced_by_goal_id);
    }
    for (const l of graph.links) {
      const m = methodsById.get(l.method_id);
      if (m) add(l.resource_id, m.goal_id);
    }
    return map;
  }, [graph.resources, graph.links, methodsById]);

  const searchIndex = useMemo(() => {
    const idx = new SyzSearchIndex();
    idx.replaceAll([
      ...graph.goals.map((g) => ({
        id: g.id,
        entityType: "goal" as const,
        title: g.payload.title,
        body: `${g.payload.description} ${g.payload.intent_context}`,
        tags: g.urgency,
        status: g.status,
      })),
      ...graph.methods.map((m) => ({
        id: m.id,
        entityType: "method" as const,
        title: m.payload.title,
        body: m.payload.description,
        tags: [...m.payload.access_tags, ...m.payload.skill_tags].join(" "),
        status: m.status,
      })),
      ...graph.resources.map((r) => ({
        id: r.id,
        entityType: "resource" as const,
        title: r.payload.title,
        body: `${r.payload.quantity_label} ${r.payload.notes}`,
        tags: r.kind,
        status: r.status,
      })),
    ]);
    return idx;
  }, [graph]);

  const similarGoals = useMemo(
    () => searchIndex.findSimilarGoals(quickTitle),
    [searchIndex, quickTitle]
  );

  const busFactorMembers = useMemo(() => computeBusFactorMembers(graph), [graph]);

  const matchingGoalIds = useMemo(() => {
    if (!query.trim()) return null;
    const hits = searchIndex.search(query, 100);
    const ids = new Set<string>();
    for (const h of hits) {
      if (h.entityType === "goal") ids.add(h.id);
      else if (h.entityType === "method") {
        const m = methodsById.get(h.id);
        if (m) ids.add(m.goal_id);
      } else if (h.entityType === "resource") {
        const gSet = goalIdsByResource.get(h.id);
        if (gSet) for (const gid of gSet) ids.add(gid);
      }
    }
    return ids;
  }, [query, searchIndex, methodsById, goalIdsByResource]);

  const allReadySteps = useMemo(() => {
    return graph.methods
      .filter((m) => m.status === "active_required")
      .map((m) => {
        const goal = graph.goalsById.get(m.goal_id);
        if (!goal || goal.status !== "active" || goal.derived_readiness !== "ready") return null;
        const contribs = contribsByMethod.get(m.id) ?? [];
        const committed = contribs.filter((c) => c.status === "committed");
        const completed = contribs.filter((c) => c.status === "completed");
        const mine = contribs.find((c) => c.membership_id === myMembershipId)?.status;
        const isGap = committed.length < m.capacity_min && completed.length === 0;
        const isOverlap = m.capacity_max !== null && committed.length > m.capacity_max;
        const isBusFactor =
          committed.length === 1 && busFactorMembers.has(committed[0]!.membership_id);
        const hasStale = committed.some((c) => isStaleCommitment(c.last_seen_day));
        return {
          method: m,
          goal,
          committed,
          completed,
          mine,
          isGap,
          isOverlap,
          isBusFactor,
          hasStale,
        };
      })
      .filter((x): x is NonNullable<typeof x> => x !== null);
  }, [graph.methods, graph.goalsById, contribsByMethod, myMembershipId, busFactorMembers]);

  const { readySteps, hiddenUnestimatedCount } = useMemo(() => {
    let hiddenUnest = 0;
    const filtered = allReadySteps.filter((x) => {
      if (gapsOnly && !x.isGap) return false;
      if (matchingGoalIds && !matchingGoalIds.has(x.goal.id)) return false;
      if (maxMinutes > 0) {
        if (x.method.estimated_minutes === null) {
          hiddenUnest++;
          return false;
        }
        if (x.method.estimated_minutes > maxMinutes) return false;
      }
      return true;
    });
    return { readySteps: filtered, hiddenUnestimatedCount: hiddenUnest };
  }, [allReadySteps, maxMinutes, gapsOnly, matchingGoalIds]);

  const filteredGoals = useMemo(() => {
    const list = graph.goals.filter((g) => {
      if (matchingGoalIds && !matchingGoalIds.has(g.id)) return false;
      if (filter === "needs_scoping") return g.status === "draft";
      if (filter === "blocked")
        return (
          g.derived_readiness === "blocked_upstream" ||
          g.derived_readiness === "objection_held" ||
          g.derived_readiness === "needs_inputs"
        );
      if (hideCompletedGoals && (g.status === "completed" || g.derived_readiness === "done")) {
        return false;
      }
      if (urgencyFilter !== "all" && g.urgency !== urgencyFilter) return false;
      return true;
    });
    return [...list].sort((a, b) => {
      if (goalSort === "impact") return b.downstream_impact - a.downstream_impact;
      if (goalSort === "urgency") return URGENCY_RANK[a.urgency] - URGENCY_RANK[b.urgency];
      if (goalSort === "title") return a.payload.title.localeCompare(b.payload.title);
      return Date.parse(b.updated_at) - Date.parse(a.updated_at);
    });
  }, [graph.goals, filter, matchingGoalIds, hideCompletedGoals, urgencyFilter, goalSort]);

  function setMethodPending(methodId: string, on: boolean) {
    setPendingMethodIds((prev) => {
      const next = new Set(prev);
      if (on) next.add(methodId);
      else next.delete(methodId);
      return next;
    });
  }

  async function handleQuickCreate(e: FormEvent) {
    e.preventDefault();
    const t = quickTitle.trim();
    if (!t || isOffline) return;
    setActionError(null);
    setCreating(true);
    try {
      await onQuickCreateGoal(t);
      setQuickTitle("");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to create goal");
    } finally {
      setCreating(false);
    }
  }

  async function handleClaim(methodId: string, status: ContributionStatus) {
    setActionError(null);
    setMethodPending(methodId, true);
    try {
      const consumed = await onClaimMethod(methodId, status);
      if (consumed.length > 0) {
        setConsumablePrompt(
          consumed.map((c) => ({
            resource_id: c.resource_id,
            is_shared: c.is_shared,
            version: c.version,
            title: graph.resourcesById.get(c.resource_id)?.payload.title ?? "Consumable",
          }))
        );
      }
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to update commitment");
    } finally {
      setMethodPending(methodId, false);
    }
  }

  async function handleComplete(methodId: string, version: number) {
    setActionError(null);
    setMethodPending(methodId, true);
    try {
      await onCompleteMethod(methodId, version);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to complete step");
    } finally {
      setMethodPending(methodId, false);
    }
  }

  async function handleMarkDepleted(c: { resource_id: string; version: number }) {
    setActionError(null);
    setPendingResIds((prev) => new Set(prev).add(c.resource_id));
    try {
      await onUpdateResourceStatus(c.resource_id, c.version, "depleted");
      setConsumablePrompt((prev) => prev.filter((x) => x.resource_id !== c.resource_id));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to mark consumable depleted");
    } finally {
      setPendingResIds((prev) => {
        const next = new Set(prev);
        next.delete(c.resource_id);
        return next;
      });
    }
  }

  async function handleCopyBriefing() {
    setActionError(null);
    // Always build from UNFILTERED ready steps so active queue filters cannot silently omit work.
    const items: BriefingItem[] = allReadySteps.map((s) => ({
      goalId: s.goal.id,
      methodTitle: s.method.payload.title,
      goalTitle: s.goal.payload.title,
      breadcrumb: getNorthStarBreadcrumb(graph, s.goal.id),
      estimatedMinutes: s.method.estimated_minutes,
      accessTags: s.method.payload.access_tags,
      visibility: s.goal.visibility,
      isGap: s.isGap,
      readiness: "ready",
    }));
    for (const g of graph.goals) {
      if (
        g.derived_readiness === "blocked_upstream" ||
        g.derived_readiness === "objection_held" ||
        g.derived_readiness === "needs_inputs"
      ) {
        items.push({
          goalId: g.id,
          methodTitle: "",
          goalTitle: g.payload.title,
          breadcrumb: [],
          estimatedMinutes: null,
          accessTags: [],
          visibility: g.visibility,
          isGap: false,
          readiness: g.derived_readiness,
        });
      }
    }
    const text = formatPlainTextBriefing({
      spaceName,
      originUrl: window.location.origin,
      spaceId,
      items,
      includeRestricted: false,
    });
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopiedBriefing(true);
      window.setTimeout(() => setCopiedBriefing(false), 2500);
    } else {
      setActionError("Clipboard access was blocked by the browser.");
    }
  }

  const draftCount = graph.goals.filter((g) => g.status === "draft").length;
  const blockedCount = graph.goals.filter(
    (g) =>
      g.derived_readiness === "blocked_upstream" ||
      g.derived_readiness === "objection_held" ||
      g.derived_readiness === "needs_inputs"
  ).length;

  return (
    <div className="space-y-5">
      {actionError && (
        <div
          role="alert"
          className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2 text-xs text-syz-magentaInk"
        >
          {actionError}
        </div>
      )}
      {canEdit && (
        <Card className="space-y-2.5 p-4">
          <form onSubmit={handleQuickCreate} className="flex flex-col gap-2 sm:flex-row">
            <div className="relative flex-1">
              <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-xs font-semibold text-syz-cyan">
                TO:
              </span>
              <Input
                value={quickTitle}
                onChange={(e) => setQuickTitle(e.target.value)}
                disabled={isOffline}
                aria-label="New TO goal title"
                placeholder="What are we working to achieve? (starts in Exploring)"
                className="pl-11"
              />
            </div>
            <Button type="submit" disabled={creating || !quickTitle.trim() || isOffline}>
              <Plus className="h-4 w-4" />
              Add TO
            </Button>
            <div className="flex items-center gap-1">
              <Button
                type="button"
                variant="secondary"
                disabled={isOffline}
                onClick={onOpenPasteModal}
              >
                <ClipboardPaste className="h-4 w-4" />
                Paste notes
              </Button>
              <HelpTip content={SYZ_GLOSSARY.pasteNotes} label="About Paste notes" />
            </div>
          </form>
          {similarGoals.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-syz-amberInk">
              <span>Similar goal already exists:</span>
              {similarGoals.map((hit) => (
                <button
                  key={hit.id}
                  type="button"
                  onClick={() => onSelectGoal(hit.id)}
                  className="rounded-full border border-syz-amber/50 bg-syz-amber/10 px-2.5 py-0.5 hover:bg-syz-amber/20"
                >
                  {hit.title}
                </button>
              ))}
            </div>
          )}
        </Card>
      )}

      {consumablePrompt.length > 0 && (
        <Card className="space-y-2 border-syz-amber/60 bg-syz-amber/10 p-3 text-xs text-syz-amberInk">
          <p className="font-semibold">Consumable check — still available or depleted?</p>
          {consumablePrompt.map((c) => {
            const isBusy = pendingResIds.has(c.resource_id);
            return (
              <div key={c.resource_id} className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  {c.title} {c.is_shared ? "(shared)" : "(local)"}
                </span>
                <div className="flex gap-1.5">
                  <Button
                    variant={c.is_shared ? "secondary" : "primary"}
                    className="px-2.5 py-1 text-xs"
                    disabled={isBusy || isOffline}
                    onClick={() => void handleMarkDepleted(c)}
                  >
                    {isBusy ? "Saving…" : "Mark depleted"}
                  </Button>
                  <Button
                    variant={c.is_shared ? "primary" : "secondary"}
                    className="px-2.5 py-1 text-xs"
                    disabled={isBusy}
                    onClick={() =>
                      setConsumablePrompt((prev) =>
                        prev.filter((x) => x.resource_id !== c.resource_id)
                      )
                    }
                  >
                    Still available
                  </Button>
                </div>
              </div>
            );
          })}
        </Card>
      )}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          role="tablist"
          aria-label="Queue filter"
          className="flex flex-wrap items-center gap-1.5 text-xs"
        >
          {(
            [
              { id: "ready", label: `Ready steps (${readySteps.length})` },
              { id: "needs_scoping", label: `Needs scoping (${draftCount})` },
              { id: "blocked", label: `Blocked (${blockedCount})` },
              { id: "all", label: `All goals (${graph.goals.length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={filter === tab.id}
              onClick={() => setFilter(tab.id)}
              className={`rounded-full border px-3 py-1 font-medium transition ${
                filter === tab.id
                  ? "border-syz-cyan bg-syz-cyan/15 text-syz-cyanInk"
                  : "border-syz-border bg-syz-surface text-syz-muted hover:text-syz-text"
              }`}
            >
              {tab.label}
            </button>
          ))}
          <HelpTip
            content={SYZ_GLOSSARY.queueFilters}
            label="About queue filters"
            className="ml-0.5"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-syz-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              aria-label="Search goals, methods, and resources locally"
              placeholder="Search locally..."
              className="w-40 py-1.5 pl-8 text-xs sm:w-48"
            />
          </div>
          {filter === "ready" && (
            <>
              <select
                value={maxMinutes}
                onChange={(e) => setMaxMinutes(Number(e.target.value))}
                className="rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs"
                aria-label="Max effort"
              >
                <option value={0}>Any time</option>
                <option value={15}>≤ 15 min</option>
                <option value={30}>≤ 30 min</option>
                <option value={60}>≤ 60 min</option>
              </select>
              <span className="inline-flex items-center gap-1 text-xs text-syz-muted">
                <label className="inline-flex cursor-pointer items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={gapsOnly}
                    onChange={(e) => setGapsOnly(e.target.checked)}
                    className="accent-syz-cyan"
                  />
                  Gaps only
                </label>
                <HelpTip content={SYZ_GLOSSARY.gapsOnly} label="About Gaps only" />
              </span>
            </>
          )}
          {filter === "all" && (
            <>
              <select
                value={urgencyFilter}
                onChange={(e) => setUrgencyFilter(e.target.value as "all" | UrgencyLevel)}
                className="rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs"
                aria-label="Filter by urgency"
              >
                <option value="all">All urgency</option>
                <option value="urgent">Urgent</option>
                <option value="time_sensitive">Time-sensitive</option>
                <option value="normal">Normal</option>
              </select>
              <select
                value={goalSort}
                onChange={(e) => setGoalSort(e.target.value as GoalSort)}
                className="rounded-lg border border-syz-border-strong bg-syz-surface px-2.5 py-1.5 text-xs"
                aria-label="Sort goals"
              >
                <option value="updated">Sort: Recent</option>
                <option value="impact">Sort: Downstream impact</option>
                <option value="urgency">Sort: Urgency</option>
                <option value="title">Sort: A–Z</option>
              </select>
              <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-syz-muted">
                <input
                  type="checkbox"
                  checked={hideCompletedGoals}
                  onChange={(e) => setHideCompletedGoals(e.target.checked)}
                  className="accent-syz-cyan"
                />
                Hide completed
              </label>
            </>
          )}
          <div className="inline-flex items-center gap-1">
            <Button
              variant="secondary"
              className="px-3 py-1.5 text-xs"
              onClick={handleCopyBriefing}
            >
              {copiedBriefing ? (
                <Check className="h-3.5 w-3.5 text-syz-emerald" />
              ) : (
                <Copy className="h-3.5 w-3.5" />
              )}
              {copiedBriefing ? "Copied briefing" : "Copy briefing"}
            </Button>
            <HelpTip content={SYZ_GLOSSARY.copyBriefing} label="About Copy briefing" />
          </div>
        </div>
      </div>

      {filter === "ready" && hiddenUnestimatedCount > 0 && (
        <p className="text-[11px] text-syz-muted">
          {hiddenUnestimatedCount} unestimated step(s) hidden by the ≤ {maxMinutes} min filter.
        </p>
      )}

      {filter === "ready" ? (
        <div className="space-y-3">
          {readySteps.map(
            ({
              method,
              goal,
              committed,
              completed,
              mine,
              isGap,
              isOverlap,
              isBusFactor,
              hasStale,
            }) => {
              const trail = getNorthStarBreadcrumb(graph, goal.id);
              const isBusy = pendingMethodIds.has(method.id);
              const committedNames = committed.map(
                (c) => aliases[c.membership_id] ?? `Member ${c.membership_id.slice(0, 8)}`
              );
              const completedNames = completed.map(
                (c) => aliases[c.membership_id] ?? `Member ${c.membership_id.slice(0, 8)}`
              );

              return (
                <Card key={method.id} className="space-y-2.5 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <button
                      type="button"
                      onClick={() => onSelectGoal(goal.id)}
                      className="text-left text-[11px] text-syz-cyan hover:underline"
                    >
                      {trail.join(" → ")}
                    </button>
                    <div className="flex flex-wrap gap-1">
                      {goal.urgency === "urgent" && <Badge tone="magenta">Urgent</Badge>}
                      {goal.urgency === "time_sensitive" && (
                        <Badge tone="amber">Time-sensitive</Badge>
                      )}
                      {isGap && (
                        <Badge tone="amber">
                          Gap ({committed.length}/{method.capacity_min})
                        </Badge>
                      )}
                      {isOverlap && (
                        <Badge tone="magenta">
                          Overlap ({committed.length}/{method.capacity_max})
                        </Badge>
                      )}
                      {mine === "completed" && <Badge tone="emerald">Completed by you</Badge>}
                      {isBusFactor && <Badge tone="amber">Bus-factor = 1</Badge>}
                      {hasStale && <Badge tone="neutral">May need check-in</Badge>}
                      {method.estimated_minutes !== null && (
                        <Badge tone="neutral">
                          <Clock className="h-3 w-3" />
                          {method.estimated_minutes}m
                        </Badge>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                    <div>
                      <p className="text-sm font-semibold text-syz-text">
                        <span className="mr-1.5 text-xs font-normal text-syz-muted">BY</span>
                        {method.payload.title}
                      </p>
                      {(committedNames.length > 0 || completedNames.length > 0) && (
                        <p className="mt-1 text-[11px] text-syz-muted">
                          {committedNames.length > 0 && `Committed: ${committedNames.join(", ")}`}
                          {committedNames.length > 0 && completedNames.length > 0 && " · "}
                          {completedNames.length > 0 && `Done: ${completedNames.join(", ")}`}
                        </p>
                      )}
                      {method.payload.access_tags.length > 0 && (
                        <div className="mt-1.5 flex flex-wrap gap-1">
                          {method.payload.access_tags.map((tag) => (
                            <span
                              key={tag}
                              className="rounded bg-syz-surface2 px-2 py-0.5 text-[10px] text-syz-muted"
                            >
                              {tag}
                            </span>
                          ))}
                        </div>
                      )}
                    </div>
                    {canEdit && (
                      <div className="flex shrink-0 flex-wrap gap-1.5">
                        {mine === "committed" ? (
                          <>
                            <Button
                              variant="secondary"
                              className="px-3 py-1.5 text-xs"
                              disabled={isOffline || isBusy}
                              onClick={() => handleClaim(method.id, "completed")}
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" />
                              My part done
                            </Button>
                            <Button
                              className="px-3 py-1.5 text-xs"
                              disabled={isOffline || isBusy}
                              onClick={() => handleComplete(method.id, method.version)}
                            >
                              Complete step
                            </Button>
                            <Button
                              variant="ghost"
                              className="px-2.5 py-1.5 text-xs"
                              disabled={isOffline || isBusy}
                              onClick={() => handleClaim(method.id, "stepped_back")}
                            >
                              Step back
                            </Button>
                          </>
                        ) : mine === "completed" ? (
                          <>
                            <Button
                              className="px-3 py-1.5 text-xs"
                              disabled={isOffline || isBusy}
                              onClick={() => handleComplete(method.id, method.version)}
                            >
                              Complete step
                            </Button>
                            <Button
                              variant="secondary"
                              className="px-2.5 py-1.5 text-xs"
                              disabled={isOffline || isBusy}
                              onClick={() => handleClaim(method.id, "committed")}
                            >
                              Re-commit
                            </Button>
                          </>
                        ) : (
                          <Button
                            className="px-3 py-1.5 text-xs"
                            disabled={isOffline || isBusy}
                            onClick={() => handleClaim(method.id, "committed")}
                          >
                            <Hand className="h-3.5 w-3.5" />
                            {isBusy ? "Saving…" : "Commit"}
                          </Button>
                        )}
                      </div>
                    )}
                  </div>
                </Card>
              );
            }
          )}
          {readySteps.length === 0 && (
            <Card className="py-12 text-center text-xs text-syz-muted">
              {graph.goals.length === 0 ? (
                <span>
                  Empty workspace. Add a{" "}
                  <InfoTip content={SYZ_GLOSSARY.TO}>
                    <span tabIndex={0} className="cursor-help underline decoration-dotted">
                      TO
                    </span>
                  </InfoTip>{" "}
                  goal above (or paste chat notes) to get started.
                </span>
              ) : (
                <span>
                  No unblocked <strong>Executing</strong> steps match your filters. Check{" "}
                  <button
                    type="button"
                    className="text-syz-cyan underline"
                    onClick={() => setFilter("needs_scoping")}
                  >
                    Needs scoping
                  </button>{" "}
                  or{" "}
                  <button
                    type="button"
                    className="text-syz-cyan underline"
                    onClick={() => setFilter("all")}
                  >
                    All goals
                  </button>
                  .
                </span>
              )}
            </Card>
          )}
        </div>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          {filteredGoals.map((g) => {
            const rl = readinessLabel(g.derived_readiness);
            return (
              <button
                key={g.id}
                type="button"
                onClick={() => onSelectGoal(g.id)}
                className="rounded-xl border border-syz-border bg-syz-surface p-4 text-left transition hover:border-syz-cyan"
              >
                <div className="flex items-start justify-between gap-2">
                  <p className="text-sm font-semibold text-syz-text">{g.payload.title}</p>
                  <Badge tone={rl.tone}>{rl.text}</Badge>
                </div>
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-syz-muted">
                  <Badge tone="neutral">{statusDisplayLabel(g.status)}</Badge>
                  {g.urgency === "urgent" && <Badge tone="magenta">Urgent</Badge>}
                  {g.urgency === "time_sensitive" && <Badge tone="amber">Time-sensitive</Badge>}
                  {g.status === "draft" && g.downstream_impact > 0 && (
                    <Badge tone="amber">Blocks {g.downstream_impact} downstream</Badge>
                  )}
                  {g.has_recorded_dissent && (
                    <Badge tone="magenta">
                      <AlertTriangle className="h-3 w-3" />
                      Recorded dissent
                    </Badge>
                  )}
                </div>
              </button>
            );
          })}
          {filteredGoals.length === 0 && (
            <Card className="sm:col-span-2 py-10 text-center text-xs text-syz-muted">
              No goals in this view.
            </Card>
          )}
        </div>
      )}
    </div>
  );
}
