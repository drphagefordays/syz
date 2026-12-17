import {
  AlertOctagon,
  ArrowRight,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Flame,
  KeyRound,
  Lock,
  MessageSquareWarning,
  Package,
  PauseCircle,
  PlayCircle,
  Plus,
  Share2,
  Trash2,
} from "lucide-react";
import { useState, type FormEvent } from "react";
import type {
  GoalStatus,
  MethodStatus,
  ResourceKind,
  ResourceStatus,
  UrgencyLevel,
} from "../../api/types.ts";
import {
  readinessLabel,
  statusDisplayLabel,
  type DecryptedGoal,
  type DecryptedGraph,
} from "../../domain/graph-state.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import { detectPossibleSecret } from "../../lib/secret-guard.ts";
import { Badge, Button, Card, HelpTip, Input } from "../ui/Primitives.tsx";

const ACCESS_TAG_PRESETS = ["remote / async", "in-person", "needs car", "low energy", "physical lifting"];

export function NodeFocusView({
  goal,
  graph,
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
  onAddMethod,
  onUpdateMethod,
  onAddResource,
  onLinkExistingResource,
  onShareResource,
  onToggleResourceStatus,
  onPromoteResource,
  onAddUpstreamEdge,
  onSoftDeleteGoal,
  onShredGoal,
}: {
  goal: DecryptedGoal;
  graph: DecryptedGraph;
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
    patch: { status?: MethodStatus; noResourceNeeded?: boolean }
  ) => Promise<void>;
  onAddResource: (
    methodId: string,
    input: { title: string; kind: ResourceKind; externalRefUrl?: string }
  ) => Promise<void>;
  onLinkExistingResource: (methodId: string, resourceId: string) => Promise<void>;
  onShareResource: (resourceId: string, version: number) => Promise<void>;
  onToggleResourceStatus: (resourceId: string, version: number, next: ResourceStatus) => Promise<void>;
  onPromoteResource: (resourceId: string, goalTitle: string) => Promise<void>;
  onAddUpstreamEdge: (upstreamGoalId: string) => Promise<void>;
  onSoftDeleteGoal: () => Promise<void>;
  onShredGoal: () => Promise<void>;
}) {
  const [methodTitle, setMethodTitle] = useState("");
  const [methodStatus, setMethodStatus] = useState<MethodStatus>("active_required");
  const [methodMins, setMethodMins] = useState("");
  const [noRes, setNoRes] = useState(false);
  const [selectedTags, setSelectedTags] = useState<string[]>([]);

  const [resTargetMethod, setResTargetMethod] = useState<string | null>(null);
  const [resTitle, setResTitle] = useState("");
  const [resKind, setResKind] = useState<ResourceKind>("reusable_tool");
  const [resUrl, setResUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const rl = readinessLabel(goal.derived_readiness);
  const methods = graph.methods.filter((m) => m.goal_id === goal.id);
  const sharedResources = graph.resources.filter((r) => r.is_shared);

  const upstreamGoalIds = new Set<string>();
  const downstreamGoalIds = new Set<string>();
  for (const e of graph.edges) {
    if (e.downstream_goal_id === goal.id) upstreamGoalIds.add(e.upstream_goal_id);
    if (e.upstream_goal_id === goal.id) downstreamGoalIds.add(e.downstream_goal_id);
  }
  // Include implicit upstream/downstream links created via `resources.produced_by_goal_id`
  const myMethodIds = new Set(methods.map((m) => m.id));
  for (const l of graph.links) {
    if (!myMethodIds.has(l.method_id)) continue;
    const producer = graph.resourcesById.get(l.resource_id)?.produced_by_goal_id;
    if (producer && producer !== goal.id) upstreamGoalIds.add(producer);
  }
  const producedResIds = new Set(
    graph.resources.filter((r) => r.produced_by_goal_id === goal.id).map((r) => r.id)
  );
  if (producedResIds.size > 0) {
    const methodsById = new Map(graph.methods.map((m) => [m.id, m]));
    for (const l of graph.links) {
      if (!producedResIds.has(l.resource_id)) continue;
      const consumerGoalId = methodsById.get(l.method_id)?.goal_id;
      if (consumerGoalId && consumerGoalId !== goal.id) downstreamGoalIds.add(consumerGoalId);
    }
  }
  const anonymousStubs = graph.anonymousStubs.filter((s) => s.downstream_goal_id === goal.id);
  const candidateUpstreams = graph.goals.filter(
    (g) => g.id !== goal.id && !upstreamGoalIds.has(g.id)
  );
  const secretHit = detectPossibleSecret(`${resTitle} ${resUrl}`);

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

  async function handleAddMethod(e: FormEvent) {
    e.preventDefault();
    if (!methodTitle.trim()) return;
    await run(async () => {
      await onAddMethod({
        title: methodTitle.trim(),
        status: methodStatus,
        estimatedMinutes: methodMins ? Number(methodMins) : null,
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
    await run(async () => {
      await onAddResource(resTargetMethod, {
        title: resTitle.trim(),
        kind: resKind,
        externalRefUrl: resUrl.trim() || undefined,
      });
      setResTitle("");
      setResUrl("");
      setResTargetMethod(null);
    });
  }

  const canShred = canEdit && (isSteward || goal.created_by === myMembershipId);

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
        <div className="rounded-lg border border-syz-magenta/60 bg-syz-magenta/10 px-4 py-2 text-xs text-syz-magentaInk">
          {error}
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-12">
        {/* LEFT: UPSTREAM */}
        <div className="space-y-3 lg:col-span-3">
          <h2 className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-syz-muted">
            <span>Upstream ({upstreamGoalIds.size + anonymousStubs.length})</span>
            <HelpTip content={SYZ_GLOSSARY.upstream} label="About upstream dependencies" />
          </h2>
          {Array.from(upstreamGoalIds).map((uid) => {
            const ug = graph.goalsById.get(uid);
            if (!ug) return null;
            const url = readinessLabel(ug.derived_readiness);
            return (
              <button
                key={uid}
                type="button"
                onClick={() => onSelectGoal(uid)}
                className="flex w-full items-center justify-between gap-2 rounded-xl border border-syz-border bg-syz-surface p-3 text-left text-xs hover:border-syz-cyan"
              >
                <div className="min-w-0">
                  <p className="truncate font-medium text-syz-text">{ug.payload.title}</p>
                  <Badge tone={url.tone} className="mt-1">
                    {url.text}
                  </Badge>
                </div>
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-syz-muted" />
              </button>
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
                <p className="text-[10px] opacity-80">Circle hidden · {stub.is_done ? "Done" : "In progress"}</p>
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
              className="w-full rounded-lg border border-syz-border bg-syz-surface px-2.5 py-1.5 text-xs text-syz-text"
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
        <Card className="space-y-4 border-2 border-syz-cyan/70 lg:col-span-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="inline-flex items-center gap-1">
                  <Badge tone="cyan">TO</Badge>
                  <HelpTip content={SYZ_GLOSSARY.TO} label="About TO goals" />
                </span>
                <span className="inline-flex items-center gap-1">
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
                <div className="inline-flex items-center gap-1">
                  <select
                    value={goal.urgency}
                    disabled={busy || isOffline}
                    onChange={(e) => void run(() => onChangeUrgency(e.target.value as UrgencyLevel))}
                    className="rounded-lg border border-syz-border bg-syz-bg px-2 py-1 text-[11px]"
                    aria-label="Urgency"
                  >
                    <option value="normal">Normal (72h)</option>
                    <option value="time_sensitive">Time-sensitive (48h)</option>
                    <option value="urgent">Urgent (24h / fast dissent)</option>
                  </select>
                  <HelpTip content={SYZ_GLOSSARY.urgency} label="About urgency timeboxes" />
                </div>
              )}
            </div>

            <h1 className="text-lg font-semibold text-syz-text">{goal.payload.title}</h1>
            {goal.payload.description && (
              <p className="text-xs leading-relaxed text-syz-muted">{goal.payload.description}</p>
            )}

            {canEdit && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {goal.status === "draft" && (
                  <Button
                    className="px-3 py-1.5 text-xs"
                    disabled={busy || isOffline}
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
                {(goal.status === "completed" || goal.status === "paused") && (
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
            )}
          </div>

          <div className="space-y-3 border-t border-syz-border pt-4">
            <div className="flex items-center gap-1.5">
              <span className="text-xs font-semibold uppercase tracking-wider text-syz-muted">
                BY — Methods ({methods.length})
              </span>
              <HelpTip content={SYZ_GLOSSARY.BY} label="About BY methods" />
              <span className="ml-auto inline-flex items-center gap-1 text-[11px] text-syz-muted">
                <span>USING</span>
                <HelpTip content={SYZ_GLOSSARY.USING} label="About USING inputs" />
              </span>
            </div>

            {methods.map((m) => {
              const links = graph.links.filter((l) => l.method_id === m.id);
              const isAlt = m.status === "proposed_alt";
              return (
                <div
                  key={m.id}
                  className={`space-y-2 rounded-xl border p-3 text-xs ${
                    isAlt
                      ? "border-dashed border-syz-border bg-syz-bg/60"
                      : "border-syz-border bg-syz-bg"
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div>
                      <p className="font-semibold text-syz-text">{m.payload.title}</p>
                      <div className="mt-1 flex flex-wrap gap-1">
                        <Badge tone={isAlt ? "amber" : m.status === "completed" ? "emerald" : "cyan"}>
                          {m.status === "active_required"
                            ? "Required (AND)"
                            : m.status === "proposed_alt"
                              ? "Alternative (OR)"
                              : m.status}
                        </Badge>
                        {m.estimated_minutes && <Badge tone="neutral">{m.estimated_minutes}m</Badge>}
                        {m.payload.access_tags.map((t) => (
                          <span
                            key={t}
                            className="rounded bg-syz-surface2 px-1.5 py-0.5 text-[10px] text-syz-muted"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                    {canEdit && (
                      <div className="flex gap-1">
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
                            Done
                          </Button>
                        )}
                      </div>
                    )}
                  </div>

                  {/* USING resources */}
                  <div className="space-y-1.5 pl-2">
                    {links.map((l) => {
                      const r = graph.resourcesById.get(l.resource_id);
                      if (!r) return null;
                      const ResIcon = r.kind === "permission_ref" ? KeyRound : Package;
                      return (
                        <div
                          key={r.id}
                          className={`flex flex-wrap items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 ${
                            r.status === "available"
                              ? "border-dotted border-syz-amber/70 bg-syz-amber/5"
                              : "border-dashed border-syz-magenta/70 bg-syz-magenta/5"
                          }`}
                        >
                          <div className="flex min-w-0 items-center gap-1.5">
                            <ResIcon className="h-3.5 w-3.5 shrink-0 text-syz-amber" />
                            <span className="truncate font-medium text-syz-text">
                              {r.payload.title}
                            </span>
                            <span className="text-[10px] text-syz-muted">
                              ({r.kind}{r.is_shared ? " · shared" : ""})
                            </span>
                            {r.payload.external_ref_url && (
                              <a
                                href={r.payload.external_ref_url}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="text-syz-cyan hover:underline"
                                aria-label="Open external reference"
                              >
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-1">
                            {canEdit && (
                              <button
                                type="button"
                                disabled={busy || isOffline}
                                onClick={() =>
                                  run(() =>
                                    onToggleResourceStatus(
                                      r.id,
                                      r.version,
                                      r.status === "available" ? "needed" : "available"
                                    )
                                  )
                                }
                                className="rounded border border-syz-border px-1.5 py-0.5 text-[10px] hover:border-syz-cyan"
                              >
                                {r.status}
                              </button>
                            )}
                            {canEdit && !r.is_shared && (
                              <span className="inline-flex items-center gap-0.5">
                                <button
                                  type="button"
                                  disabled={busy || isOffline}
                                  onClick={() => {
                                    if (
                                      window.confirm(
                                        "Share this resource with the entire space? Its title and notes will be re-encrypted under the Space Key."
                                      )
                                    ) {
                                      void run(() => onShareResource(r.id, r.version));
                                    }
                                  }}
                                  className="inline-flex items-center gap-0.5 rounded border border-syz-border px-1.5 py-0.5 text-[10px] text-syz-amber hover:border-syz-amber"
                                >
                                  <Share2 className="h-2.5 w-2.5" />
                                  Share
                                </button>
                                <HelpTip content={SYZ_GLOSSARY.shareResource} label="About sharing a USING item" />
                              </span>
                            )}
                            {canEdit && !r.produced_by_goal_id && r.status !== "available" && (
                              <span className="inline-flex items-center gap-0.5">
                                <button
                                  type="button"
                                  disabled={busy || isOffline}
                                  onClick={() =>
                                    run(() => onPromoteResource(r.id, `Obtain: ${r.payload.title}`))
                                  }
                                  className="rounded border border-syz-cyan/60 px-1.5 py-0.5 text-[10px] text-syz-cyan hover:bg-syz-cyan/15"
                                >
                                  Turn into TO
                                </button>
                                <HelpTip content={SYZ_GLOSSARY.promoteResource} label="About Turn into TO" />
                              </span>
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
                        {sharedResources.length > 0 && (
                          <select
                            defaultValue=""
                            disabled={busy || isOffline}
                            onChange={(e) => {
                              if (e.target.value) {
                                void run(() => onLinkExistingResource(m.id, e.target.value));
                                e.target.value = "";
                              }
                            }}
                            className="rounded border border-syz-border bg-syz-surface px-1.5 py-0.5 text-[11px]"
                            aria-label="Reuse shared resource"
                          >
                            <option value="">+ Reuse shared…</option>
                            {sharedResources.map((sr) => (
                              <option key={sr.id} value={sr.id}>
                                {sr.payload.title}
                              </option>
                            ))}
                          </select>
                        )}
                        <label className="ml-auto inline-flex cursor-pointer items-center gap-1 text-syz-muted">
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
                          <HelpTip content={SYZ_GLOSSARY.noResourceNeeded} label="About No resource needed" />
                        </label>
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
                            placeholder="USING name (e.g. shovel)"
                            className="py-1 text-xs"
                            required
                          />
                          <select
                            value={resKind}
                            onChange={(e) => setResKind(e.target.value as ResourceKind)}
                            className="rounded-lg border border-syz-border bg-syz-bg px-2 py-1 text-xs"
                          >
                            <option value="reusable_tool">Reusable tool</option>
                            <option value="consumable">Consumable</option>
                            <option value="artifact">Artifact / doc</option>
                            <option value="space">Space / facility</option>
                            <option value="permission_ref">Access ref (no secrets!)</option>
                            <option value="general">General</option>
                          </select>
                        </div>
                        {resKind === "permission_ref" && (
                          <Input
                            type="url"
                            value={resUrl}
                            onChange={(e) => setResUrl(e.target.value)}
                            placeholder="External vault URL (optional, never paste PIN/password)"
                            className="py-1 text-xs"
                          />
                        )}
                        {secretHit && (
                          <p className="text-[11px] text-syz-magenta">
                            Warning: looks like a {secretHit}. Store credentials in an external vault
                            and reference it here instead.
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

            {canEdit && goal.status === "draft" && methods.length === 0 && (
              <p className="text-[11px] text-syz-muted">
                Add a <strong>BY</strong> step below and a <strong>USING</strong> input (or check{" "}
                <strong>No resource needed</strong>) to enable <strong>Publish to Executing</strong>.
              </p>
            )}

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
                    placeholder="Add BY method..."
                    className="min-w-0 flex-1 py-1.5 text-xs"
                    required
                  />
                  <select
                    value={methodStatus}
                    onChange={(e) => setMethodStatus(e.target.value as MethodStatus)}
                    className="shrink-0 rounded-lg border border-syz-border bg-syz-surface px-2 py-1.5 text-xs"
                  >
                    <option value="active_required">Required (AND)</option>
                    <option value="proposed_alt">Alternative (OR)</option>
                  </select>
                  <Input
                    type="number"
                    min={1}
                    value={methodMins}
                    onChange={(e) => setMethodMins(e.target.value)}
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
                  <label className="ml-auto inline-flex items-center gap-1 text-[11px] text-syz-muted">
                    <input
                      type="checkbox"
                      checked={noRes}
                      onChange={(e) => setNoRes(e.target.checked)}
                      className="accent-syz-cyan"
                    />
                    No resource needed
                    <HelpTip content={SYZ_GLOSSARY.noResourceNeeded} label="About No resource needed" />
                  </label>
                </div>
                <Button type="submit" variant="secondary" className="px-3 py-1.5 text-xs" disabled={busy || isOffline}>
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
                <div className="inline-flex items-center gap-1">
                  <Button
                    variant="ghost"
                    className="px-2.5 py-1 text-xs text-syz-magenta"
                    disabled={busy || isOffline}
                    onClick={() => {
                      if (
                        window.confirm(
                          "Permanently shred this goal and its unshared local resources? This cannot be undone."
                        )
                      ) {
                        void run(onShredGoal);
                      }
                    }}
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
            <span>Downstream ({downstreamGoalIds.size})</span>
            <HelpTip content={SYZ_GLOSSARY.downstream} label="About downstream dependencies" />
          </h2>
          {Array.from(downstreamGoalIds).map((did) => {
            const dg = graph.goalsById.get(did);
            if (!dg) return null;
            const drl = readinessLabel(dg.derived_readiness);
            return (
              <button
                key={did}
                type="button"
                onClick={() => onSelectGoal(did)}
                className="flex w-full items-center gap-2 rounded-xl border border-syz-border bg-syz-surface p-3 text-left text-xs hover:border-syz-cyan"
              >
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-syz-cyan" />
                <div className="min-w-0">
                  <p className="truncate font-medium text-syz-text">{dg.payload.title}</p>
                  <Badge tone={drl.tone} className="mt-1">
                    {drl.text}
                  </Badge>
                </div>
              </button>
            );
          })}
          {downstreamGoalIds.size === 0 && (
            <p className="rounded-xl border border-dashed border-syz-border p-3 text-xs text-syz-muted">
              No downstream goals yet — this is a top-level outcome.
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
