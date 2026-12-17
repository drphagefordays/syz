import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import ELK from "elkjs/lib/elk-api.js";
import elkWorkerUrl from "elkjs/lib/elk-worker.min.js?url";
import { AlertOctagon, CheckCircle2, Lock, Package, PlayCircle } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import type { DecryptedGraph } from "../../domain/graph-state.ts";
import { statusDisplayLabel } from "../../domain/graph-state.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import type { SyzTheme } from "../../lib/theme.ts";
import { Badge, HelpTip } from "../ui/Primitives.tsx";

function computeLayeredFallback(
  nodes: readonly Node<SyzNodeData>[],
  edges: readonly Edge[],
  mode: "syzygy" | "galaxy"
): Record<string, { x: number; y: number }> {
  const layer = new Map<string, number>();
  const indeg = new Map<string, number>();
  const adj = new Map<string, string[]>();
  for (const n of nodes) {
    layer.set(n.id, 0);
    indeg.set(n.id, 0);
    adj.set(n.id, []);
  }
  for (const e of edges) {
    if (!adj.has(e.source) || !indeg.has(e.target)) continue;
    adj.get(e.source)!.push(e.target);
    indeg.set(e.target, (indeg.get(e.target) ?? 0) + 1);
  }
  const q: string[] = [];
  for (const [id, d] of indeg) if (d === 0) q.push(id);
  while (q.length > 0) {
    const u = q.shift()!;
    const lu = layer.get(u) ?? 0;
    for (const v of adj.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, lu + 1));
      const nd = (indeg.get(v) ?? 1) - 1;
      indeg.set(v, nd);
      if (nd === 0) q.push(v);
    }
  }
  const cols = new Map<number, string[]>();
  for (const n of nodes) {
    const l = layer.get(n.id) ?? 0;
    const arr = cols.get(l) ?? [];
    arr.push(n.id);
    cols.set(l, arr);
  }
  const xGap = mode === "galaxy" ? 280 : 320;
  const yGap = mode === "galaxy" ? 130 : 118;
  const out: Record<string, { x: number; y: number }> = {};
  for (const [col, ids] of cols) {
    const startY = -((ids.length - 1) * yGap) / 2;
    ids.forEach((id, idx) => {
      out[id] = { x: col * xGap, y: startY + idx * yGap };
    });
  }
  return out;
}

function FitViewOnChange({ trigger }: { trigger: number }) {
  const { fitView } = useReactFlow();
  useEffect(() => {
    const id = window.requestAnimationFrame(() => {
      void fitView({ padding: 0.2, duration: 180 });
    });
    return () => window.cancelAnimationFrame(id);
  }, [fitView, trigger]);
  return null;
}

type FilterMode = "all" | "ready" | "blocked" | "objections" | "mine";

interface SyzNodeData extends Record<string, unknown> {
  kind: "goal" | "resource" | "stub";
  label: string;
  subtitle?: string;
  readiness?: string;
  isGalaxy?: boolean;
  impact?: number;
  isShared?: boolean;
  hasDissent?: boolean;
}

function SyzCustomNode({ data }: NodeProps<Node<SyzNodeData>>) {
  if (data.kind === "stub") {
    return (
      <div className="flex w-[200px] items-center gap-2 rounded-xl border-2 border-dashed border-syz-magenta/70 bg-syz-surface/90 px-3 py-2.5 text-xs text-syz-magentaInk">
        <Handle type="source" position={Position.Right} className="!bg-syz-magenta" />
        <Lock className="h-4 w-4 shrink-0 text-syz-magenta" />
        <div className="min-w-0">
          <p className="truncate font-medium">Restricted dependency</p>
          <p className="text-[10px] opacity-80">Circle hidden</p>
        </div>
      </div>
    );
  }

  if (data.kind === "resource") {
    return (
      <div className="flex w-[190px] items-center gap-2 rounded-lg border-2 border-dotted border-syz-amber/80 bg-syz-surface/95 px-3 py-2 text-xs text-syz-amberInk">
        <Handle type="target" position={Position.Left} className="!bg-syz-amber" />
        <Handle type="source" position={Position.Right} className="!bg-syz-amber" />
        <Package className="h-3.5 w-3.5 shrink-0 text-syz-amber" />
        <div className="min-w-0">
          <p className="truncate font-medium">{data.label}</p>
          <p className="text-[10px] opacity-80">
            USING · {data.isShared ? "shared" : "local"}
          </p>
        </div>
      </div>
    );
  }

  const isBlocked =
    data.readiness === "blocked_upstream" || data.readiness === "objection_held";
  const isDone = data.readiness === "done";
  const isNeeds = data.readiness === "needs_inputs";

  const borderCls = isBlocked
    ? "border-dashed border-syz-magenta shadow-[0_0_18px_rgba(244,114,182,0.22)]"
    : isDone
      ? "border-syz-emerald/60 opacity-75"
      : isNeeds
        ? "border-dotted border-syz-amber"
        : "border-syz-cyan shadow-[0_0_18px_rgba(34,211,238,0.2)]";

  if (data.isGalaxy) {
    const scale = Math.min(1.45, 0.92 + (data.impact ?? 0) * 0.14);
    return (
      <div
        className={`flex flex-col items-center justify-center rounded-full border-2 bg-syz-surface/95 px-4 py-3 text-center transition hover:brightness-110 ${borderCls}`}
        style={{ minWidth: `${Math.round(135 * scale)}px` }}
      >
        <Handle type="target" position={Position.Left} className="!bg-syz-cyan" />
        <Handle type="source" position={Position.Right} className="!bg-syz-cyan" />
        <p className="line-clamp-2 text-xs font-semibold text-syz-text">{data.label}</p>
        <span className="mt-0.5 text-[10px] text-syz-muted">
          {data.impact ?? 0} downstream
        </span>
      </div>
    );
  }

  const Icon = isBlocked ? AlertOctagon : isDone ? CheckCircle2 : PlayCircle;
  return (
    <div
      className={`w-[230px] rounded-xl border-2 bg-syz-surface/95 px-3.5 py-2.5 text-left transition hover:brightness-110 ${borderCls}`}
    >
      <Handle type="target" position={Position.Left} className="!bg-syz-cyan" />
      <Handle type="source" position={Position.Right} className="!bg-syz-cyan" />
      <div className="flex items-center justify-between gap-1 text-[10px] uppercase tracking-wider text-syz-muted">
        <span className="inline-flex items-center gap-1">
          <Icon className="h-3 w-3" />
          TO · {data.subtitle}
        </span>
        {data.hasDissent && <span className="text-syz-magenta">dissent</span>}
      </div>
      <p className="mt-1 line-clamp-2 text-xs font-semibold text-syz-text">{data.label}</p>
    </div>
  );
}

const nodeTypes = { syz: SyzCustomNode };

export default function SyzygyGalaxyCanvas({
  mode,
  graph,
  myMembershipId,
  theme,
  onSelectGoal,
}: {
  mode: "syzygy" | "galaxy";
  graph: DecryptedGraph;
  myMembershipId: string;
  theme: SyzTheme;
  onSelectGoal: (goalId: string) => void;
}) {
  const [filter, setFilter] = useState<FilterMode>("all");
  const [hideDone, setHideDone] = useState(false);
  const [positions, setPositions] = useState<Record<string, { x: number; y: number }>>({});
  const [layoutVersion, setLayoutVersion] = useState(0);
  const elkRef = useRef<InstanceType<typeof ELK> | null>(null);
  const reqIdRef = useRef(1);

  const myGoalIds = useMemo(() => {
    const s = new Set<string>();
    const myMethodIds = new Set(
      graph.contributions
        .filter((c) => c.membership_id === myMembershipId && c.status !== "stepped_back")
        .map((c) => c.method_id)
    );
    for (const m of graph.methods) {
      if (myMethodIds.has(m.id)) s.add(m.goal_id);
    }
    return s;
  }, [graph, myMembershipId]);

  const { rawNodes, rawEdges } = useMemo(() => {
    const visibleGoals = graph.goals.filter((g) => {
      if (hideDone && g.derived_readiness === "done") return false;
      if (filter === "ready") return g.derived_readiness === "ready" && g.status === "active";
      if (filter === "blocked")
        return g.derived_readiness === "blocked_upstream" || g.derived_readiness === "needs_inputs";
      if (filter === "objections") return g.derived_readiness === "objection_held";
      if (filter === "mine") return myGoalIds.has(g.id) || g.created_by === myMembershipId;
      return true;
    });
    const goalIds = new Set(visibleGoals.map((g) => g.id));

    const nodes: Node<SyzNodeData>[] = visibleGoals.map((g) => ({
      id: `g:${g.id}`,
      type: "syz",
      position: { x: 0, y: 0 },
      data: {
        kind: "goal",
        label: g.payload.title,
        subtitle: statusDisplayLabel(g.status),
        readiness: g.derived_readiness,
        isGalaxy: mode === "galaxy",
        impact: g.downstream_impact,
        hasDissent: g.has_recorded_dissent,
      },
    }));

    const edges: Edge[] = [];
    for (const e of graph.edges) {
      if (!goalIds.has(e.upstream_goal_id) || !goalIds.has(e.downstream_goal_id)) continue;
      const up = graph.goalsById.get(e.upstream_goal_id);
      const blocked = up && up.derived_readiness !== "done";
      edges.push({
        id: `e:${e.id}`,
        source: `g:${e.upstream_goal_id}`,
        target: `g:${e.downstream_goal_id}`,
        animated: Boolean(blocked && mode === "syzygy"),
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          stroke: blocked ? "var(--syz-magenta)" : "var(--syz-cyan)",
          strokeWidth: 2,
          strokeDasharray: blocked ? "6 4" : undefined,
        },
      });
    }

    // In Syzygy mode, also render shared / produced USING resources connecting goals.
    if (mode === "syzygy") {
      const addedRes = new Set<string>();
      for (const r of graph.resources) {
        if (!r.is_shared && !r.produced_by_goal_id) continue;
        const consumingGoals = new Set<string>();
        for (const link of graph.links) {
          if (link.resource_id !== r.id) continue;
          const m = graph.methods.find((mm) => mm.id === link.method_id);
          if (m && goalIds.has(m.goal_id)) consumingGoals.add(m.goal_id);
        }
        const hasProducer = r.produced_by_goal_id !== null && goalIds.has(r.produced_by_goal_id);
        if (!hasProducer && consumingGoals.size === 0) continue;

        if (!addedRes.has(r.id)) {
          addedRes.add(r.id);
          nodes.push({
            id: `r:${r.id}`,
            type: "syz",
            position: { x: 0, y: 0 },
            data: {
              kind: "resource",
              label: r.payload.title,
              isShared: r.is_shared,
            },
          });
        }
        if (hasProducer && r.produced_by_goal_id) {
          edges.push({
            id: `rp:${r.id}`,
            source: `g:${r.produced_by_goal_id}`,
            target: `r:${r.id}`,
            markerEnd: { type: MarkerType.ArrowClosed },
            style: { stroke: "var(--syz-amber)", strokeWidth: 1.75, strokeDasharray: "3 3" },
          });
        }
        for (const cg of consumingGoals) {
          edges.push({
            id: `rc:${r.id}:${cg}`,
            source: `r:${r.id}`,
            target: `g:${cg}`,
            markerEnd: { type: MarkerType.ArrowClosed },
            style: {
              stroke: r.status === "available" ? "var(--syz-cyan)" : "var(--syz-magenta)",
              strokeWidth: 1.75,
              strokeDasharray: r.status === "available" ? undefined : "5 4",
            },
          });
        }
      }
    }

    // Anonymous HMAC-hashed upstream stubs for hidden restricted blockers
    const addedStubs = new Set<string>();
    for (const stub of graph.anonymousStubs) {
      if (!goalIds.has(stub.downstream_goal_id)) continue;
      if (hideDone && stub.is_done) continue;
      const sid = `s:${stub.stub_id}`;
      if (!addedStubs.has(sid)) {
        addedStubs.add(sid);
        nodes.push({
          id: sid,
          type: "syz",
          position: { x: 0, y: 0 },
          data: { kind: "stub", label: "Restricted dependency" },
        });
      }
      edges.push({
        id: `se:${stub.stub_id}:${stub.downstream_goal_id}`,
        source: sid,
        target: `g:${stub.downstream_goal_id}`,
        markerEnd: { type: MarkerType.ArrowClosed },
        style: {
          stroke: stub.is_done ? "var(--syz-emerald)" : "var(--syz-magenta)",
          strokeWidth: 2,
          strokeDasharray: "6 4",
        },
      });
    }

    return { rawNodes: nodes, rawEdges: edges };
  }, [graph, filter, hideDone, mode, myGoalIds, myMembershipId]);

  const fallbackPositions = useMemo(
    () => computeLayeredFallback(rawNodes, rawEdges, mode),
    [rawNodes, rawEdges, mode]
  );

  useEffect(() => {
    const elk = new ELK({ workerUrl: elkWorkerUrl });
    elkRef.current = elk;
    return () => {
      elk.terminateWorker();
      elkRef.current = null;
    };
  }, []);

  useEffect(() => {
    const elk = elkRef.current;
    if (!elk || rawNodes.length === 0) return;
    const reqId = reqIdRef.current++;
    let cancelled = false;
    elk
      .layout({
        id: "root",
        layoutOptions: {
          "elk.algorithm": "layered",
          "elk.direction": "RIGHT",
          "elk.spacing.nodeNode": String(mode === "galaxy" ? 56 : 40),
          "elk.layered.spacing.nodeNodeBetweenLayers": String(mode === "galaxy" ? 105 : 88),
          "elk.layered.crossingMinimization.strategy": "LAYER_SWEEP",
        },
        children: rawNodes.map((n) => ({
          id: n.id,
          width: n.data.kind === "goal" ? (mode === "galaxy" ? 170 : 240) : 205,
          height: n.data.kind === "goal" ? (mode === "galaxy" ? 78 : 74) : 56,
        })),
        edges: rawEdges.map((e) => ({ id: e.id, sources: [e.source], targets: [e.target] })),
      })
      .then((res) => {
        if (cancelled || reqId !== reqIdRef.current - 1) return;
        const next: Record<string, { x: number; y: number }> = {};
        for (const child of res.children ?? []) {
          next[child.id] = { x: child.x ?? 0, y: child.y ?? 0 };
        }
        setPositions(next);
        setLayoutVersion((v) => v + 1);
      })
      .catch(() => {
        // Keep deterministic Kahn-layered fallbackPositions cleanly
        if (!cancelled) setLayoutVersion((v) => v + 1);
      });
    return () => {
      cancelled = true;
    };
  }, [rawNodes, rawEdges, mode]);

  const laidOutNodes = useMemo(
    () =>
      rawNodes.map((n) => ({
        ...n,
        position: positions[n.id] ?? fallbackPositions[n.id] ?? n.position,
      })),
    [rawNodes, positions, fallbackPositions]
  );

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap items-center gap-1.5">
          {(["all", "ready", "blocked", "objections", "mine"] as const).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={`rounded-full border px-3 py-1 capitalize transition ${
                filter === f
                  ? "border-syz-cyan bg-syz-cyan/15 text-syz-cyanInk"
                  : "border-syz-border bg-syz-surface text-syz-muted hover:text-syz-text"
              }`}
            >
              {f}
            </button>
          ))}
          <label className="ml-2 inline-flex cursor-pointer items-center gap-1.5 text-syz-muted">
            <input
              type="checkbox"
              checked={hideDone}
              onChange={(e) => setHideDone(e.target.checked)}
              className="accent-syz-cyan"
            />
            Hide completed
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-syz-muted">
          <span>UPSTREAM → DOWNSTREAM</span>
          <Badge tone="cyan">solid = ready</Badge>
          {mode === "syzygy" && <Badge tone="amber">dotted = shared USING</Badge>}
          <Badge tone="magenta">dashed = blocked</Badge>
          <HelpTip
            content={`${mode === "syzygy" ? SYZ_GLOSSARY.syzygy : SYZ_GLOSSARY.galaxy} ${SYZ_GLOSSARY.canvasLegend}`}
            label="About canvas legend"
          />
        </div>
      </div>

      <div className="syz-flow h-[68vh] min-h-[420px] w-full overflow-hidden rounded-xl border border-syz-border bg-syz-bg">
        {laidOutNodes.length === 0 ? (
          <div className="flex h-full items-center justify-center text-xs text-syz-muted">
            No goals match the current filter.
          </div>
        ) : (
          <ReactFlow
            nodes={laidOutNodes}
            edges={rawEdges}
            nodeTypes={nodeTypes}
            colorMode={theme}
            fitView
            onNodeClick={(_ev, node) => {
              if (node.id.startsWith("g:")) onSelectGoal(node.id.slice(2));
            }}
            proOptions={{ hideAttribution: true }}
          >
            <FitViewOnChange trigger={layoutVersion} />
            <Background gap={28} size={1} color="var(--syz-border)" />
            <Controls />
            <MiniMap
              nodeColor="var(--syz-cyan)"
              maskColor={theme === "dark" ? "rgba(7, 11, 20, 0.72)" : "rgba(241, 245, 249, 0.72)"}
              className="!border !border-syz-border !bg-syz-surface"
            />
          </ReactFlow>
        )}
      </div>
    </div>
  );
}
