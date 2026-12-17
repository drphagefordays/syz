import { fromBase64, toBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  CircleDot,
  Compass,
  Download,
  GitBranch,
  ListChecks,
  Lock,
  LogOut,
  Moon,
  Orbit,
  ShieldAlert,
  Sparkles,
  Sun,
  Users,
  WifiOff,
} from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useState, type FormEvent } from "react";
import { api } from "../../api/client.ts";
import type {
  ContributionStatus,
  DecryptedAliasPayload,
  DecryptedSpacePayload,
  GoalStatus,
  KeyEnvelopeDto,
  MethodStatus,
  ResourceKind,
  ResourceStatus,
  SpaceGraphSnapshotDto,
  UrgencyLevel,
} from "../../api/types.ts";
import { useVault } from "../../crypto/session.tsx";
import { decryptGraphSnapshot, type DecryptedGraph } from "../../domain/graph-state.ts";
import { buildFullSpaceExport, buildSanitizedPatternExport } from "../../lib/export.ts";
import { SYZ_GLOSSARY } from "../../lib/glossary.ts";
import {
  createInitialOnboardingState,
  getOnboardingSteps,
  readOnboardingState,
  saveOnboardingState,
  type OnboardingState,
  type OnboardingStepId,
} from "../../lib/onboarding.ts";
import type { ParsedDraftTriad } from "../../lib/paste-to-draft.ts";
import type { SyzTheme } from "../../lib/theme.ts";
import { CirclesPanel } from "../circles/CirclesPanel.tsx";
import { ObjectionDrawer } from "../governance/ObjectionDrawer.tsx";
import { Badge, Button, Card, HelpTip, InfoTip, Input } from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";
import { CloneModal } from "../ux/CloneModal.tsx";
import { OnboardingChecklist, OnboardingWelcomeModal } from "../ux/OnboardingFlow.tsx";
import { PasteDraftModal } from "../ux/PasteDraftModal.tsx";
import { UndoToast, type UndoAction } from "../ux/UndoToast.tsx";
import { NodeFocusView } from "../views/NodeFocusView.tsx";
import { ReadyQueueView } from "../views/ReadyQueueView.tsx";
import { MembersPanel } from "./MembersPanel.tsx";

// Strictly lazy-loaded so Ready Queue users on budget phones download zero graph-engine code.
const SyzygyGalaxyCanvas = lazy(() => import("../views/SyzygyGalaxyCanvas.tsx"));

type SpaceTab = "ready" | "node" | "syzygy" | "galaxy" | "circles" | "members";

const TABS: readonly { id: SpaceTab; label: string; tip: string; icon: typeof ListChecks }[] = [
  { id: "ready", label: "Ready", tip: SYZ_GLOSSARY.ready, icon: ListChecks },
  { id: "node", label: "Node", tip: SYZ_GLOSSARY.node, icon: CircleDot },
  { id: "syzygy", label: "Syzygy", tip: SYZ_GLOSSARY.syzygy, icon: GitBranch },
  { id: "galaxy", label: "Galaxy", tip: SYZ_GLOSSARY.galaxy, icon: Orbit },
  { id: "circles", label: "Circles", tip: SYZ_GLOSSARY.circles, icon: Sparkles },
  {
    id: "members",
    label: "Members",
    tip: "Members, steward-approved invites, and E2EE keys.",
    icon: Users,
  },
];

function downloadJson(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function SpaceShell({
  spaceId,
  onBack,
  theme,
  onToggleTheme,
}: {
  spaceId: string;
  onBack: () => void;
  theme: SyzTheme;
  onToggleTheme: () => void;
}) {
  const {
    loadSpaceKeyring,
    cacheSpaceSnapshot,
    readCachedSpaceSnapshot,
    lockVault,
    signOut,
  } = useVault();
  const qc = useQueryClient();

  const initialGoalParam = new URLSearchParams(window.location.search).get("goal");
  const [tab, setTab] = useState<SpaceTab>(initialGoalParam ? "node" : "ready");
  const [selectedGoalId, setSelectedGoalId] = useState<string | null>(initialGoalParam);
  const [keyring, setKeyring] = useState<ScopeKeyring | null>(null);
  const [circleKeyrings, setCircleKeyrings] = useState<Map<string, ScopeKeyring>>(new Map());
  const [rawEnvelopes, setRawEnvelopes] = useState<KeyEnvelopeDto[]>([]);
  const [spaceInfo, setSpaceInfo] = useState<DecryptedSpacePayload | null>(null);
  const [graph, setGraph] = useState<DecryptedGraph | null>(null);
  const [isOffline, setIsOffline] = useState(!navigator.onLine);
  const [usingCachedOffline, setUsingCachedOffline] = useState(false);
  const [keyError, setKeyError] = useState<string | null>(null);
  const [newAlias, setNewAlias] = useState("");
  const [savingAlias, setSavingAlias] = useState(false);
  const [myAlias, setMyAlias] = useState<string | null>(null);
  const [onboarding, setOnboarding] = useState<OnboardingState | null>(null);

  const [showObjections, setShowObjections] = useState(false);
  const [showClone, setShowClone] = useState(false);
  const [showPaste, setShowPaste] = useState(false);
  const [undoAction, setUndoAction] = useState<UndoAction | null>(null);
  const [unreadCount, setUnreadCount] = useState<number>(0);

  useEffect(() => {
    const onOnline = () => setIsOffline(false);
    const onOffline = () => setIsOffline(true);
    window.addEventListener("online", onOnline);
    window.addEventListener("offline", onOffline);
    return () => {
      window.removeEventListener("online", onOnline);
      window.removeEventListener("offline", onOffline);
    };
  }, []);

  const spaceQuery = useQuery({
    queryKey: ["space", spaceId],
    queryFn: () => api.spaces.get(spaceId),
    enabled: !isOffline,
  });

  const graphQuery = useQuery({
    queryKey: ["graph", spaceId],
    queryFn: () => api.graph.snapshot(spaceId),
    enabled: !isOffline,
  });

  const refreshKeys = useCallback(async () => {
    try {
      setKeyError(null);
      const loaded = await loadSpaceKeyring(spaceId, true);
      setKeyring(loaded.keyring);
      setCircleKeyrings(loaded.circleKeyrings);
      setRawEnvelopes(loaded.rawEnvelopes);
      await qc.invalidateQueries({ queryKey: ["space", spaceId] });
      await qc.invalidateQueries({ queryKey: ["graph", spaceId] });
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to load space keys");
    }
  }, [loadSpaceKeyring, qc, spaceId]);

  useEffect(() => {
    void refreshKeys();
  }, [refreshKeys]);

  // "What changed since my last visit?" unread activity counter
  useEffect(() => {
    if (isOffline) return;
    const storageKey = `syz-last-visit-${spaceId}`;
    const lastVisit = window.localStorage.getItem(storageKey);
    const nowIso = new Date().toISOString();
    if (lastVisit) {
      api.activity
        .list(spaceId, { since: lastVisit, limit: 100 })
        .then((events) => setUnreadCount(events.length))
        .catch(() => {
          // Ignore
        });
    }
    window.localStorage.setItem(storageKey, nowIso);
  }, [spaceId, isOffline]);

  // Decrypt space header metadata
  useEffect(() => {
    const space = spaceQuery.data;
    if (!space || !keyring || !space.payload_ct_b64 || !space.key_epoch) return;
    let cancelled = false;
    keyring
      .decryptEpoch<DecryptedSpacePayload>(
        "space",
        spaceId,
        space.key_epoch,
        fromBase64(space.payload_ct_b64)
      )
      .then((info) => {
        if (!cancelled) setSpaceInfo(info);
      })
      .catch(() => {
        if (!cancelled) setSpaceInfo({ name: "(Unable to decrypt)", description: "" });
      });
    return () => {
      cancelled = true;
    };
  }, [spaceQuery.data, keyring, spaceId]);

  // Decrypt graph snapshot & cache raw CIPHERTEXT ONLY in IndexedDB for offline read-only PWA
  useEffect(() => {
    if (!keyring) return;
    let cancelled = false;

    if (graphQuery.data) {
      const snap = graphQuery.data;
      (async () => {
        const dec = await decryptGraphSnapshot(snap, keyring, circleKeyrings);
        if (!cancelled) {
          setGraph(dec);
          setUsingCachedOffline(false);
        }
        // Cache encrypted snapshot envelope (never plaintext!)
        try {
          const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
            "space",
            `${spaceId}:snapshot`,
            snap
          );
          await cacheSpaceSnapshot(spaceId, ciphertext, keyEpoch);
        } catch {
          // Ignore cache errors
        }
      })();
    } else if (isOffline || graphQuery.isError) {
      (async () => {
        const cached = await readCachedSpaceSnapshot(spaceId);
        if (!cached || !keyring.hasEpoch(cached.keyEpoch)) return;
        try {
          const snap = await keyring.decryptEpoch<SpaceGraphSnapshotDto>(
            "space",
            `${spaceId}:snapshot`,
            cached.keyEpoch,
            cached.ciphertext
          );
          const dec = await decryptGraphSnapshot(snap, keyring, circleKeyrings);
          if (!cancelled) {
            setGraph(dec);
            setUsingCachedOffline(true);
          }
        } catch {
          // Ignore stale cache
        }
      })();
    }

    return () => {
      cancelled = true;
    };
  }, [
    graphQuery.data,
    graphQuery.isError,
    isOffline,
    keyring,
    circleKeyrings,
    spaceId,
    cacheSpaceSnapshot,
    readCachedSpaceSnapshot,
  ]);

  const space = spaceQuery.data;
  const needsAlias = Boolean(space && space.alias_ct_b64 === null);
  const membershipId = space?.membership_id ?? null;

  // Decrypt current member's alias (for the personalized onboarding greeting)
  useEffect(() => {
    if (!space?.alias_ct_b64 || !keyring) return;
    let cancelled = false;
    const ct = fromBase64(space.alias_ct_b64);
    const epochs = [...keyring.listEpochs()].reverse();
    (async () => {
      for (const ep of epochs) {
        try {
          const dec = await keyring.decryptEpoch<DecryptedAliasPayload>(
            "membership_alias",
            space.membership_id,
            ep,
            ct
          );
          if (!cancelled) setMyAlias(dec.display_alias);
          return;
        } catch {
          // Try earlier epoch if alias was encrypted before a rotation
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [space?.alias_ct_b64, space?.membership_id, keyring]);

  // Initialize per-space onboarding once the user has chosen an alias
  useEffect(() => {
    if (!space || needsAlias || !keyring) {
      setOnboarding(null);
      return;
    }
    const existing = readOnboardingState(spaceId, space.membership_id);
    if (existing) {
      setOnboarding(existing);
    } else {
      const initial = createInitialOnboardingState();
      saveOnboardingState(spaceId, space.membership_id, initial);
      setOnboarding(initial);
    }
  }, [space, needsAlias, keyring, spaceId]);

  const updateOnboarding = useCallback(
    (updater: (prev: OnboardingState) => OnboardingState) => {
      if (!membershipId) return;
      setOnboarding((prev) => {
        const base = prev ?? createInitialOnboardingState();
        const next = updater(base);
        saveOnboardingState(spaceId, membershipId, next);
        return next;
      });
    },
    [membershipId, spaceId]
  );

  const markOnboardingStep = useCallback(
    (stepId: OnboardingStepId) => {
      updateOnboarding((prev) => {
        if (prev.completedSteps.includes(stepId)) return prev;
        return { ...prev, completedSteps: [...prev.completedSteps, stepId] };
      });
    },
    [updateOnboarding]
  );

  const refreshGraph = useCallback(async () => {
    await qc.invalidateQueries({ queryKey: ["graph", spaceId] });
    await qc.invalidateQueries({ queryKey: ["space", spaceId] });
  }, [qc, spaceId]);

  const selectTab = useCallback(
    (next: SpaceTab) => {
      setTab(next);
      if (next === "syzygy" || next === "galaxy") {
        markOnboardingStep("zoom_map");
      } else if (next === "circles") {
        markOnboardingStep("explore_governance");
      }
    },
    [markOnboardingStep]
  );

  const openGoal = useCallback(
    (goalId: string) => {
      setSelectedGoalId(goalId);
      setTab("node");
      markOnboardingStep("open_or_draft_goal");
    },
    [markOnboardingStep]
  );

  const jumpToOnboardingStep = useCallback(
    (stepId: OnboardingStepId) => {
      switch (stepId) {
        case "open_or_draft_goal":
          setTab("ready");
          break;
        case "shape_method_using":
          setTab(graph && graph.goals.length > 0 ? "node" : "ready");
          break;
        case "publish_or_commit":
          setTab("ready");
          break;
        case "zoom_map":
          selectTab("syzygy");
          break;
        case "explore_governance":
          selectTab("circles");
          break;
        case "backup_steward":
          selectTab("members");
          break;
      }
    },
    [graph, selectTab]
  );

  async function handleSaveAlias(e: FormEvent) {
    e.preventDefault();
    const space = spaceQuery.data;
    if (!keyring || !space) return;
    setSavingAlias(true);
    try {
      const trimmedAlias = newAlias.trim();
      const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
        "membership_alias",
        space.membership_id,
        { display_alias: trimmedAlias }
      );
      await api.memberships.updateMyAlias(spaceId, {
        key_epoch: keyEpoch,
        alias_ct_b64: toBase64(ciphertext),
      });
      setMyAlias(trimmedAlias);
      setNewAlias("");
      await qc.invalidateQueries({ queryKey: ["space", spaceId] });
      await qc.invalidateQueries({ queryKey: ["memberships", spaceId] });
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to save alias");
    } finally {
      setSavingAlias(false);
    }
  }

  async function handleQuickCreateGoal(title: string) {
    if (!keyring) return;
    const goalId = crypto.randomUUID();
    const { keyEpoch, ciphertext } = await keyring.encryptCurrent("goal", goalId, {
      title,
      description: "",
      intent_context: "",
    });
    await api.goals.create(spaceId, {
      goal_id: goalId,
      visibility: "space",
      key_epoch: keyEpoch,
      payload_ct_b64: toBase64(ciphertext),
    });
    await refreshGraph();
    openGoal(goalId);
  }

  async function handleCreateFromPaste(parsed: ParsedDraftTriad) {
    if (!keyring) return;
    const goalId = crypto.randomUUID();
    const gEnc = await keyring.encryptCurrent("goal", goalId, {
      title: parsed.goalTitle,
      description: "",
      intent_context: "",
    });
    await api.goals.create(spaceId, {
      goal_id: goalId,
      visibility: "space",
      key_epoch: gEnc.keyEpoch,
      payload_ct_b64: toBase64(gEnc.ciphertext),
    });

    let firstMethodId: string | null = null;
    for (let i = 0; i < parsed.methods.length; i++) {
      const mId = crypto.randomUUID();
      if (!firstMethodId) firstMethodId = mId;
      const mEnc = await keyring.encryptCurrent("method", mId, {
        title: parsed.methods[i]!,
        description: "",
        access_tags: [],
        skill_tags: [],
      });
      await api.methods.create(spaceId, goalId, {
        method_id: mId,
        status: "active_required",
        sort_order: i,
        key_epoch: mEnc.keyEpoch,
        payload_ct_b64: toBase64(mEnc.ciphertext),
      });
    }

    if (firstMethodId) {
      for (const rTitle of parsed.resources) {
        const rId = crypto.randomUUID();
        const rEnc = await keyring.encryptCurrent("resource", rId, {
          title: rTitle,
          quantity_label: "",
          notes: "",
        });
        await api.resources.create(spaceId, {
          resource_id: rId,
          scope_goal_id: goalId,
          kind: "general",
          status: "needed",
          key_epoch: rEnc.keyEpoch,
          payload_ct_b64: toBase64(rEnc.ciphertext),
        });
        await api.methods.linkResource(spaceId, firstMethodId, { resource_id: rId });
      }
    }

    await refreshGraph();
    openGoal(goalId);
  }

  function handleFullExport() {
    if (!graph || !spaceInfo) return;
    const payload = buildFullSpaceExport({
      spaceName: spaceInfo.name,
      goals: graph.goals.map((g) => ({
        id: g.id,
        title: g.payload.title,
        description: g.payload.description,
        intentContext: g.payload.intent_context,
        status: g.status,
        urgency: g.urgency,
        visibility: g.visibility,
      })),
      methods: graph.methods.map((m) => ({
        id: m.id,
        goalId: m.goal_id,
        title: m.payload.title,
        description: m.payload.description,
        status: m.status,
        noResourceNeeded: m.no_resource_needed,
        estimatedMinutes: m.estimated_minutes,
        accessTags: m.payload.access_tags,
        skillTags: m.payload.skill_tags,
      })),
      resources: graph.resources.map((r) => ({
        id: r.id,
        title: r.payload.title,
        kind: r.kind,
        quantityLabel: r.payload.quantity_label,
        notes: r.payload.notes,
        externalRefUrl: r.payload.external_ref_url,
        producedByGoalId: r.produced_by_goal_id,
        isShared: r.is_shared,
      })),
      links: graph.links.map((l) => ({
        methodId: l.method_id,
        resourceId: l.resource_id,
        role: l.role,
        isRequired: l.is_required,
      })),
      edges: graph.edges.map((e) => ({
        upstreamGoalId: e.upstream_goal_id,
        downstreamGoalId: e.downstream_goal_id,
        edgeType: e.edge_type,
      })),
    });
    downloadJson(`syz-export-${spaceId.slice(0, 8)}.json`, payload);
  }

  function handleExportSanitizedPattern(rootGoalId: string) {
    if (!graph) return;
    // Collect visible upstream ancestors + root
    const ids = new Set<string>([rootGoalId]);
    let changed = true;
    while (changed) {
      changed = false;
      for (const e of graph.edges) {
        if (ids.has(e.downstream_goal_id) && !ids.has(e.upstream_goal_id)) {
          ids.add(e.upstream_goal_id);
          changed = true;
        }
      }
    }
    const root = graph.goalsById.get(rootGoalId);
    const pattern = buildSanitizedPatternExport({
      patternTitle: root?.payload.title ?? "Syz pattern",
      goals: graph.goals
        .filter((g) => ids.has(g.id))
        .map((g) => ({
          id: g.id,
          title: g.payload.title,
          description: g.payload.description,
          intentContext: g.payload.intent_context,
          status: g.status,
          urgency: g.urgency,
          visibility: g.visibility,
        })),
      methods: graph.methods
        .filter((m) => ids.has(m.goal_id))
        .map((m) => ({
          id: m.id,
          goalId: m.goal_id,
          title: m.payload.title,
          description: m.payload.description,
          status: m.status,
          noResourceNeeded: m.no_resource_needed,
          estimatedMinutes: m.estimated_minutes,
          accessTags: m.payload.access_tags,
          skillTags: m.payload.skill_tags,
        })),
      resources: graph.resources.map((r) => ({
        id: r.id,
        title: r.payload.title,
        kind: r.kind,
        quantityLabel: r.payload.quantity_label,
        notes: r.payload.notes,
        producedByGoalId: r.produced_by_goal_id,
        isShared: r.is_shared,
      })),
      links: graph.links.map((l) => ({
        methodId: l.method_id,
        resourceId: l.resource_id,
        role: l.role,
        isRequired: l.is_required,
      })),
      edges: graph.edges
        .filter((e) => ids.has(e.upstream_goal_id) && ids.has(e.downstream_goal_id))
        .map((e) => ({
          upstreamGoalId: e.upstream_goal_id,
          downstreamGoalId: e.downstream_goal_id,
          edgeType: e.edge_type,
        })),
    });
    downloadJson(`syz-pattern-${rootGoalId.slice(0, 8)}.json`, pattern);
  }

  const canEdit = Boolean(space && space.role !== "observer");
  const canExport = Boolean(space && (space.role === "steward" || space.role === "coordinator"));
  const selectedGoal =
    (graph && (selectedGoalId ? graph.goalsById.get(selectedGoalId) : graph.goals[0])) || null;

  function requireScopeKeyring(
    visibility: "space" | "circle" | "restricted",
    circleId: string | null
  ): ScopeKeyring {
    if (!keyring) throw new Error("Space encryption key not loaded");
    if (visibility === "space" || !circleId) return keyring;
    const cRing = circleKeyrings.get(circleId);
    if (!cRing) throw new Error("Missing circle encryption key for this scope");
    return cRing;
  }

  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-20 border-b border-syz-border bg-syz-bg/90 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-3 px-4 py-3">
          <div className="flex min-w-0 items-center gap-3">
            <Button variant="ghost" className="px-2" onClick={onBack} aria-label="All spaces">
              <ArrowLeft className="h-4 w-4" />
            </Button>
            <SyzLogo className="h-7 w-7 shrink-0" />
            <div className="min-w-0">
              <h1 className="truncate text-sm font-semibold">
                {spaceInfo?.name ?? "Loading space..."}
              </h1>
              {space && (
                <p className="flex items-center gap-1.5 text-[11px] text-syz-muted">
                  <span>
                    E2EE · Epoch {space.current_key_epoch ?? 1} · {space.role}
                  </span>
                  <HelpTip content={SYZ_GLOSSARY.epoch} label="About encryption epochs" />
                </p>
              )}
            </div>
          </div>

          <div className="flex items-center gap-1">
            {space && !needsAlias && (
              <InfoTip content={SYZ_GLOSSARY.guide}>
                <Button
                  variant="ghost"
                  className="px-2 text-xs"
                  onClick={() =>
                    updateOnboarding((prev) => ({
                      ...prev,
                      phase: prev.phase === "checklist" && !prev.collapsed ? "welcome" : "checklist",
                      collapsed: false,
                    }))
                  }
                  aria-label="Open guide"
                >
                  <Compass className="h-4 w-4" />
                  <span className="hidden sm:inline">Guide</span>
                </Button>
              </InfoTip>
            )}
            {canExport && graph && (
              <InfoTip content="Export decrypted full space JSON (client-side; pseudonymous aliases only, no emails or keys).">
                <Button variant="ghost" className="px-2" onClick={handleFullExport} aria-label="Export JSON">
                  <Download className="h-4 w-4" />
                </Button>
              </InfoTip>
            )}
            <Button variant="ghost" className="px-2" onClick={onToggleTheme} aria-label="Toggle theme">
              {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>
            <Button variant="ghost" className="px-2" onClick={lockVault} aria-label="Lock vault">
              <Lock className="h-4 w-4" />
            </Button>
            <Button variant="ghost" className="px-2" onClick={signOut} aria-label="Sign out">
              <LogOut className="h-4 w-4" />
            </Button>
          </div>
        </div>

        <nav className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-4 pb-2" aria-label="Views">
          {TABS.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <InfoTip key={t.id} content={t.tip}>
                <button
                  type="button"
                  onClick={() => selectTab(t.id)}
                  className={`inline-flex shrink-0 items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                    active
                      ? "border border-syz-cyan/60 bg-syz-cyan/15 text-syz-cyanInk"
                      : "border border-transparent text-syz-muted hover:bg-syz-surface2 hover:text-syz-text"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {t.label}
                  {t.id === "members" && space && space.pending_approval_count > 0 && (
                    <Badge tone="amber" className="px-1.5 py-0 text-[10px]">
                      {space.pending_approval_count}
                    </Badge>
                  )}
                </button>
              </InfoTip>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-6xl space-y-5 px-4 py-6">
        {(isOffline || usingCachedOffline) && (
          <div className="flex items-center gap-2 rounded-xl border border-syz-amber/60 bg-syz-amber/10 px-4 py-2.5 text-xs text-syz-amberInk">
            <WifiOff className="h-4 w-4 shrink-0 text-syz-amber" />
            <span>
              <strong>Offline read-only mode.</strong> Viewing your cached encrypted snapshot
              (decrypted in memory only). Reconnect to save changes.
            </span>
          </div>
        )}

        {unreadCount > 0 && (
          <div className="flex items-center justify-between rounded-xl border border-syz-cyan/40 bg-syz-cyan/10 px-4 py-2 text-xs text-syz-cyanInk">
            <span>
              <strong>{unreadCount}</strong> update(s) recorded since your last visit.
            </span>
            <button
              type="button"
              onClick={() => setUnreadCount(0)}
              className="underline hover:opacity-80"
            >
              Dismiss
            </button>
          </div>
        )}

        {space && space.role === "steward" && space.active_steward_count === 1 && (
          <div className="flex items-start gap-2.5 rounded-xl border border-syz-amber/60 bg-syz-amber/10 px-4 py-3 text-xs text-syz-amberInk">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-syz-amber" />
            <div>
              <strong>Sole steward warning:</strong> Appoint a co-steward or export an offline Space
              Recovery Key under <strong>Members</strong> so a lost device cannot freeze this space.
            </div>
          </div>
        )}

        {keyError && (
          <Card className="border-syz-magenta/60 text-xs text-syz-magentaInk">{keyError}</Card>
        )}

        {needsAlias && keyring && (
          <Card className="space-y-3 border-syz-cyan/60">
            <h2 className="text-sm font-semibold">Choose your pseudonymous alias</h2>
            <p className="text-xs text-syz-muted">
              Your invite was approved and your Space Key is verified. Pick the encrypted display
              name other members of this space will see.
            </p>
            <form onSubmit={handleSaveAlias} className="flex flex-col gap-2 sm:flex-row">
              <Input
                value={newAlias}
                onChange={(e) => setNewAlias(e.target.value)}
                placeholder="e.g. River, Sam, Neighbour-4"
                required
              />
              <Button type="submit" disabled={savingAlias}>
                {savingAlias ? "Saving..." : "Save alias"}
              </Button>
            </form>
          </Card>
        )}

        {onboarding?.phase === "checklist" && space && !needsAlias && (
          <OnboardingChecklist
            steps={getOnboardingSteps(space.role, space.active_steward_count)}
            completedSteps={onboarding.completedSteps}
            collapsed={onboarding.collapsed}
            onToggleCollapsed={() =>
              updateOnboarding((prev) => ({ ...prev, collapsed: !prev.collapsed }))
            }
            onToggleStep={(stepId) =>
              updateOnboarding((prev) => {
                const exists = prev.completedSteps.includes(stepId);
                return {
                  ...prev,
                  completedSteps: exists
                    ? prev.completedSteps.filter((id) => id !== stepId)
                    : [...prev.completedSteps, stepId],
                };
              })
            }
            onJumpToStep={jumpToOnboardingStep}
            onReplayIntro={() => updateOnboarding((prev) => ({ ...prev, phase: "welcome" }))}
            onDismiss={() => updateOnboarding((prev) => ({ ...prev, phase: "dismissed" }))}
          />
        )}

        {tab === "ready" && graph && space && (
          <ReadyQueueView
            spaceId={spaceId}
            spaceName={spaceInfo?.name ?? "Syz"}
            myMembershipId={space.membership_id}
            canEdit={canEdit}
            isOffline={isOffline}
            graph={graph}
            onQuickCreateGoal={handleQuickCreateGoal}
            onOpenPasteModal={() => setShowPaste(true)}
            onSelectGoal={openGoal}
            onClaimMethod={async (methodId: string, status: ContributionStatus) => {
              const res = await api.contributions.upsert(spaceId, methodId, { status });
              if (status === "committed" || status === "completed") {
                markOnboardingStep("publish_or_commit");
              }
              await refreshGraph();
              return res.consumed_resources;
            }}
            onUpdateResourceStatus={async (resourceId: string, version: number, status: ResourceStatus) => {
              await api.resources.update(spaceId, resourceId, { expected_version: version, status });
              await refreshGraph();
            }}
          />
        )}

        {tab === "node" && graph && space && keyring && (
          selectedGoal ? (
            <NodeFocusView
              goal={selectedGoal}
              graph={graph}
              canEdit={canEdit}
              isOffline={isOffline}
              isSteward={space.role === "steward"}
              myMembershipId={space.membership_id}
              onSelectGoal={openGoal}
              onOpenObjections={() => {
                setShowObjections(true);
                markOnboardingStep("explore_governance");
              }}
              onOpenClone={() => setShowClone(true)}
              onExportPattern={() => handleExportSanitizedPattern(selectedGoal.id)}
              onPublishGoal={async () => {
                await api.goals.publish(spaceId, selectedGoal.id);
                markOnboardingStep("publish_or_commit");
                await refreshGraph();
              }}
              onTransitionStatus={async (status: GoalStatus) => {
                await api.goals.transitionStatus(spaceId, selectedGoal.id, status);
                await refreshGraph();
              }}
              onChangeUrgency={async (urgency: UrgencyLevel) => {
                await api.goals.update(spaceId, selectedGoal.id, {
                  expected_version: selectedGoal.version,
                  urgency,
                });
                await refreshGraph();
              }}
              onAddMethod={async (input: {
                title: string;
                status: MethodStatus;
                estimatedMinutes: number | null;
                noResourceNeeded: boolean;
                accessTags: string[];
              }) => {
                const mId = crypto.randomUUID();
                const scopeRing = requireScopeKeyring(selectedGoal.visibility, selectedGoal.circle_id);
                const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent("method", mId, {
                  title: input.title,
                  description: "",
                  access_tags: input.accessTags,
                  skill_tags: [],
                });
                await api.methods.create(spaceId, selectedGoal.id, {
                  method_id: mId,
                  status: input.status,
                  no_resource_needed: input.noResourceNeeded,
                  estimated_minutes: input.estimatedMinutes,
                  key_epoch: keyEpoch,
                  payload_ct_b64: toBase64(ciphertext),
                });
                markOnboardingStep("shape_method_using");
                await refreshGraph();
              }}
              onUpdateMethod={async (methodId, version, patch) => {
                await api.methods.update(spaceId, methodId, {
                  expected_version: version,
                  status: patch.status,
                  no_resource_needed: patch.noResourceNeeded,
                });
                await refreshGraph();
              }}
              onAddResource={async (
                methodId: string,
                input: { title: string; kind: ResourceKind; externalRefUrl?: string }
              ) => {
                const rId = crypto.randomUUID();
                const scopeRing = requireScopeKeyring(selectedGoal.visibility, selectedGoal.circle_id);
                const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent("resource", rId, {
                  title: input.title,
                  quantity_label: "",
                  external_ref_url: input.externalRefUrl,
                  notes: "",
                });
                await api.resources.create(spaceId, {
                  resource_id: rId,
                  scope_goal_id: selectedGoal.id,
                  kind: input.kind,
                  status: "needed",
                  key_epoch: keyEpoch,
                  payload_ct_b64: toBase64(ciphertext),
                });
                await api.methods.linkResource(spaceId, methodId, { resource_id: rId });
                await refreshGraph();
              }}
              onLinkExistingResource={async (methodId, resourceId) => {
                await api.methods.linkResource(spaceId, methodId, { resource_id: resourceId });
                await refreshGraph();
              }}
              onShareResource={async (resourceId, version) => {
                const res = graph.resourcesById.get(resourceId);
                if (!res) return;
                const { keyEpoch, ciphertext } = await keyring.encryptCurrent(
                  "resource",
                  resourceId,
                  res.payload
                );
                await api.resources.share(spaceId, resourceId, {
                  expected_version: version,
                  key_epoch: keyEpoch,
                  payload_ct_b64: toBase64(ciphertext),
                });
                markOnboardingStep("shape_method_using");
                await refreshGraph();
              }}
              onToggleResourceStatus={async (resourceId, version, next) => {
                await api.resources.update(spaceId, resourceId, {
                  expected_version: version,
                  status: next,
                });
                await refreshGraph();
              }}
              onPromoteResource={async (resourceId, goalTitle) => {
                const newGoalId = crypto.randomUUID();
                const res = graph.resourcesById.get(resourceId);
                const scopeRing =
                  res && res.payload_scope === "circle"
                    ? requireScopeKeyring("restricted", res.payload_scope_id)
                    : requireScopeKeyring("space", null);
                const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent("goal", newGoalId, {
                  title: goalTitle,
                  description: "",
                  intent_context: `Produces required USING for ${selectedGoal.payload.title}`,
                });
                await api.resources.promoteToGoal(spaceId, resourceId, {
                  new_goal_id: newGoalId,
                  key_epoch: keyEpoch,
                  goal_payload_ct_b64: toBase64(ciphertext),
                });
                await refreshGraph();
                openGoal(newGoalId);
              }}
              onAddUpstreamEdge={async (upstreamGoalId) => {
                await api.edges.create(spaceId, {
                  upstream_goal_id: upstreamGoalId,
                  downstream_goal_id: selectedGoal.id,
                  edge_type: "feeds",
                });
                await refreshGraph();
              }}
              onSoftDeleteGoal={async () => {
                const deletedId = selectedGoal.id;
                const deletedTitle = selectedGoal.payload.title;
                await api.goals.softDelete(spaceId, deletedId);
                setSelectedGoalId(null);
                setTab("ready");
                await refreshGraph();
                setUndoAction({
                  label: `Moved "${deletedTitle}" to trash.`,
                  onUndo: async () => {
                    await api.trash.restore(spaceId, "goal", deletedId);
                    await refreshGraph();
                    openGoal(deletedId);
                  },
                });
              }}
              onShredGoal={async () => {
                await api.goals.shred(spaceId, selectedGoal.id);
                setSelectedGoalId(null);
                setTab("ready");
                await refreshGraph();
              }}
            />
          ) : (
            <Card className="py-12 text-center text-xs text-syz-muted">
              No goal selected yet. Create a <strong>TO</strong> goal from the{" "}
              <button type="button" onClick={() => setTab("ready")} className="text-syz-cyan underline">
                Ready
              </button>{" "}
              tab.
            </Card>
          )
        )}

        {(tab === "syzygy" || tab === "galaxy") && graph && space && (
          <Suspense
            fallback={
              <Card className="flex h-[50vh] items-center justify-center text-xs text-syz-muted">
                Loading {tab === "syzygy" ? "Syzygy" : "Galaxy"} canvas…
              </Card>
            }
          >
            <SyzygyGalaxyCanvas
              mode={tab}
              graph={graph}
              myMembershipId={space.membership_id}
              theme={theme}
              onSelectGoal={openGoal}
            />
          </Suspense>
        )}

        {tab === "circles" && space && keyring && (
          <CirclesPanel
            space={space}
            keyring={keyring}
            circleKeyrings={circleKeyrings}
            rawEnvelopes={rawEnvelopes}
            onKeysChanged={refreshKeys}
            onOpenGoal={openGoal}
          />
        )}

        {tab === "members" && space && keyring && (
          <MembersPanel
            space={space}
            spaceInfo={spaceInfo}
            keyring={keyring}
            rawEnvelopes={rawEnvelopes}
            onKeysRotated={refreshKeys}
            onSpaceDeleted={onBack}
            onRecoveryKeyExported={() => markOnboardingStep("backup_steward")}
          />
        )}

        {!graph && !keyError && (tab === "ready" || tab === "node" || tab === "syzygy" || tab === "galaxy") && (
          <Card className="py-12 text-center text-xs text-syz-muted">
            Decrypting encrypted workspace…
          </Card>
        )}
      </main>

      {showObjections && space && keyring && selectedGoal && (
        <ObjectionDrawer
          space={space}
          goalId={selectedGoal.id}
          goalTitle={selectedGoal.payload.title}
          keyring={keyring}
          onClose={() => setShowObjections(false)}
        />
      )}

      {showClone && keyring && selectedGoal && (
        <CloneModal
          spaceId={spaceId}
          goalId={selectedGoal.id}
          keyring={keyring}
          onClose={() => setShowClone(false)}
          onCloned={async (newId) => {
            setShowClone(false);
            await refreshGraph();
            openGoal(newId);
          }}
        />
      )}

      {showPaste && (
        <PasteDraftModal
          onClose={() => setShowPaste(false)}
          onCreateDraft={handleCreateFromPaste}
        />
      )}

      <UndoToast action={undoAction} onDismiss={() => setUndoAction(null)} />

      {onboarding?.phase === "welcome" && space && !needsAlias && (
        <OnboardingWelcomeModal
          alias={myAlias}
          spaceName={spaceInfo?.name ?? null}
          onStartTour={() =>
            updateOnboarding((prev) => ({ ...prev, phase: "checklist", collapsed: false }))
          }
          onDismiss={() => updateOnboarding((prev) => ({ ...prev, phase: "dismissed" }))}
        />
      )}
    </div>
  );
}
