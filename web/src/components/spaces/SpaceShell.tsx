import { fromBase64, toBase64, type ScopeKeyring } from "@syz/crypto";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft,
  CircleDot,
  Compass,
  Download,
  GitBranch,
  History,
  ListChecks,
  Lock,
  LogOut,
  Moon,
  Orbit,
  ShieldAlert,
  Sparkles,
  Sun,
  Trash2,
  Users,
  WifiOff,
} from "lucide-react";
import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useState,
  type FormEvent,
} from "react";
import { api, ApiClientError } from "../../api/client.ts";
import type {
  ContributionStatus,
  DecryptedAliasPayload,
  DecryptedCirclePayload,
  DecryptedSpacePayload,
  GoalStatus,
  KeyEnvelopeDto,
  ResourceStatus,
  SpaceGraphSnapshotDto,
  SpaceSummaryDto,
  UrgencyLevel,
  VisibilityTier,
} from "../../api/types.ts";
import { useVault } from "../../crypto/session.tsx";
import {
  decryptGraphSnapshot,
  getEffectiveUpstreamGoalIds,
  type DecryptedGraph,
} from "../../domain/graph-state.ts";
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
import { ErrorBoundary } from "../ui/ErrorBoundary.tsx";
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  HelpTip,
  InfoTip,
  Input,
} from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";
import { CloneModal } from "../ux/CloneModal.tsx";
import { OnboardingChecklist, OnboardingWelcomeModal } from "../ux/OnboardingFlow.tsx";
import { PasteDraftModal } from "../ux/PasteDraftModal.tsx";
import { ActivityDrawer, TrashDrawer } from "../ux/SpaceDrawers.tsx";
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

function safeStorageGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeStorageSet(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // Ignore private browsing / quota errors
  }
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
    cacheSpaceSummary,
    readCachedSpaceSummary,
    wipeSpaceCache,
    lockVault,
    signOut,
    keyWarnings,
    dismissKeyWarning,
  } = useVault();
  const qc = useQueryClient();

  const initialGoalParam = new URLSearchParams(window.location.search).get("goal");
  const [tab, setTab] = useState<SpaceTab>(initialGoalParam ? "node" : "ready");
  const [selectedGoalId, setSelectedGoalId] = useState<string | null>(initialGoalParam);
  const [keyring, setKeyring] = useState<ScopeKeyring | null>(null);
  const [circleKeyrings, setCircleKeyrings] = useState<Map<string, ScopeKeyring>>(new Map());
  const [rawEnvelopes, setRawEnvelopes] = useState<KeyEnvelopeDto[]>([]);
  const [cachedSpace, setCachedSpace] = useState<SpaceSummaryDto | null>(null);
  const [spaceInfo, setSpaceInfo] = useState<DecryptedSpacePayload | null>(null);
  const [graph, setGraph] = useState<DecryptedGraph | null>(null);
  const [aliases, setAliases] = useState<Record<string, string>>({});
  const [decryptedCircles, setDecryptedCircles] = useState<
    { id: string; name: string; isRestricted: boolean; hasKey: boolean }[]
  >([]);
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
  const [showActivity, setShowActivity] = useState(false);
  const [showTrash, setShowTrash] = useState(false);
  const [confirmExport, setConfirmExport] = useState(false);
  const [undoAction, setUndoAction] = useState<UndoAction | null>(null);
  const [unreadCount, setUnreadCount] = useState<number>(0);

  const dismissUndo = useCallback(() => setUndoAction(null), []);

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

  // Keep selectedGoalId synced when the user navigates browser history with ?goal=
  useEffect(() => {
    const onPop = () => {
      const g = new URLSearchParams(window.location.search).get("goal");
      if (g) {
        setSelectedGoalId(g);
        setTab("node");
      }
    };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const syncGoalUrl = useCallback((goalId: string | null) => {
    try {
      const url = new URL(window.location.href);
      if (goalId) url.searchParams.set("goal", goalId);
      else url.searchParams.delete("goal");
      window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
    } catch {
      // Ignore
    }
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

  const membersQuery = useQuery({
    queryKey: ["memberships", spaceId],
    queryFn: () => api.memberships.list(spaceId),
    enabled: !isOffline,
  });

  const circlesQuery = useQuery({
    queryKey: ["circles", spaceId],
    queryFn: () => api.circles.list(spaceId),
    enabled: !isOffline,
  });

  // Cache / restore SpaceSummaryDto for offline PWA reloads
  useEffect(() => {
    if (spaceQuery.data) {
      setCachedSpace(spaceQuery.data);
      void cacheSpaceSummary(spaceQuery.data);
    } else if (isOffline || spaceQuery.isError) {
      let cancelled = false;
      void readCachedSpaceSummary(spaceId).then((hit) => {
        if (!cancelled && hit) setCachedSpace(hit);
      });
      return () => {
        cancelled = true;
      };
    }
  }, [spaceQuery.data, spaceQuery.isError, isOffline, spaceId, cacheSpaceSummary, readCachedSpaceSummary]);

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

  // "What changed since my last visit?" unread activity counter (update timestamp after fetch resolves)
  useEffect(() => {
    if (isOffline) return;
    let cancelled = false;
    const storageKey = `syz-last-visit-${spaceId}`;
    const lastVisit = safeStorageGet(storageKey);
    const nowIso = new Date().toISOString();
    if (lastVisit) {
      api.activity
        .list(spaceId, { since: lastVisit, limit: 100 })
        .then((events) => {
          if (cancelled) return;
          setUnreadCount(events.length);
          safeStorageSet(storageKey, nowIso);
        })
        .catch(() => {
          // Ignore transient error; keep lastVisit intact
        });
    } else {
      safeStorageSet(storageKey, nowIso);
    }
    return () => {
      cancelled = true;
    };
  }, [spaceId, isOffline]);

  const space = spaceQuery.data ?? cachedSpace;
  const needsAlias = Boolean(space && space.alias_ct_b64 === null);
  const membershipId = space?.membership_id ?? null;

  // Decrypt space header metadata
  useEffect(() => {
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
  }, [space, keyring, spaceId]);

  // Decrypt shared member aliases map for use across Ready, Node, Objections, Circles, Activity
  useEffect(() => {
    const members = membersQuery.data;
    if (!members || !keyring) return;
    let cancelled = false;
    (async () => {
      const next: Record<string, string> = {};
      await Promise.all(
        members.map(async (m) => {
          if (!m.alias_ct_b64) return;
          if (!m.key_epoch || !keyring.hasEpoch(m.key_epoch)) {
            next[m.id] = "(Encrypted — older epoch)";
            return;
          }
          try {
            const dec = await keyring.decryptEpoch<DecryptedAliasPayload>(
              "membership_alias",
              m.id,
              m.key_epoch,
              fromBase64(m.alias_ct_b64)
            );
            next[m.id] = dec.display_alias;
          } catch {
            next[m.id] = "(Unable to decrypt)";
          }
        })
      );
      if (!cancelled) setAliases(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [membersQuery.data, keyring]);

  // Decrypt circle titles for NodeFocusView scope selector
  useEffect(() => {
    const list = circlesQuery.data;
    if (!list || !keyring) return;
    let cancelled = false;
    (async () => {
      const next = await Promise.all(
        list.map(async (c) => {
          const ring = c.payload_scope === "circle" ? circleKeyrings.get(c.id) : keyring;
          let name = ring ? "(Missing epoch key)" : "(Missing circle key)";
          if (ring && ring.hasEpoch(c.key_epoch)) {
            try {
              const dec = await ring.decryptEpoch<DecryptedCirclePayload>(
                "circle",
                c.id,
                c.key_epoch,
                fromBase64(c.payload_ct_b64)
              );
              name = dec.name;
            } catch {
              name = "(Unable to decrypt)";
            }
          }
          return {
            id: c.id,
            name,
            isRestricted: c.is_restricted,
            hasKey: circleKeyrings.has(c.id),
          };
        })
      );
      if (!cancelled) setDecryptedCircles(next);
    })();
    return () => {
      cancelled = true;
    };
  }, [circlesQuery.data, keyring, circleKeyrings]);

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

  const hasKeyring = Boolean(keyring);
  // Initialize per-space onboarding once the user has chosen an alias (depends on membershipId, not object identity)
  useEffect(() => {
    if (!membershipId || needsAlias || !hasKeyring) {
      setOnboarding(null);
      return;
    }
    const existing = readOnboardingState(spaceId, membershipId);
    if (existing) {
      setOnboarding(existing);
    } else {
      const initial = createInitialOnboardingState();
      saveOnboardingState(spaceId, membershipId, initial);
      setOnboarding(initial);
    }
  }, [membershipId, needsAlias, hasKeyring, spaceId]);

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

  const runMutation = useCallback(
    async <T,>(fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof ApiClientError) {
          if (err.code === "KEY_EPOCH_STALE") {
            await refreshKeys();
            throw new Error(
              "The encryption key epoch rotated while you were editing. Your keys have been refreshed — please retry."
            );
          }
          if (err.code === "VERSION_CONFLICT") {
            await refreshGraph();
            throw new Error(
              "Someone else updated this item. The latest version has been loaded — please review and retry."
            );
          }
          if (err.status === 401) {
            lockVault();
            throw new Error("Your session expired. Please unlock or sign in again.");
          }
        }
        throw err;
      }
    },
    [refreshKeys, refreshGraph, lockVault]
  );

  const selectTab = useCallback(
    (next: SpaceTab) => {
      setTab(next);
      if (next !== "node") {
        syncGoalUrl(null);
      } else if (selectedGoalId) {
        syncGoalUrl(selectedGoalId);
      }
      if (next === "syzygy" || next === "galaxy") {
        markOnboardingStep("zoom_map");
      } else if (next === "circles") {
        markOnboardingStep("explore_governance");
      }
    },
    [markOnboardingStep, selectedGoalId, syncGoalUrl]
  );

  const openGoal = useCallback(
    (goalId: string) => {
      setSelectedGoalId(goalId);
      setTab("node");
      syncGoalUrl(goalId);
      markOnboardingStep("open_or_draft_goal");
    },
    [markOnboardingStep, syncGoalUrl]
  );

  const jumpToOnboardingStep = useCallback(
    (stepId: OnboardingStepId) => {
      switch (stepId) {
        case "open_or_draft_goal":
          selectTab("ready");
          break;
        case "shape_method_using":
          selectTab(graph && graph.goals.length > 0 ? "node" : "ready");
          break;
        case "publish_or_commit":
          selectTab("ready");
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
    if (!keyring || !space) return;
    setSavingAlias(true);
    try {
      await runMutation(async () => {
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
      });
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to save alias");
    } finally {
      setSavingAlias(false);
    }
  }

  async function handleQuickCreateGoal(title: string) {
    if (!keyring) return;
    await runMutation(async () => {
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
    });
  }

  async function handleCreateFromPaste(parsed: ParsedDraftTriad) {
    if (!keyring) return;
    try {
      await runMutation(async () => {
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

        if (parsed.methods.length > 0) {
          markOnboardingStep("shape_method_using");
        }
        await refreshGraph();
        openGoal(goalId);
      });
    } catch (err) {
      // Surface any partially created draft nodes instead of hiding them.
      await refreshGraph();
      throw err;
    }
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
        createdByAlias: aliases[g.created_by],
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
        claimantAliases: graph.contributions
          .filter((c) => c.method_id === m.id && c.status === "committed")
          .map((c) => aliases[c.membership_id] ?? c.membership_id.slice(0, 8)),
      })),
      resources: graph.resources.map((r) => ({
        id: r.id,
        title: r.payload.title,
        kind: r.kind,
        quantityLabel: r.payload.quantity_label,
        notes: r.payload.notes,
        externalRefUrl: r.payload.external_ref_url,
        custodianAlias: r.custodian_membership_id
          ? aliases[r.custodian_membership_id]
          : undefined,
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
    // Collect visible upstream ancestors + root across both explicit edges and produced_by_goal_id
    const ids = new Set<string>([rootGoalId]);
    const queue = [rootGoalId];
    while (queue.length > 0) {
      const cur = queue.shift()!;
      for (const up of getEffectiveUpstreamGoalIds(graph, cur)) {
        if (!ids.has(up)) {
          ids.add(up);
          queue.push(up);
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
    visibility: VisibilityTier,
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
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-3 gap-y-2 px-4 py-2.5 sm:flex-nowrap sm:py-3">
          <div className="flex min-w-0 flex-1 basis-[220px] items-center gap-2.5 sm:gap-3">
            <Button variant="ghost" className="shrink-0 px-2" onClick={onBack} aria-label="All spaces">
              <ArrowLeft className="h-4 w-4" />
            </Button>
            <SyzLogo className="h-7 w-7 shrink-0" />
            <div className="min-w-0 flex-1">
              <h1 className="truncate text-sm font-semibold">
                {spaceInfo?.name ?? "Loading space..."}
              </h1>
              {space && (
                <p className="flex items-center gap-1 whitespace-nowrap text-[11px] text-syz-muted">
                  <span className="truncate">
                    E2EE · Epoch {space.current_key_epoch ?? 1} · {space.role}
                  </span>
                  <HelpTip content={SYZ_GLOSSARY.epoch} label="About encryption epochs" />
                </p>
              )}
            </div>
          </div>

          <div className="ml-auto flex shrink-0 items-center gap-0.5 sm:gap-1">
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
            {space && !needsAlias && (
              <>
                <InfoTip content="View recent workspace activity">
                  <Button
                    variant="ghost"
                    className="px-2"
                    disabled={isOffline}
                    onClick={() => {
                      setShowActivity(true);
                      setUnreadCount(0);
                    }}
                    aria-label="Activity log"
                  >
                    <History className="h-4 w-4" />
                  </Button>
                </InfoTip>
                {canEdit && keyring && (
                  <InfoTip content="View or restore deleted items">
                    <Button
                      variant="ghost"
                      className="px-2"
                      disabled={isOffline}
                      onClick={() => setShowTrash(true)}
                      aria-label="Trash"
                    >
                      <Trash2 className="h-4 w-4" />
                    </Button>
                  </InfoTip>
                )}
              </>
            )}
            {canExport && graph && (
              <InfoTip content="Export decrypted full space JSON (client-side; pseudonymous aliases only, no emails or keys).">
                <Button
                  variant="ghost"
                  className="px-2"
                  onClick={() => setConfirmExport(true)}
                  aria-label="Export JSON"
                >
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

        <nav
          role="tablist"
          className="mx-auto flex max-w-6xl gap-1 overflow-x-auto px-4 pb-2"
          aria-label="Views"
        >
          {TABS.map((t) => {
            const Icon = t.icon;
            const active = tab === t.id;
            return (
              <InfoTip key={t.id} content={t.tip}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={active}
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
        {usingCachedOffline && graph && (
          <div className="flex items-center gap-2 rounded-xl border border-syz-amber/60 bg-syz-amber/10 px-4 py-2.5 text-xs text-syz-amberInk">
            <WifiOff className="h-4 w-4 shrink-0 text-syz-amber" />
            <span>
              <strong>Offline read-only mode.</strong> Viewing your cached encrypted snapshot
              (decrypted in memory only). Reconnect to save changes.
            </span>
          </div>
        )}
        {isOffline && !graph && (
          <div className="flex items-center gap-2 rounded-xl border border-syz-amber/60 bg-syz-amber/10 px-4 py-2.5 text-xs text-syz-amberInk">
            <WifiOff className="h-4 w-4 shrink-0 text-syz-amber" />
            <span>
              <strong>Offline.</strong> No cached encrypted snapshot is available for this space on
              this device yet.
            </span>
          </div>
        )}

        {unreadCount > 0 && (
          <div className="flex items-center justify-between gap-2 rounded-xl border border-syz-cyan/40 bg-syz-cyan/10 px-4 py-2 text-xs text-syz-cyanInk">
            <button
              type="button"
              onClick={() => {
                setShowActivity(true);
                setUnreadCount(0);
              }}
              className="text-left hover:underline"
            >
              <strong>{unreadCount >= 100 ? "100+" : unreadCount}</strong> update(s) recorded since
              your last visit — click to view activity.
            </button>
            <button
              type="button"
              onClick={() => setUnreadCount(0)}
              className="shrink-0 underline hover:opacity-80"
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
          <div role="alert">
            <Card className="border-syz-magenta/60 text-xs text-syz-magentaInk">{keyError}</Card>
          </div>
        )}

        {keyWarnings
          .filter((w) => w.spaceId === spaceId)
          .map((w) => (
            <div role="alert" key={w.id}>
              <Card className="flex items-start justify-between gap-3 border-syz-magenta/60 text-xs text-syz-magentaInk">
                <span>
                  <strong>Key security warning:</strong> {w.message}
                </span>
                <button
                  type="button"
                  className="shrink-0 underline"
                  onClick={() => dismissKeyWarning(w.id)}
                >
                  Dismiss
                </button>
              </Card>
            </div>
          ))}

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
                aria-label="Your pseudonymous alias"
                placeholder="e.g. River, Sam, Neighbour-4"
                required
              />
              <Button type="submit" disabled={savingAlias || isOffline}>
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
            aliases={aliases}
            onQuickCreateGoal={handleQuickCreateGoal}
            onOpenPasteModal={() => setShowPaste(true)}
            onSelectGoal={openGoal}
            onClaimMethod={async (methodId: string, status: ContributionStatus) =>
              runMutation(async () => {
                const res = await api.contributions.upsert(spaceId, methodId, { status });
                if (status === "committed" || status === "completed") {
                  markOnboardingStep("publish_or_commit");
                }
                await refreshGraph();
                return res.consumed_resources;
              })
            }
            onCompleteMethod={async (methodId: string, version: number) =>
              runMutation(async () => {
                await api.methods.update(spaceId, methodId, {
                  expected_version: version,
                  status: "completed",
                });
                markOnboardingStep("publish_or_commit");
                await refreshGraph();
              })
            }
            onUpdateResourceStatus={async (
              resourceId: string,
              version: number,
              status: ResourceStatus
            ) =>
              runMutation(async () => {
                await api.resources.update(spaceId, resourceId, {
                  expected_version: version,
                  status,
                });
                await refreshGraph();
              })
            }
          />
        )}

        {tab === "node" && graph && space && keyring && (
          selectedGoal ? (
            <NodeFocusView
              key={selectedGoal.id}
              goal={selectedGoal}
              graph={graph}
              circles={decryptedCircles}
              aliases={aliases}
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
              onPublishGoal={async () =>
                runMutation(async () => {
                  await api.goals.publish(spaceId, selectedGoal.id);
                  markOnboardingStep("publish_or_commit");
                  await refreshGraph();
                })
              }
              onTransitionStatus={async (status: GoalStatus) =>
                runMutation(async () => {
                  await api.goals.transitionStatus(spaceId, selectedGoal.id, status);
                  await refreshGraph();
                })
              }
              onChangeUrgency={async (urgency: UrgencyLevel) =>
                runMutation(async () => {
                  await api.goals.update(spaceId, selectedGoal.id, {
                    expected_version: selectedGoal.version,
                    urgency,
                  });
                  await refreshGraph();
                })
              }
              onUpdateGoal={async (input) =>
                runMutation(async () => {
                  const scopeRing = requireScopeKeyring(
                    selectedGoal.visibility,
                    selectedGoal.circle_id
                  );
                  const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent(
                    "goal",
                    selectedGoal.id,
                    {
                      title: input.title,
                      description: input.description,
                      intent_context: input.intentContext,
                    }
                  );
                  await api.goals.update(spaceId, selectedGoal.id, {
                    expected_version: selectedGoal.version,
                    key_epoch: keyEpoch,
                    payload_ct_b64: toBase64(ciphertext),
                    due_at: input.dueAt,
                  });
                  await refreshGraph();
                })
              }
              onChangeGoalVisibility={async (visibility, circleId) =>
                runMutation(async () => {
                  // Ensure we hold the current ring so we never re-encrypt placeholder titles.
                  requireScopeKeyring(selectedGoal.visibility, selectedGoal.circle_id);
                  const targetRing = requireScopeKeyring(visibility, circleId);
                  const goalMethods = graph.methods.filter((m) => m.goal_id === selectedGoal.id);
                  const localRes = graph.resources.filter(
                    (r) => !r.is_shared && r.scope_goal_id === selectedGoal.id
                  );
                  const gEnc = await targetRing.encryptCurrent(
                    "goal",
                    selectedGoal.id,
                    selectedGoal.payload
                  );
                  const mEncs = await Promise.all(
                    goalMethods.map(async (m) => {
                      const enc = await targetRing.encryptCurrent("method", m.id, m.payload);
                      return { id: m.id, payload_ct_b64: toBase64(enc.ciphertext) };
                    })
                  );
                  const rEncs = await Promise.all(
                    localRes.map(async (r) => {
                      const enc = await targetRing.encryptCurrent("resource", r.id, r.payload);
                      return { id: r.id, payload_ct_b64: toBase64(enc.ciphertext) };
                    })
                  );
                  // Trashed steps/resources of this goal must move to the new key too,
                  // otherwise restoring them later would expose (or lose) their content.
                  const trashed = (await api.trash.list(spaceId)).filter(
                    (t) => t.entity_type !== "goal" && t.parent_goal_id === selectedGoal.id
                  );
                  for (const t of trashed) {
                    const srcRing = requireScopeKeyring(
                      t.payload_scope === "space" ? "space" : "circle",
                      t.payload_scope === "space" ? null : t.payload_scope_id
                    );
                    const plain = await srcRing.decryptEpoch<unknown>(
                      t.entity_type,
                      t.id,
                      t.key_epoch,
                      fromBase64(t.payload_ct_b64)
                    );
                    const enc = await targetRing.encryptCurrent(t.entity_type, t.id, plain);
                    const entry = { id: t.id, payload_ct_b64: toBase64(enc.ciphertext) };
                    if (t.entity_type === "method") mEncs.push(entry);
                    else rEncs.push(entry);
                  }
                  await api.circles.changeGoalVisibility(spaceId, selectedGoal.id, {
                    visibility,
                    circle_id: circleId,
                    key_epoch: gEnc.keyEpoch,
                    goal_payload_ct_b64: toBase64(gEnc.ciphertext),
                    methods: mEncs,
                    local_resources: rEncs,
                    contribution_notes: [],
                    expected_version: selectedGoal.version,
                  });
                  await refreshGraph();
                })
              }
              onAddMethod={async (input) =>
                runMutation(async () => {
                  const mId = crypto.randomUUID();
                  const scopeRing = requireScopeKeyring(
                    selectedGoal.visibility,
                    selectedGoal.circle_id
                  );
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
                })
              }
              onUpdateMethod={async (methodId, version, patch) =>
                runMutation(async () => {
                  const existing = graph.methods.find((m) => m.id === methodId);
                  let payloadFields: { key_epoch?: number; payload_ct_b64?: string } = {};
                  if (
                    existing &&
                    (patch.title !== undefined ||
                      patch.description !== undefined ||
                      patch.accessTags !== undefined)
                  ) {
                    const scopeRing = requireScopeKeyring(
                      selectedGoal.visibility,
                      selectedGoal.circle_id
                    );
                    const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent(
                      "method",
                      methodId,
                      {
                        title: patch.title ?? existing.payload.title,
                        description: patch.description ?? existing.payload.description,
                        access_tags: patch.accessTags ?? existing.payload.access_tags,
                        skill_tags: existing.payload.skill_tags,
                      }
                    );
                    payloadFields = { key_epoch: keyEpoch, payload_ct_b64: toBase64(ciphertext) };
                  }
                  await api.methods.update(spaceId, methodId, {
                    expected_version: version,
                    status: patch.status,
                    no_resource_needed: patch.noResourceNeeded,
                    estimated_minutes: patch.estimatedMinutes,
                    capacity_min: patch.capacityMin,
                    capacity_max: patch.capacityMax,
                    ...payloadFields,
                  });
                  await refreshGraph();
                })
              }
              onDeleteMethod={async (methodId) =>
                runMutation(async () => {
                  const existing = graph.methods.find((m) => m.id === methodId);
                  await api.methods.softDelete(spaceId, methodId);
                  await refreshGraph();
                  setUndoAction({
                    label: `Moved step "${existing?.payload.title ?? "method"}" to trash.`,
                    onUndo: async () => {
                      await api.trash.restore(spaceId, "method", methodId);
                      await refreshGraph();
                    },
                  });
                })
              }
              onClaimMethod={async (methodId, status) =>
                runMutation(async () => {
                  await api.contributions.upsert(spaceId, methodId, { status });
                  if (status === "committed" || status === "completed") {
                    markOnboardingStep("publish_or_commit");
                  }
                  await refreshGraph();
                })
              }
              onAddResource={async (methodId, input) =>
                runMutation(async () => {
                  const rId = crypto.randomUUID();
                  const scopeRing = requireScopeKeyring(
                    selectedGoal.visibility,
                    selectedGoal.circle_id
                  );
                  const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent("resource", rId, {
                    title: input.title,
                    quantity_label: input.quantityLabel ?? "",
                    external_ref_url: input.externalRefUrl,
                    notes: input.notes ?? "",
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
                  markOnboardingStep("shape_method_using");
                  await refreshGraph();
                })
              }
              onUpdateResource={async (resourceId, version, input) =>
                runMutation(async () => {
                  const existing = graph.resourcesById.get(resourceId);
                  const ring =
                    existing && !existing.is_shared && existing.payload_scope === "circle"
                      ? requireScopeKeyring("restricted", existing.payload_scope_id)
                      : keyring;
                  const { keyEpoch, ciphertext } = await ring.encryptCurrent(
                    "resource",
                    resourceId,
                    {
                      title: input.title,
                      quantity_label: input.quantityLabel,
                      notes: input.notes,
                      external_ref_url: input.externalRefUrl,
                    }
                  );
                  await api.resources.update(spaceId, resourceId, {
                    expected_version: version,
                    kind: input.kind,
                    status: input.status,
                    key_epoch: keyEpoch,
                    payload_ct_b64: toBase64(ciphertext),
                  });
                  await refreshGraph();
                })
              }
              onDeleteResource={async (resourceId) =>
                runMutation(async () => {
                  const existing = graph.resourcesById.get(resourceId);
                  await api.resources.softDelete(spaceId, resourceId);
                  await refreshGraph();
                  setUndoAction({
                    label: `Moved "${existing?.payload.title ?? "resource"}" to trash.`,
                    onUndo: async () => {
                      await api.trash.restore(spaceId, "resource", resourceId);
                      await refreshGraph();
                    },
                  });
                })
              }
              onUnlinkResource={async (methodId, resourceId) =>
                runMutation(async () => {
                  await api.methods.unlinkResource(spaceId, methodId, resourceId);
                  await refreshGraph();
                })
              }
              onLinkExistingResource={async (methodId, resourceId) =>
                runMutation(async () => {
                  await api.methods.linkResource(spaceId, methodId, { resource_id: resourceId });
                  await refreshGraph();
                })
              }
              onShareResource={async (resourceId, version) =>
                runMutation(async () => {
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
                })
              }
              onToggleResourceStatus={async (resourceId, version, next) =>
                runMutation(async () => {
                  await api.resources.update(spaceId, resourceId, {
                    expected_version: version,
                    status: next,
                  });
                  await refreshGraph();
                })
              }
              onPromoteResource={async (resourceId, goalTitle) =>
                runMutation(async () => {
                  const newGoalId = crypto.randomUUID();
                  const res = graph.resourcesById.get(resourceId);
                  const scopeRing =
                    res && res.payload_scope === "circle"
                      ? requireScopeKeyring("restricted", res.payload_scope_id)
                      : requireScopeKeyring("space", null);
                  const { keyEpoch, ciphertext } = await scopeRing.encryptCurrent(
                    "goal",
                    newGoalId,
                    {
                      title: goalTitle,
                      description: "",
                      intent_context: `Produces required USING for ${selectedGoal.payload.title}`,
                    }
                  );
                  await api.resources.promoteToGoal(spaceId, resourceId, {
                    new_goal_id: newGoalId,
                    key_epoch: keyEpoch,
                    goal_payload_ct_b64: toBase64(ciphertext),
                  });
                  await refreshGraph();
                  openGoal(newGoalId);
                })
              }
              onAddUpstreamEdge={async (upstreamGoalId) =>
                runMutation(async () => {
                  await api.edges.create(spaceId, {
                    upstream_goal_id: upstreamGoalId,
                    downstream_goal_id: selectedGoal.id,
                    edge_type: "feeds",
                  });
                  await refreshGraph();
                })
              }
              onDeleteEdge={async (edgeId) =>
                runMutation(async () => {
                  await api.edges.delete(spaceId, edgeId);
                  await refreshGraph();
                })
              }
              onSoftDeleteGoal={async () =>
                runMutation(async () => {
                  const deletedId = selectedGoal.id;
                  const deletedTitle = selectedGoal.payload.title;
                  await api.goals.softDelete(spaceId, deletedId);
                  setSelectedGoalId(null);
                  selectTab("ready");
                  await refreshGraph();
                  setUndoAction({
                    label: `Moved "${deletedTitle}" to trash.`,
                    onUndo: async () => {
                      await api.trash.restore(spaceId, "goal", deletedId);
                      await refreshGraph();
                      openGoal(deletedId);
                    },
                  });
                })
              }
              onShredGoal={async () =>
                runMutation(async () => {
                  await api.goals.shred(spaceId, selectedGoal.id);
                  setSelectedGoalId(null);
                  selectTab("ready");
                  await refreshGraph();
                })
              }
            />
          ) : (
            <Card className="py-12 text-center text-xs text-syz-muted">
              No goal selected yet. Create a <strong>TO</strong> goal from the{" "}
              <button
                type="button"
                onClick={() => selectTab("ready")}
                className="text-syz-cyan underline"
              >
                Ready
              </button>{" "}
              tab.
            </Card>
          )
        )}

        {(tab === "syzygy" || tab === "galaxy") && graph && space && (
          <ErrorBoundary
            title="Could not display the graph canvas"
            onReset={() => selectTab("ready")}
          >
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
          </ErrorBoundary>
        )}

        {tab === "circles" && space && keyring && (
          <CirclesPanel
            space={space}
            keyring={keyring}
            circleKeyrings={circleKeyrings}
            rawEnvelopes={rawEnvelopes}
            aliases={aliases}
            isOffline={isOffline}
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
            isOffline={isOffline}
            onKeysRotated={refreshKeys}
            onSpaceDeleted={async () => {
              await wipeSpaceCache(spaceId);
              await qc.invalidateQueries({ queryKey: ["spaces"] });
              onBack();
            }}
            onRecoveryKeyExported={() => markOnboardingStep("backup_steward")}
          />
        )}

        {!graph &&
          !keyError &&
          !isOffline &&
          (tab === "ready" || tab === "node" || tab === "syzygy" || tab === "galaxy") && (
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
          isNonSpaceGoal={selectedGoal.visibility !== "space"}
          isOffline={isOffline}
          aliases={aliases}
          keyring={keyring}
          onClose={() => setShowObjections(false)}
        />
      )}

      {showClone && keyring && selectedGoal && (
        <CloneModal
          spaceId={spaceId}
          goalId={selectedGoal.id}
          keyring={keyring}
          circleKeyrings={circleKeyrings}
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

      <ActivityDrawer
        open={showActivity}
        onOpenChange={setShowActivity}
        spaceId={spaceId}
        aliases={aliases}
        onOpenGoal={openGoal}
      />

      {keyring && space && (
        <TrashDrawer
          open={showTrash}
          onOpenChange={setShowTrash}
          spaceId={spaceId}
          keyring={keyring}
          circleKeyrings={circleKeyrings}
          isSteward={space.role === "steward"}
          isOffline={isOffline}
          onChanged={refreshGraph}
        />
      )}

      <ConfirmDialog
        open={confirmExport}
        onOpenChange={setConfirmExport}
        title="Export unencrypted JSON?"
        description="This downloads a plaintext JSON file containing all decrypted goals, methods, resources, notes, and pseudonymous aliases that you can read. It contains no emails or encryption keys, but anyone with the file can read its contents."
        confirmLabel="Download plaintext JSON"
        variant="primary"
        onConfirm={() => {
          handleFullExport();
          setConfirmExport(false);
        }}
      />

      <UndoToast action={undoAction} onDismiss={dismissUndo} />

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
