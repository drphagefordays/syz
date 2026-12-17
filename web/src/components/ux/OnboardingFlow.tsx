import * as Dialog from "@radix-ui/react-dialog";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronUp,
  CircleDot,
  Compass,
  GitBranch,
  ListChecks,
  Lock,
  Orbit,
  RotateCcw,
  ShieldCheck,
  X,
} from "lucide-react";
import { useState } from "react";
import type { OnboardingStepDef, OnboardingStepId } from "../../lib/onboarding.ts";
import { Badge, Button, Card } from "../ui/Primitives.tsx";
import { SyzLogo } from "../ui/SyzLogo.tsx";

const TOTAL_CARDS = 3;

export function OnboardingWelcomeModal({
  alias,
  spaceName,
  onStartTour,
  onDismiss,
}: {
  alias: string | null;
  spaceName: string | null;
  onStartTour: () => void;
  onDismiss: () => void;
}) {
  const [step, setStep] = useState(0);

  const greeting = alias?.trim() ? `Welcome, ${alias.trim()}` : "Welcome to this space";

  return (
    <Dialog.Root
      open
      onOpenChange={(next) => {
        if (!next) onDismiss();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/65 backdrop-blur-sm" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed left-1/2 top-1/2 z-50 flex max-h-[90vh] w-[calc(100%-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-2xl border border-syz-cyan/50 bg-syz-surface shadow-2xl focus:outline-none"
        >
          <Dialog.Title className="sr-only">Getting started with Syz</Dialog.Title>
        {/* Header */}
        <div className="flex items-center justify-between border-b border-syz-border px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <SyzLogo className="h-6 w-6" />
            <div className="flex items-center gap-1.5" aria-label={`Step ${step + 1} of ${TOTAL_CARDS}`}>
              {Array.from({ length: TOTAL_CARDS }).map((_, idx) => (
                <span
                  key={idx}
                  className={`h-1.5 rounded-full transition-all ${
                    idx === step
                      ? "w-5 bg-syz-cyan"
                      : idx < step
                        ? "w-2 bg-syz-cyan/50"
                        : "w-2 bg-syz-border"
                  }`}
                />
              ))}
              <span className="ml-1.5 text-[11px] text-syz-muted">
                {step + 1} of {TOTAL_CARDS}
              </span>
            </div>
          </div>
          <Button
            variant="ghost"
            className="px-2 py-1 text-xs"
            onClick={onDismiss}
            aria-label="Skip guide"
          >
            Skip
            <X className="h-3.5 w-3.5" />
          </Button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto px-5 py-6">
          {step === 0 && (
            <div className="space-y-4">
              <div className="inline-flex items-center gap-1.5 rounded-full border border-syz-cyan/40 bg-syz-cyan/10 px-3 py-1 text-[11px] font-medium text-syz-cyanInk">
                <ShieldCheck className="h-3.5 w-3.5 text-syz-cyan" />
                Private by default
              </div>
              <div className="space-y-1.5">
                <h2 className="text-xl font-semibold tracking-tight text-syz-text">{greeting}</h2>
                {spaceName && (
                  <p className="text-xs font-medium text-syz-cyan">{spaceName}</p>
                )}
              </div>
              <p className="text-sm leading-relaxed text-syz-muted">
                Everything you write here is encrypted on your device before it leaves your browser.
                Your alias belongs only to this space, and your vault locks automatically after a
                page refresh or 15 minutes of inactivity.
              </p>
              <div className="rounded-xl border border-syz-border bg-syz-bg p-3.5 text-xs">
                <p className="mb-2.5 flex items-center gap-1.5 font-medium text-syz-muted">
                  <Lock className="h-3.5 w-3.5 text-syz-cyan" />
                  Three visual cues used across the app:
                </p>
                <div className="grid gap-2 sm:grid-cols-3">
                  <div className="rounded-lg border-2 border-syz-cyan bg-syz-cyan/10 px-2.5 py-2 text-center text-syz-cyanInk">
                    <p className="font-semibold">Solid cyan</p>
                    <p className="text-[11px] opacity-85">Ready to act</p>
                  </div>
                  <div className="rounded-lg border-2 border-dotted border-syz-amber bg-syz-amber/10 px-2.5 py-2 text-center text-syz-amberInk">
                    <p className="font-semibold">Dotted amber</p>
                    <p className="text-[11px] opacity-85">Input (USING)</p>
                  </div>
                  <div className="rounded-lg border-2 border-dashed border-syz-magenta bg-syz-magenta/10 px-2.5 py-2 text-center text-syz-magentaInk">
                    <p className="font-semibold">Dashed magenta</p>
                    <p className="text-[11px] opacity-85">Blocked / held</p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {step === 1 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-xl font-semibold tracking-tight text-syz-text">
                  One building block: TO · BY · USING
                </h2>
                <p className="text-sm text-syz-muted">
                  Every item in Syz is built from the same three-part structure.
                </p>
              </div>

              <div className="space-y-2 text-xs">
                <div className="rounded-xl border-2 border-syz-cyan/70 bg-syz-bg p-3.5">
                  <div className="flex items-center gap-2">
                    <Badge tone="cyan">TO</Badge>
                    <span className="font-semibold text-syz-text">An outcome</span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-syz-muted">
                    Starts in <strong className="text-syz-text">Exploring</strong> (draft) while
                    you shape it, then moves to <strong className="text-syz-text">Executing</strong>{" "}
                    once scoped.
                  </p>
                </div>

                <div className="flex justify-center">
                  <span className="h-3 w-0.5 bg-syz-border" aria-hidden="true" />
                </div>

                <div className="rounded-xl border border-syz-border bg-syz-bg p-3.5">
                  <div className="flex items-center gap-2">
                    <Badge tone="neutral">BY</Badge>
                    <span className="font-semibold text-syz-text">One or more steps</span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-syz-muted">
                    Mark agreed steps <strong className="text-syz-text">Required (AND)</strong> or
                    park options side-by-side as{" "}
                    <strong className="text-syz-text">Alternative (OR)</strong>. Add optional
                    minutes and access tags.
                  </p>
                </div>

                <div className="flex justify-center">
                  <span className="h-3 w-0.5 bg-syz-border" aria-hidden="true" />
                </div>

                <div className="rounded-xl border-2 border-dotted border-syz-amber/80 bg-syz-amber/5 p-3.5">
                  <div className="flex items-center gap-2">
                    <Badge tone="amber">USING</Badge>
                    <span className="font-semibold text-syz-text">Inputs a step needs</span>
                  </div>
                  <p className="mt-1.5 leading-relaxed text-syz-muted">
                    Attach tools, consumables, artifacts, spaces, or external access references
                    (never raw passwords) — or check{" "}
                    <strong className="text-syz-text">No resource needed</strong>. Any missing item
                    can click <strong className="text-syz-cyan">Turn into TO</strong> to become its
                    own upstream goal.
                  </p>
                </div>
              </div>
            </div>
          )}

          {step === 2 && (
            <div className="space-y-4">
              <div className="space-y-1">
                <h2 className="text-xl font-semibold tracking-tight text-syz-text">
                  Four views, one calm habit
                </h2>
                <p className="text-sm text-syz-muted">
                  Zoom between what you can do now and how everything connects.
                </p>
              </div>

              <div className="grid gap-2.5 text-xs sm:grid-cols-2">
                <div className="rounded-xl border border-syz-border bg-syz-bg p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-syz-text">
                    <ListChecks className="h-3.5 w-3.5 text-syz-cyan" />
                    Ready
                  </p>
                  <p className="mt-1 leading-relaxed text-syz-muted">
                    Unblocked steps you can pick up right now, filtered by time, gaps, or search.
                  </p>
                </div>
                <div className="rounded-xl border border-syz-border bg-syz-bg p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-syz-text">
                    <CircleDot className="h-3.5 w-3.5 text-syz-cyan" />
                    Node
                  </p>
                  <p className="mt-1 leading-relaxed text-syz-muted">
                    Focus on one item with upstream blockers on the left and downstream on the
                    right.
                  </p>
                </div>
                <div className="rounded-xl border border-syz-border bg-syz-bg p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-syz-text">
                    <GitBranch className="h-3.5 w-3.5 text-syz-cyan" />
                    Syzygy
                  </p>
                  <p className="mt-1 leading-relaxed text-syz-muted">
                    Left-to-right dependency map showing what feeds or blocks what.
                  </p>
                </div>
                <div className="rounded-xl border border-syz-border bg-syz-bg p-3">
                  <p className="flex items-center gap-1.5 font-semibold text-syz-text">
                    <Orbit className="h-3.5 w-3.5 text-syz-cyan" />
                    Galaxy
                  </p>
                  <p className="mt-1 leading-relaxed text-syz-muted">
                    Zoomed-out overview sized by downstream impact to spot bottlenecks.
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-syz-cyan/40 bg-syz-cyan/10 px-3.5 py-3 text-xs leading-relaxed text-syz-cyanInk">
                <strong>A simple rhythm:</strong> start in <strong>Ready</strong>, keep rough ideas
                in <strong>Exploring</strong> until scoped, and use <strong>Copy briefing</strong>{" "}
                to share unclaimed steps in your group chat. Hover or tap any inline{" "}
                <strong>?</strong> icon for quick explanations.
              </div>
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between gap-2 border-t border-syz-border px-5 py-3.5">
          {step > 0 ? (
            <Button variant="ghost" className="px-3 py-1.5 text-xs" onClick={() => setStep(step - 1)}>
              <ArrowLeft className="h-3.5 w-3.5" />
              Back
            </Button>
          ) : (
            <Button variant="ghost" className="px-3 py-1.5 text-xs" onClick={onDismiss}>
              Explore on my own
            </Button>
          )}

          {step < TOTAL_CARDS - 1 ? (
            <Button className="px-4 py-1.5 text-xs" onClick={() => setStep(step + 1)}>
              Next
              <ArrowRight className="h-3.5 w-3.5" />
            </Button>
          ) : (
            <div className="flex items-center gap-2">
              <Button variant="secondary" className="px-3 py-1.5 text-xs" onClick={onDismiss}>
                Explore on my own
              </Button>
              <Button className="px-4 py-1.5 text-xs" onClick={onStartTour}>
                <Compass className="h-3.5 w-3.5" />
                Start quick tour
              </Button>
            </div>
          )}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function OnboardingChecklist({
  steps,
  completedSteps,
  collapsed,
  onToggleCollapsed,
  onToggleStep,
  onJumpToStep,
  onReplayIntro,
  onDismiss,
}: {
  steps: readonly OnboardingStepDef[];
  completedSteps: readonly OnboardingStepId[];
  collapsed: boolean;
  onToggleCollapsed: () => void;
  onToggleStep: (stepId: OnboardingStepId) => void;
  onJumpToStep: (stepId: OnboardingStepId) => void;
  onReplayIntro: () => void;
  onDismiss: () => void;
}) {
  const doneSet = new Set(completedSteps);
  const doneCount = steps.filter((s) => doneSet.has(s.id)).length;
  const allDone = steps.length > 0 && doneCount === steps.length;
  const pct = steps.length > 0 ? Math.round((doneCount / steps.length) * 100) : 0;

  return (
    <Card className="space-y-3 border-syz-cyan/40 bg-syz-surface/95 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <Compass className="h-4 w-4 shrink-0 text-syz-cyan" />
          <h2 className="text-xs font-semibold text-syz-text">
            {allDone ? "Tour complete" : "Getting started"}
          </h2>
          <Badge tone={allDone ? "emerald" : "cyan"} className="px-2 py-0 text-[10px]">
            {doneCount} / {steps.length}
          </Badge>
          <div
            className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-syz-surface2 sm:block"
            aria-hidden="true"
          >
            <div
              className={`h-full rounded-full transition-all ${
                allDone ? "bg-syz-emerald" : "bg-syz-cyan"
              }`}
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>

        <div className="flex items-center gap-1">
          <Button
            variant="ghost"
            className="px-2 py-1 text-[11px]"
            onClick={onReplayIntro}
          >
            <RotateCcw className="h-3 w-3" />
            Replay intro
          </Button>
          <Button
            variant="ghost"
            className="px-2 py-1 text-[11px]"
            onClick={onToggleCollapsed}
            aria-expanded={!collapsed}
            aria-label={collapsed ? "Expand getting started checklist" : "Collapse getting started checklist"}
          >
            {collapsed ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronUp className="h-3.5 w-3.5" />}
          </Button>
          <Button
            variant="ghost"
            className="px-2 py-1 text-[11px]"
            onClick={onDismiss}
            aria-label="Dismiss getting started checklist"
          >
            <X className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      {!collapsed &&
        (allDone ? (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-syz-emerald/40 bg-syz-emerald/10 px-3 py-2 text-xs text-syz-emeraldInk">
            <span>
              You&apos;re all set — reopen this guide anytime from the <strong>Guide</strong> button
              in the header.
            </span>
            <Button variant="secondary" className="px-2.5 py-1 text-[11px]" onClick={onDismiss}>
              Dismiss
            </Button>
          </div>
        ) : (
          <ul className="space-y-2">
            {steps.map((s) => {
              const done = doneSet.has(s.id);
              return (
                <li
                  key={s.id}
                  className={`flex flex-col gap-2 rounded-lg border px-3 py-2.5 text-xs transition sm:flex-row sm:items-center sm:justify-between ${
                    done
                      ? "border-syz-border/60 bg-syz-bg/50 opacity-75"
                      : "border-syz-border bg-syz-bg"
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    <button
                      type="button"
                      role="checkbox"
                      aria-checked={done}
                      onClick={() => onToggleStep(s.id)}
                      aria-label={done ? `Mark "${s.title}" incomplete` : `Mark "${s.title}" done`}
                      className="flex h-6 w-6 shrink-0 items-center justify-center rounded transition hover:bg-syz-surface2"
                    >
                      <span
                        className={`flex h-4 w-4 items-center justify-center rounded border transition ${
                          done
                            ? "border-syz-emerald bg-syz-emerald text-white dark:text-slate-950"
                            : "border-syz-border-strong"
                        }`}
                      >
                        {done && <Check className="h-3 w-3 stroke-[3]" />}
                      </span>
                    </button>
                    <div>
                      <p
                        className={`font-medium ${
                          done ? "text-syz-muted line-through" : "text-syz-text"
                        }`}
                      >
                        {s.title}
                      </p>
                      <p className="mt-0.5 text-[11px] leading-relaxed text-syz-muted">
                        {s.description}
                      </p>
                    </div>
                  </div>
                  {!done && (
                    <Button
                      variant="secondary"
                      className="shrink-0 self-start px-2.5 py-1 text-[11px] sm:self-center"
                      onClick={() => onJumpToStep(s.id)}
                    >
                      {s.ctaLabel}
                      <ArrowRight className="h-3 w-3" />
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        ))}
    </Card>
  );
}
