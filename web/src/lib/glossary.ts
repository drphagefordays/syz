export const SYZ_GLOSSARY = {
  syz: "From syzygy: the straight-line alignment of three celestial bodies — mirroring TO / BY / USING and the three circle types.",
  TO: "Goal: the shared intent or outcome this node serves.",
  BY: "Method: a concrete step toward the goal. Active steps are all required (AND); proposed alternatives sit beside them (OR) until adopted.",
  USING:
    "Input: a tool, consumable, artifact, space, general need, or access reference. Never store raw passwords or PINs.",
  ready: "Ready Queue: unblocked steps you can pick up right now, filtered by time, gaps, and local search.",
  node: "Node View: focus on one TO / BY / USING item with upstream blockers on the left and downstream outcomes on the right.",
  syzygy: "Syzygy View: left-to-right dependency flow showing how shared or produced inputs and upstream goals connect.",
  galaxy: "Galaxy View: zoomed-out overview of goals sized by downstream impact to spot high-leverage blockers.",
  circles:
    "Sociocratic circles: Crew (execution), Community of Practice (shared standards), and Council (strategic alignment).",
  crew: "Crew (Functional Circle): people coordinating together on immediate day-to-day execution.",
  cop: "Community of Practice (Standardizing Circle): maintains shared tools, standards, and repeatable practices.",
  council: "Council (Strategic Circle): aligns overarching direction and resolves cross-group friction.",
  exploring: "Exploring (draft): open for collaborative scoping before every TO / BY / USING part is filled in.",
  executing: "Executing (active): published and actionable with required BY steps and USING inputs (or 'No resource needed').",
  completed: "Completed: outcome confirmed; any produced USING item can be marked available for downstream work.",
  hibernating: "Hibernating: paused or shelved to keep the Ready queue calm without losing history.",

  // Auth & Vault
  passphrase:
    "Optional fallback password (12+ characters) that also wraps your encryption key, for browsers whose Passkey cannot unlock the vault (no PRF support). A Passkey or your 256-bit recovery key is stronger: a passphrase is only as strong as what you type, so use a long, unique one.",
  recoveryKey:
    "Your only fallback if you lose your Passkey device. Syz stores no email or password and cannot reset your encryption key.",
  safetyCode:
    "Compare these 6 groups of digits with your steward over a separate channel (voice, in person, or encrypted chat) before they approve your key wrap.",
  mutualCode:
    "Symmetric fingerprint derived from both members' public keys for this space. Matching digits confirm no key was swapped in transit.",
  epoch:
    "Encryption key version (K1, K2, ...). Every title, description, and alias is encrypted on your device under the current epoch; only IDs and dependency edges remain plaintext for routing.",

  // Spaces & Membership
  createSpace:
    "Generates a fresh Space Key in your browser. Titles, notes, and aliases are padded and encrypted before leaving your device.",
  joinInvite:
    "Invite links are single-use. Claiming holds your request in pending approval until a steward verifies your safety code and wraps the Space Key for you.",
  oneTimeInvite:
    "Creates a single-use link valid for one person. The steward label is encrypted so only existing stewards can tell who the link was made for.",
  historyFromToday:
    "When checked, the new member receives only the current key epoch and cannot decrypt payloads still encrypted under older epochs.",
  rotateEpoch:
    "Generates a brand-new Space Key for active members only. Use this after removing someone so they cannot decrypt future edits.",
  pruneEpochs:
    "Re-encrypts space metadata under the latest epoch and deletes older key envelopes that no remaining active record references.",
  spaceRecoveryKey:
    "Exports an encrypted offline bundle of your space keys. Keep the downloaded file and its decryption key in two separate safe places.",
  deleteSpace:
    "Permanently removes this space and all its records. When 2 or more stewards are active, two distinct stewards must cosign.",

  // Ready & Paste
  pasteNotes:
    "Parses plain bullet lines or TO: / BY: / USING: prefixes 100% locally in your browser — nothing is sent to a server or AI before encryption.",
  queueFilters:
    "Ready steps shows unblocked, Executing actions. Needs scoping lists Exploring drafts. Blocked gathers items waiting on inputs, upstream goals, or objections.",
  gapsOnly:
    "Shows only steps with fewer committed people than their minimum needed capacity.",
  copyBriefing:
    "Copies a plain-text summary of unclaimed ready steps and blockers for pasting into external chat. Restricted circles are excluded by default; OS clipboards sit outside E2EE.",

  // Node Focus & Actions
  upstream:
    "Goals or produced inputs that feed into this node. Unfinished upstream items (including linked Exploring drafts) hold this node as Blocked upstream.",
  downstream:
    "Goals that depend on this node (directly or via a USING resource this node produces). Higher counts raise downstream impact in Galaxy view.",
  urgency:
    "Sets the default review timebox for blocking Paramount Objections: Normal (72h), Time-sensitive (48h), or Urgent (24h, plus immediate 2-steward dissent override).",
  noResourceNeeded:
    "Marks this BY step as requiring no external USING input so the goal can pass Publish to Executing.",
  shareResource:
    "Re-encrypts this local USING item under the Space Key so other goals in the space can reuse it via '+ Reuse shared'.",
  promoteResource:
    "Creates a new upstream TO goal (in Exploring) whose completion produces this missing USING item.",
  cloneSubgraph:
    "Copies this goal and any checked upstream dependencies locally under new IDs. Shared durable tools are reused; consumables reset to needed; claims and objections reset.",
  exportPattern:
    "Downloads a sanitized JSON template of this visible upstream subgraph, omitting member identities, aliases, and restricted items.",
  shredGoal:
    "Delete (undoable) moves the goal to trash with a 30-second Undo bar. Shred now permanently erases it and its unshared local resources immediately.",

  // Canvas & Governance
  canvasLegend:
    "Solid cyan = ready; dotted amber = shared or produced USING input; dashed magenta = blocked or objection-held. Dashed lock cards hide restricted upstream circles you are not a member of.",
  objections:
    "Questions and Concerns never block work. A Paramount Objection pauses the node until resolved, withdrawn, or overridden by 2-steward recorded dissent (when overdue or urgent). Non-stewards are capped at 5 open Paramount Objections.",
  objectionCategory:
    "Auto-routes the item when unassigned or escalated: Local → Crew, Technical → Community of Practice, Strategic → Council.",
  createCircle:
    "Organizes dedicated subgroups and objection routing. Keep the circle list small and add one only when coordination or escalation needs it.",
  restrictedCircle:
    "Encrypts the circle's name and scoped items under a separate Circle Key. Non-members only see an anonymous 'Blocked by a restricted dependency' placeholder when it blocks visible work.",
  guide: "Open or replay the getting-started guide for this space.",
} as const;
