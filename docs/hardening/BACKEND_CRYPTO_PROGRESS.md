# Backend & Crypto Hardening — Progress / Handoff

Source: Gemini `codebase_evaluation_plan.pdf` (audit of commit `0803e6b`), backend + crypto pillars only.
Plan doc (verdicts, severities, sources): https://claude.ai/artifact/7vu4fgU7iP3AWEKnFhRNZj
Branch: `claude/project-thread-7mjjsy`. A separate agent works on UI/UX: do NOT edit
`web/src/components/**` (except where listed under Handoffs, and only by that agent).

## How to resume
1. `service postgresql start` (or `docker compose up -d postgres`), create superuser `syz_admin`
   and db `syz`, run `server/scripts/init-roles.sh` (or `.sql` before Phase 4 lands).
2. `cd server && DATABASE_URL=postgres://syz_app:<pw>@127.0.0.1:5432/syz SYZ_MIGRATION_DATABASE_URL=postgres://syz_admin:<pw>@127.0.0.1:5432/syz cargo test`
3. `pnpm --filter @syz/crypto test && pnpm --filter @syz/web typecheck && pnpm --filter @syz/web test`
4. Pick the first unchecked item below. Commit + push after each item.

## Status (✓ done, ✱ in progress, ○ todo)

### Phase 1 — server isolation, governance, destructive actions (`migrations/0005_security_fixes.sql`)
- ○ H5 steward quorum: promote_steward approval, steward invites/approvals gated, only active-steward votes count, lock + cleanup, demote binds new_role
- ○ C2 + new: composite (space_id,id) keys/FKs; validate client circle/membership ids (approve, invites, objections, circle members)
- ○ C8 purge only trashed items, steward-or-creator; C5 objection delete author-only; H7 shred/purge dependents first
- ○ C3/C4/H1 SECURITY DEFINER envelope delete / list-mine (revoked signer) / prune-all-tables; circle envelopes need circle membership
- ○ C1 scoped activity events + backfill
- ○ C7/H4 objection target check, circle pinning, state machine, author-only edits, due bounds, payload_scope column
- ○ H2/H13 rotation recipients exact set; envelope field validation everywhere
- ○ H14/H10/H6/H11 lifecycle, double-option, restore checks, helper space assertions

### Phase 2 — HTTP integration tests (`server/tests/http_security.rs`)
- ○ harness (oneshot router, session cookies via direct SQL)
- ○ one test per exploit above

### Phase 3 — crypto (`packages/crypto`, `web/src/crypto/session.tsx`, `web/src/domain/graph-state.ts`)
- ○ pin store + signer/self-key verification + key-change alerts (C-1/H-1)
- ○ envelope context validation, skip-and-flag, epoch rollback detection (H-2)
- ○ passphrase backup v2 (PBKDF2 600k, versioned, NFC), HKDF IKM >= 32, restored pubkeys == server (H-7/H-5/H-6)
- ○ computeSafetyNumberV2 (Signal-style) (M-9)
- ○ vault hygiene: per-user snapshot key, lock/sign-out ordering, payload cap, no spaceKeyring fallback (M-7/H-9/L-4/L-2/H-4)

### Phase 4 — ops
- ○ init-roles.sh + compose password passthrough; `migrate` subcommand/service; startup role assertion (C9/H12)
- ○ headers, JSON 404 API fallback, Origin check, __Host- cookie, rate limit, challenge consume, cleanup task, statement timeout, SQLSTATE mapping, SIGTERM
- ○ CI: no lockfile fallbacks, read-only permissions

## Handoffs (UI files — for the UI agent / final polish)
See the plan doc "Handoffs" table. Filled in as items land.

## Log
- (entries appended per commit)
