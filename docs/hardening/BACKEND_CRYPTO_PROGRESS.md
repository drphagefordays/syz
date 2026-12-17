# Backend & Crypto Hardening — Progress / Handoff

Source: Gemini `codebase_evaluation_plan.pdf` (audit of commit `0803e6b`), backend + crypto pillars.
Plan doc (verdicts, severities, sources): https://claude.ai/artifact/7vu4fgU7iP3AWEKnFhRNZj
Branch: `claude/project-thread-7mjjsy`. Per-finding status, fix and covering test:
[`FINDINGS.md`](FINDINGS.md).

## How to verify
1. `service postgresql start` (or `docker compose up -d postgres`), superuser + db `syz`, then
   `SYZ_APP_DB_PASSWORD=<pw> POSTGRES_USER=<su> POSTGRES_DB=syz server/scripts/init-roles.sh`.
2. `cd server && DATABASE_URL=postgres://syz_app:<pw>@127.0.0.1:5432/syz SYZ_MIGRATION_DATABASE_URL=postgres://<su>:<pw>@127.0.0.1:5432/syz cargo test --locked`
   and `cargo clippy --all-targets -- -D warnings`.
3. `pnpm --filter @syz/crypto typecheck && pnpm --filter @syz/crypto test`
4. `pnpm --filter @syz/web test && pnpm --filter @syz/web typecheck && pnpm --filter @syz/web lint && pnpm --filter @syz/web build`
5. Run the server (or `docker compose --profile full up --build -d`) and `node e2e/audit-ux.mjs`
   (needs `playwright-core`; `SYZ_URL`, `SYZ_BROWSER_PATH`). Delete the synthetic users/spaces it prints.

## Status
- ✓ Phase 1 — server isolation, governance, destructive actions (migrations 0005, 0006)
- ✓ Phase 2 — HTTP exploit tests (`server/tests/http_security.rs`, 27 tests)
- ✓ Phase 3 — crypto library v2 formats and vault trust checks (`packages/crypto`, `web/src/crypto/session.tsx`)
- ✓ Phase 4 — ops: init-roles.sh, migrate step, runtime role assertion, CSRF, cookies, headers,
  rate limits, pinned images/actions, CI audit job

## Deploy notes
- Compose now runs a one-shot `migrate` service before `app`; `app` no longer gets the owner URL.
- `SYZ_APP_DB_PASSWORD` must be set. An existing Postgres volume keeps the old `syz_app`
  password; if you change it, run `ALTER ROLE syz_app PASSWORD '…'` (or re-run init-roles.sh).
- `SYZ_COOKIE_SECURE` empty = derived from `SYZ_RP_ORIGIN` (https → Secure + `__Host-` cookie).
- Behind `tailscale serve` (a reverse proxy) set `SYZ_TRUST_PROXY=true` so rate limits key on
  the real client IP; add any extra origins to `SYZ_ALLOWED_ORIGINS`.
- New ciphertexts are written in v2 formats; v1 data stays readable. Safety codes change format
  (30/60 digits) once deployed.
- Invite links are now `/join/#token`; old `/join/<token>` links still work.

## Open residuals (deliberate, see FINDINGS.md notes)
- H-3: row version/parent not bound into AAD (rollback of a row to an older ciphertext).
- C-1: signer role comes from the server; pins stop key substitution after first sight, safety
  codes cover first contact.
- M-4: JS cannot wipe strings or GC copies (best-effort zeroization only).
- M-5/M-6: no recovery-bundle restore UI (needs an endpoint to re-insert envelopes); no ratchet.
- Deferred by David's earlier decision: signed membership/epoch log, Argon2id (WASM), MLS.
- Web build still warns that the main chunk is > 500 kB (pre-existing on `main`).

## Log
- ad4c148, 1777fba, 2773313: migration 0005, quorum, envelopes, circles, activity scope, objections, trash, lifecycle
- 7a938e7: resources/clone/contributions/edges, migration 0006
- 50ba048: ops/auth hardening
- 87d182a, 830027c: HTTP tests, stub salt rotation, M14 visibility change
- abffad5, 09a6b2a: crypto v2 formats, vault pins/warnings, circle rotation, invite fragment, secret guard
- (this commit): H1/H7/H10 tests, findings table filled
