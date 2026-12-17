# Syz

End-to-end encrypted, self-hostable collective coordination platform built on the **`TO / BY / USING`** triad, sociocratic circles (**Crew · Community of Practice · Council**), and semantic zoom (**Ready · Node · Syzygy · Galaxy**).

> **Security notice:** Syz Phase 1 MVP (Milestones M1–M4) is complete and ready for local/pilot evaluation. Do not rely on it for high-risk operational security facing adversarial or state-level threats until an independent third-party cryptography audit has been completed.

## Architecture

- **`packages/crypto`** — Zero-WASM, Native Web Crypto API (`v1-p256-aes256gcm-hkdf`) envelope encryption, 256-byte padding, AAD binding, PRF & 256-bit recovery-key wrapping, ECDSA-signed key envelopes, mutual safety codes, epoch keyring (`K_1..K_N`), offline Space Recovery Key, and non-extractable IndexedDB key/ciphertext caching.
- **`server`** — Single static Rust binary (`Axum` + `sqlx` + `webauthn-rs`) embedding the built Vite SPA with strict CSP/security headers, email-free WebAuthn Passkeys, PostgreSQL 16 `FORCE ROW LEVEL SECURITY`, steward-approved invites, epoch-staleness guards (`409 KEY_EPOCH_STALE`), and unified 2-steward quorum approvals.
- **`web`** — Vite + React + TypeScript SPA with cosmic dark & daylight high-contrast themes, email-free Passkey onboarding, recovery-key backup ceremony, steward-labeled invite & approval workflow, idle auto-lock, and sign-out cache wipe.

## Local Development (Docker-First — No Local Rust/Postgres Needed)

### Prerequisites
- **Docker Desktop** (runs PostgreSQL 16, Rust compilation/tests, and the full single-binary app container — sufficient on its own to run Syz)
- Optional (for local frontend/`@syz/crypto` checks): **Node.js 20.18+ & `pnpm` 9+**
- Optional: **Tailscale Funnel** or `cloudflared` for HTTPS sharing with remote devices

### Quick Start (Docker only)

```bash
cp .env.example .env          # PowerShell: Copy-Item .env.example .env
docker compose --profile full up --build -d
```

Open **`http://localhost:8080`** (use `localhost`, **not** `127.0.0.1` — browsers reject WebAuthn Passkeys on numeric IP addresses).

> Note: Docker PostgreSQL binds to `127.0.0.1:5433` on the host by default (`SYZ_PG_HOST_PORT`) so it will not collide with an existing local PostgreSQL instance on port `5432`.

### Running Tests

```bash
pnpm install
pnpm --filter @syz/crypto typecheck && pnpm --filter @syz/crypto test
pnpm --filter @syz/web typecheck && pnpm --filter @syz/web test && pnpm --filter @syz/web lint

# Rust clippy + unit & PostgreSQL 16 FORCE RLS integration tests inside Docker:
docker compose up -d postgres
docker compose --profile test run --rm rust-test
```

### Sharing Remotely via Tailscale Funnel (HTTPS)

To share your local instance with a remote collaborator (no install required on their end):

1. Install [Tailscale](https://tailscale.com/) and note your `<machine>.<tailnet>.ts.net` hostname.
2. Update three variables in `.env`:
   ```env
   SYZ_RP_ID=<machine>.<tailnet>.ts.net
   SYZ_RP_ORIGIN=https://<machine>.<tailnet>.ts.net
   SYZ_COOKIE_SECURE=true
   ```
3. Restart the app container: `docker compose --profile full up -d --force-recreate app`
4. Expose port `8080` over HTTPS: `tailscale funnel --bg 8080` *(or `tailscale serve --bg 8080` for private tailnet-only access)*.
5. Open `https://<machine>.<tailnet>.ts.net` and create your steward Passkey and invite **on that URL** (Passkeys are bound to `SYZ_RP_ID`).
6. When finished testing, close public exposure: `tailscale funnel --https=443 off` *(while Funnel is on, anyone can register an empty Passkey account, though they cannot view or enter any space without a one-time invite token and steward approval)*.

## License

`AGPL-3.0-or-later` — see [LICENSE](./LICENSE).
