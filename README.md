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

## Self-Hosting on Your Own Domain & Trust Trade-offs

Syz stores all workspace contents as padded, client-side encrypted ciphertext, so the Rust server and PostgreSQL database cannot read your data. However, **like any browser-based E2EE web app, clients still trust whoever serves `index.html` and `index-*.js` on each page load**:

- **TLS-terminating proxies:** Any third party that terminates HTTPS on its own servers can technically read or modify the JavaScript bundle in transit (potentially capturing a passphrase, recovery key, or plaintext before encryption), in addition to observing metadata (client IPs, request paths, timing).
- **Host & DNS control:** You also trust the host running Docker (not to serve tampered files) and your DNS provider / Certificate Authorities (mitigated with DNS `CAA` records and Certificate Transparency monitoring).
- **Future immutability:** Eliminating per-load JS trust requires pinning the bundle locally via a signed native desktop/mobile wrapper (e.g., Tauri/Capacitor) or a code-verifying browser extension that checks the SHA-256 hash of `web/dist/` before execution.
- **Static hosts alone won't work:** Because Syz requires the Rust API (WebAuthn Passkeys, `FORCE RLS`, invite approvals) and PostgreSQL, static-only hosts like GitHub Pages cannot run it by themselves.

### Option Comparison

| Setup | Cost | Custom domain | Who can tamper with JS in transit? | Hides home IP? | Works behind CGNAT? |
| :--- | :---: | :---: | :--- | :---: | :---: |
| **1. Direct home host + Caddy** | $0/mo | Yes | **No one** (TLS ends on your machine) | No | No |
| **2. VPS TCP/SNI passthrough → Caddy** | $0–$4/mo | Yes | **No one** (VPS relays raw encrypted TLS bytes) | Yes | Yes |
| **3. Tailscale Funnel** | $0/mo | `*.ts.net` only | **No one in transit** (TLS passthrough to local `tailscaled`*) | Yes | Yes |
| **4. Private Tailscale Serve** | $0/mo | `*.ts.net` only | **No one** (mutual WireGuard; not public) | Yes | Yes |
| **5. Cloudflare Tunnel** | $0/mo | Yes | Cloudflare edge (terminates TLS) | Yes | Yes |

*\*Tailscale Funnel terminates TLS locally in `tailscaled` (the Let's Encrypt private key stays on your machine), though Tailscale still controls `*.ts.net` DNS and could in principle obtain a certificate via DNS-01 (which would appear in public Certificate Transparency logs).*

*(For options 1, 3, 4, and 5 running on your own computer, the machine must stay powered on and awake for collaborators to reach Syz. Move the same `docker-compose.yml` and `syz_pgdata` volume to a Raspberry Pi, old laptop, or small VPS whenever you want 24/7 uptime.)*

### Setup Notes by Option

For **any** custom domain `syz.yourdomain.com`, set these in `.env` and recreate the app container (`docker compose --profile full up -d --force-recreate app`):

```env
SYZ_RP_ID=syz.yourdomain.com
SYZ_RP_ORIGIN=https://syz.yourdomain.com
SYZ_COOKIE_SECURE=true
```

#### 1. Direct Home Host + Caddy (no third-party proxy, $0/mo)
1. Point an `A` record for `syz.yourdomain.com` to your home public IP with your DNS provider set to **DNS-only** (no proxy/orange cloud). Add a free DDNS updater if your ISP rotates IPs.
2. Add a DNS **`CAA`** record (`0 issue "letsencrypt.org"`) and enable Certificate Transparency (CT) alerts for your domain.
3. Forward TCP ports `80` and `443` on your router to the machine running Docker.
4. Run [Caddy](https://caddyserver.com/) (e.g., as a sidecar container) with a minimal `Caddyfile`:
   ```caddyfile
   syz.yourdomain.com {
       reverse_proxy app:8080
   }
   ```
   Caddy automatically obtains and renews a Let's Encrypt certificate whose private key stays strictly on your disk.

#### 2. VPS TCP/SNI Passthrough → Local Caddy (hides home IP, no MITM)
If you are behind CGNAT or want to hide your home IP without giving a third party TLS termination:
1. Provision a minimal VPS (e.g., Oracle Cloud Always Free or a ~$4/mo VPS) and point `syz.yourdomain.com` (`A` record, DNS-only) at the VPS IP.
2. Connect the VPS to your home machine with WireGuard (or a reverse tunnel such as `rathole` / `frp`), and forward TCP ports `80` and `443` via **raw TCP / SNI passthrough** (e.g., HAProxy `mode tcp` or `caddy-l4`) to Caddy running on your home machine.
3. Caddy on your home machine still holds the Let's Encrypt private key and terminates TLS end-to-end. The VPS can only see client IPs, SNI, timing, and availability.

#### 5. Cloudflare Tunnel (easiest behind CGNAT, $0/mo — trusts Cloudflare TLS)
1. Add your domain to Cloudflare's free DNS plan (no registrar transfer required).
2. In **Cloudflare Zero Trust → Networks → Tunnels**, create a tunnel and map a public hostname (`syz.yourdomain.com`) to `http://127.0.0.1:8080` (or `http://app:8080` if running `cloudflared` in Docker).
3. In Cloudflare's zone settings, keep **Rocket Loader** and **Email Address Obfuscation** **off** — they inject inline JS/rewrites that conflict with Syz's strict `script-src 'self'` CSP.

### Passkeys, Passwords & Backups

- **Passkeys follow the domain (`SYZ_RP_ID`), not the server:** Changing domains (for example from `localhost` or `*.ts.net` to `syz.yourdomain.com`) requires each member to create a fresh Passkey once on the new domain. Moving the *same* domain to a new server preserves all existing Passkeys as long as you migrate the `syz_pgdata` database.
- **Rotate default Postgres passwords:** Before leaving an instance reachable long-term, replace `change_me_admin_password` and `change_me_app_password` in `.env` (and update the `syz_admin` / `syz_app` roles in Postgres if the volume already exists).
- **Encrypted backups:** Because all workspace payloads are already encrypted client-side, you can back up PostgreSQL directly:
  ```bash
  docker exec syz-postgres-1 pg_dump -U syz_admin syz > syz-backup.sql
  ```

## License

`AGPL-3.0-or-later` — see [LICENSE](./LICENSE).
