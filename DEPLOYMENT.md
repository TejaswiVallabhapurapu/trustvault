# TrustVault — Production Deployment Guide

This guide provides verified deployment procedures for running **TrustVault** in a standalone production environment.

> **Important Architectural Constraint — Single Backend Instance Only**  
> TrustVault uses a **local SQLite database**, **local private filesystem storage (`STORAGE_DIR`)**, an **in-process audit write lock (`withAuditWriteLock()`)**, and **in-memory `express-rate-limit` counters**.  
> **Do not deploy multiple backend instances against the same database or storage volume.** Horizontal scaling requires migrating to a client-server database with distributed locking (e.g., PostgreSQL), shared object/block storage, and a shared rate-limit store (e.g., Redis).

---

## 1. Production Environment Requirements

- **Runtime & Package Manager**: Node.js 20+ (LTS recommended; verified on Node.js 22) and Bun (matching the repository's `bun.lock` lockfile).
- **Operating System**: Linux / POSIX server recommended so TrustVault's automatic `0700` (storage directory) and `0600` (stored files and SQLite DB) permission hardening is enforced by the kernel.
- **Persistent Disk**: Dedicated local disk volume with regular backups for both the SQLite database file and `STORAGE_DIR`.
- **Process User**: Run TrustVault under a dedicated, non-root OS service account that owns the database directory and `STORAGE_DIR`.
- **TLS / Reverse Proxy**: Terminate HTTPS (TLS 1.2/1.3) in front of TrustVault using a trusted reverse proxy (such as Nginx, Caddy, or a cloud load balancer) and proxy traffic to `127.0.0.1:3000`.

---

## 2. Standalone Production vs. Google AI Studio Preview

TrustVault strictly separates standalone production behavior from the non-production Google AI Studio preview runtime:

| Behavior | Standalone Production (`NODE_ENV=production`) | Non-Production AI Studio Preview (`NODE_ENV!=production` + `APPLET_ID` + `https://ais-(dev\|pre)-*.run.app`) |
| --- | --- | --- |
| **SPA `script-src` CSP** | Strict `script-src 'self'` | `script-src 'self' 'unsafe-inline'` (Vite dev middleware) |
| **Default `frame-ancestors`** | `'self'` (`X-Frame-Options: SAMEORIGIN`) | `'self' https://aistudio.google.com` |
| **Default Session Cookie (HTTPS)** | `HttpOnly; Path=/; Secure; SameSite=Lax` | `HttpOnly; Path=/; Secure; SameSite=None; Partitioned` |
| **HSTS Header** | `max-age=31536000; includeSubDomains` (on verified HTTPS) | Not emitted |
| **Static Assets** | Compiled Vite bundle served from `dist/` | Vite dev middleware |

`isAiStudioPreviewEnvironment()` in `backend/src/config/env.ts` **unconditionally returns `false` when `NODE_ENV=production`**. Standalone production deployments can never accidentally inherit preview framing or cross-site preview cookie defaults.

---

## 3. Required & Recommended Environment Variables

Configure environment variables via your process manager, systemd unit, container secret store, or a mode-`0600` `.env` file (never commit `.env` to Git). Every variable below is validated strictly at startup in `backend/src/config/env.ts`:

```bash
# Required for production mode (strict CSP, compiled dist/, HSTS, disables preview defaults)
NODE_ENV=production

# Persistent SQLite database path (use an absolute path outside the deploy artifact directory)
DATABASE_URL="file:/var/lib/trustvault/db/trustvault.db"

# Persistent private storage directory (MUST be outside dist/ and any public web root)
STORAGE_DIR="/var/lib/trustvault/storage"

# Listening port for unified Express + SPA server (server.ts)
PORT=3000

# Public HTTPS origin of your TrustVault deployment
APP_URL="https://vault.example.com"

# Explicit comma-separated allowed CORS origins (defaults to EMPTY in production)
CORS_ORIGIN="https://vault.example.com"

# Trusted reverse proxy configuration — NEVER set TRUST_PROXY=true
# Example when Nginx/Caddy runs on the same host:
TRUST_PROXY="loopback"
# Or explicit hop count / proxy IP/CIDR (e.g. "1" or "10.0.1.10/32")

# Session & password security
SESSION_COOKIE_NAME="tv_session"
SESSION_TTL_HOURS=24
BCRYPT_ROUNDS=12

# Upload size cap in bytes (default 10 MiB = 10485760; valid range 1024..104857600)
MAX_FILE_SIZE_BYTES=10485760

# Framing policy (defaults strictly to 'self' in production; use 'none' to forbid all framing)
CSP_FRAME_ANCESTORS="'self'"
```

### Explicit CORS Configuration

- When `NODE_ENV=production`, `CORS_ORIGIN` defaults to an **empty list** (`""`).
- Set `CORS_ORIGIN` explicitly to the exact public `https://` origin(s) serving the frontend (comma-separated, no trailing slash, no `*`).
- If `APP_URL` is set, its exact origin is also permitted by the CORS allowlist.

### Safe `TRUST_PROXY` Configuration

- `TRUST_PROXY` defaults to `false` (direct connections only; all `X-Forwarded-*` headers are ignored).
- **Never set `TRUST_PROXY=true`** — TrustVault explicitly rejects `TRUST_PROXY=true` and `/0` catch-all CIDRs (`0.0.0.0/0`, `::/0`) at startup so clients cannot spoof `X-Forwarded-Proto`, `X-Forwarded-Host`, or `X-Forwarded-For`.
- When running behind a reverse proxy, set `TRUST_PROXY` to the narrowest accurate value:
  - `loopback` — when Nginx/Caddy runs on the same host (`127.0.0.1` / `::1`).
  - Explicit proxy IP or CIDR (e.g., `10.0.0.10/32` or `10.0.0.0/24`) — when behind a private load balancer.
  - Explicit integer hop count `1`–`10` — only when the exact number of trusted proxy hops is fixed and direct internet access to port `3000` is firewalled off.

---

## 4. Session-Cookie Behavior & HTTPS / TLS Termination

TrustVault derives session cookie attributes (`resolveSessionCookieAttributes()` in `backend/src/middleware/auth.middleware.ts`) as follows:

1. **Standalone Production over Verified HTTPS** (TLS directly on Node or `X-Forwarded-Proto: https` from a `TRUST_PROXY`-verified proxy) with default `CSP_FRAME_ANCESTORS="'self'"` or `"'none'"`:
   - Emits: `HttpOnly; Path=/; Secure; SameSite=Lax`
2. **Production over Verified HTTPS with Explicit Cross-Site Embedding** (only if you explicitly add a cross-site `https://` origin to `CSP_FRAME_ANCESTORS`):
   - Emits: `HttpOnly; Path=/; Secure; SameSite=None; Partitioned`
3. **Unencrypted HTTP (not recommended for production)**:
   - Emits `HttpOnly; Path=/; SameSite=Lax` (no `Secure`, no HSTS). **Always terminate HTTPS in production** so session cookies and credentials are never sent in plaintext.

> **Important:** If your reverse proxy terminates HTTPS and forwards HTTP to TrustVault, you **must** configure both `TRUST_PROXY` (e.g., `loopback`) and `X-Forwarded-Proto https` on the proxy; otherwise TrustVault will not recognize the request as HTTPS and will omit `Secure` and `Strict-Transport-Security`.

---

## 5. Reverse-Proxy Configuration Example (Nginx)

Bind TrustVault to a firewalled internal port (do not expose port `3000` directly to the public internet) and configure your TLS-terminating reverse proxy to pass trusted forwarding headers and match `MAX_FILE_SIZE_BYTES`:

```nginx
server {
    listen 443 ssl http2;
    server_name vault.example.com;

    ssl_certificate     /etc/letsencrypt/live/vault.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/vault.example.com/privkey.pem;

    # Slightly above MAX_FILE_SIZE_BYTES (10 MB) to allow multipart headers
    client_max_body_size 12m;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;

        # Overwrite client-supplied forwarding headers so only trusted proxy values reach Express
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-Host $host;
    }
}
```

Ensure your proxy overwrites (rather than appends to) `X-Forwarded-Proto` and `X-Forwarded-Host`, and ensure firewall rules block direct external access to port `3000`.

---

## 6. Database Initialization, Migrations & Storage Permissions

### 6.1 Prepare Persistent Directories

Run as the dedicated service user (e.g., `trustvault`):

```bash
sudo mkdir -p /var/lib/trustvault/db /var/lib/trustvault/storage
sudo chown -R trustvault:trustvault /var/lib/trustvault
sudo chmod 700 /var/lib/trustvault /var/lib/trustvault/db /var/lib/trustvault/storage
```

### 6.2 Install Dependencies & Apply Prisma Migrations

```bash
bun install --frozen-lockfile
npm run db:generate
DATABASE_URL="file:/var/lib/trustvault/db/trustvault.db" npm run db:migrate:deploy
```

- `npm run db:migrate:deploy` applies all versioned migrations under `backend/prisma/migrations/` (including `AuditLog` immutability triggers and the `DocumentPermission` `CHECK` constraint) without resetting existing data.
- On server startup, `initDatabasePragmas()` enforces `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, ensures the `AuditLog` triggers exist, and hardens the SQLite database file (and any `-wal`/`-shm`/`-journal` files) to mode `0600`.
- `hardenStoragePermissions()` ensures `STORAGE_DIR` is mode `0700` and stored UUID files are mode `0600`.

---

## 7. Production Build & Startup Commands

1. **Build the frontend SPA bundle (`dist/`)**:
   ```bash
   npm run build
   ```
2. **Verify TypeScript types and security test suite before release**:
   ```bash
   npm run lint
   npm test
   ```
3. **Start the unified production server**:
   ```bash
   NODE_ENV=production npm start
   ```
   (`npm start` executes `node --import tsx server.ts`, serving the compiled `dist/` bundle and `/api/*` from the single Express process on `PORT`.)

---

## 8. Health-Check Endpoint

TrustVault exposes a lightweight liveness endpoint:

- **Endpoint**: `GET /api/health`
- **Success Response**: `HTTP 200 OK` with JSON body `{"status":"ok"}`
- **Security Headers**: Includes `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and `X-Content-Type-Options: nosniff`.
- **Rate-Limit Note**: `/api/health` shares `apiRateLimiter` (400 requests per 15 minutes per client IP). Set load-balancer/orchestrator health probes to an interval of at least 15–30 seconds (e.g., 30s = 30 requests per 15 minutes) so probes never exhaust the rate limit.

---

## 9. Backup, Restoration & Log Handling

- **Coordinated Backups**: Because SQLite metadata (`Document.storageName`, `Document.sha256Checksum`) and `STORAGE_DIR` files are tightly coupled, always back up the SQLite database and `STORAGE_DIR` together. Use `sqlite3 <db> ".backup <dest>"` (never raw `cp` while writes are active) and encrypt backup archives at rest.
- **Restoration**: Stop the TrustVault process before restoring both the SQLite database and `STORAGE_DIR`, verify `0600`/`0700` ownership and permissions, restart, and run `GET /api/audit-logs/verify` plus document integrity checks.
- **Log Handling**: TrustVault writes startup status and unhandled `500` error diagnostics to stdout/stderr (`console.log` / `console.error`). Route stdout/stderr to restricted, rotated system logs (`journald` or log files readable only by administrators) because unhandled 500s currently log the raw error object to stderr (see `SECURITY.md` §12).

Full day-2 backup, restore, and monitoring commands are documented in [`OPERATIONS.md`](./OPERATIONS.md).

---

## 10. Deployment Verification Checklist

Execute these checks immediately after starting a production deployment:

- [ ] **Environment**: `NODE_ENV=production`, `TRUST_PROXY` is **not** `true`, `CORS_ORIGIN` contains only trusted `https://` origin(s), and `DATABASE_URL` / `STORAGE_DIR` point to persistent storage outside the app code directory.
- [ ] **Single Instance**: Exactly **1** TrustVault backend process is running against the SQLite DB and `STORAGE_DIR`.
- [ ] **Health Check**: `curl -i https://vault.example.com/api/health` returns `200 OK` with `{"status":"ok"}`.
- [ ] **API Security Headers**: `/api/health` returns `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
- [ ] **SPA Security Headers**: `GET /` returns `Content-Security-Policy` containing `script-src 'self'` (without `'unsafe-inline'`) and `frame-ancestors 'self'` (or `'none'`), plus `X-Frame-Options: SAMEORIGIN` (or `DENY`).
- [ ] **Session Cookie Verification**: Logging in over HTTPS sets `tv_session` with `HttpOnly; Path=/; Secure; SameSite=Lax`, and `GET /api/auth/me` succeeds immediately after login.
- [ ] **Direct Storage Isolation**: Attempting to fetch `/backend/storage/...` or `/api/documents/..` returns `404` / `400` and never exposes stored files.
- [ ] **Filesystem Permissions**: `stat -c "%a %n"` confirms `700` on `STORAGE_DIR` and `600` on the SQLite database file and stored document files.
- [ ] **Audit Ledger Verification**: Authenticated `GET /api/audit-logs/verify` returns `{"verification":{"valid":true,"status":"VERIFIED",...}}`.
- [ ] **Landing Page & WebGL**: Landing page renders cleanly with zero browser console CSP errors.

---

## 11. Deploying on Railway (Persistent Volume)

TrustVault can be deployed as a **single Railway service** directly from your GitHub repository using the repository's `Dockerfile` and a Railway Persistent Volume for both the SQLite database and private document storage.

### 11.1 Architecture & Single-Replica Requirement

- **Single Service from Repository Root**: Connect your GitHub repository to a single Railway service with the root directory left at `/` (default). Railway automatically detects and builds the root `Dockerfile`.
- **Single Replica Only**: Keep the service at **1 replica**. SQLite, local `STORAGE_DIR`, the in-process audit write lock (`withAuditWriteLock()`), and in-memory rate limiters do not support multiple concurrent instances against the same volume.
- **Zero-Overlap Redeployments**: Set `RAILWAY_DEPLOYMENT_OVERLAP_SECONDS=0` (if supported by your current Railway service configuration/plan) so Railway stops the previous container and releases SQLite file locks before starting the new container.

### 11.2 Persistent Volume Configuration

1. Attach a **Railway Volume** to the TrustVault service with mount path:
   ```text
   /data
   ```
2. Store both the SQLite database and private uploaded documents on this mounted volume:
   - `DATABASE_URL="file:/data/trustvault.db"` (stored directly in `/data`, which exists as soon as the volume mounts)
   - `STORAGE_DIR="/data/storage"` (created automatically with POSIX mode `0700` on startup by `hardenStoragePermissions()`)

### 11.3 Required Railway Service Variables

Configure these variables in **Railway → Service → Variables** (never commit a `.env` file to Git):

```bash
NODE_ENV=production
DATABASE_URL="file:/data/trustvault.db"
STORAGE_DIR="/data/storage"

# Replace with your exact public Railway or custom HTTPS origin (no trailing slash, never *)
APP_URL="https://your-service.up.railway.app"
CORS_ORIGIN="https://your-service.up.railway.app"

# Explicit single proxy hop for Railway's TLS-terminating edge proxy (NEVER set TRUST_PROXY=true)
# Subject to final post-deploy verification of Railway's proxy topology (see below)
TRUST_PROXY="1"

# Prevent dual-container SQLite write overlap during redeploys (where supported by Railway)
RAILWAY_DEPLOYMENT_OVERLAP_SECONDS="0"

# Optional strict framing default (defaults to 'self' in production)
CSP_FRAME_ANCESTORS="'self'"
```

- **Dynamic `PORT`**: Do **not** hardcode `PORT` in the `Dockerfile`. Railway injects `PORT` dynamically at runtime, and `server.ts` binds to `0.0.0.0:${PORT}`.
- **`TRUST_PROXY` Verification**: Railway terminates HTTPS at its public edge and forwards `X-Forwarded-Proto: https` to the container. `TRUST_PROXY="loopback"` does not match Railway's edge proxy, while `TRUST_PROXY="true"` is rejected at startup. Start with `TRUST_PROXY="1"`, then verify after deployment that:
  1. `GET https://<your-domain>/api/health` returns `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
  2. Signing in over HTTPS sets `tv_session` with `HttpOnly; Path=/; Secure; SameSite=Lax`.
  3. Client IP rate limiting distinguishes external clients properly (adjust only if an additional trusted proxy hop, such as Cloudflare, sits in front of Railway).

### 11.4 Build, Start-Time Migrations & Health Check

- **Image Build (`Dockerfile`)**: Uses `node:22-bookworm-slim` with `openssl` and `sqlite3`, uses Bun strictly for `bun install --frozen-lockfile`, runs `npm run db:generate` (Prisma Client generation) and `npm run build` (Vite SPA bundle into `dist/`), and **does not** run database migrations during image build.
- **Start-Time Migrations (`Dockerfile` `CMD`)**: Because Railway volumes are mounted only at container runtime (not during build or Pre-Deploy commands), leave Railway's **Pre-Deploy Command** empty. On container startup, the `Dockerfile` executes:
  ```bash
  npm run db:migrate:deploy && exec node --import tsx server.ts
  ```
  This safely applies versioned Prisma migrations against `/data/trustvault.db` without resetting existing data, then starts `server.ts` as PID 1.
- **Health-Check Path**: Configure Railway's service healthcheck path to:
  ```text
  /api/health
  ```
  Expect `HTTP 200` with `{"status":"ok"}`.

