# TrustVault — Secure Document Sharing System

TrustVault is a local-first, full-stack secure document sharing application built with **React, TypeScript, Vite, Tailwind CSS, Express.js, Prisma ORM, and SQLite**. Every authentication check, authorization rule, permission boundary, revocation check, file validation rule, and tamper-evident audit record is enforced on the backend without relying on third-party authentication or cloud storage services.

> **Documentation Suite**
> - [`PROJECT_ARCHITECTURE.md`](./PROJECT_ARCHITECTURE.md) — Detailed frontend/backend architecture, database schema, lifecycles, API surface, and security boundaries.
> - [`SECURITY.md`](./SECURITY.md) — Verified implemented security controls, threat mitigations, and known limitations.
> - [`DEPLOYMENT.md`](./DEPLOYMENT.md) — Production deployment requirements, TLS/reverse-proxy setup, environment configuration, and verification checklist.
> - [`OPERATIONS.md`](./OPERATIONS.md) — Day-2 backup/restore runbooks, audit verification, log monitoring, permissions checks, and dependency auditing.

---

## Project Overview & Purpose

TrustVault provides private, audited document storage and granular sharing for a single-node deployment:

- Users register and authenticate using server-managed sessions backed by `HttpOnly` cookies and in-memory per-session CSRF tokens.
- Document owners upload validated files stored outside any public web root under random UUID filenames with SHA-256 checksums.
- Owners share documents with registered users under explicit `VIEW` or `DOWNLOAD` permissions and can change or revoke access immediately.
- Every security-relevant event is written to an append-only, SHA-256 hash-chained audit ledger protected by SQLite immutability triggers.

---

## Main Features

- **Server-Side Session Authentication**: Registration, login, logout, profile name updates, and password changes with atomic session & CSRF rotation (`POST /api/auth/change-password`).
- **Hardened Private File Uploads**: Strict extension, MIME type, binary magic-byte, UTF-8/JSON, and bounded OOXML/ZIP archive validation (`MAX_FILE_SIZE_BYTES`, default 10 MB), stored outside public web roots with `0700` directory and `0600` file permissions.
- **SHA-256 Integrity Verification**: Every file view and download verifies the stored file's SHA-256 checksum in constant time before streaming any bytes to the client.
- **Granular Sharing (`VIEW` vs. `DOWNLOAD`)**: Owners grant registered users either `VIEW` (inline preview only; `/download` returns `403 DOWNLOAD_FORBIDDEN`) or `DOWNLOAD` (both inline preview and attachment download).
- **Immediate Revocation & Multi-Tenant Isolation**: Live SQLite permission checks on every request, `Cache-Control: private, no-store` on document responses, and uniform `404` responses for unauthorized or nonexistent document IDs.
- **Tamper-Evident Audit Ledger**: Serialized, SHA-256 hash-chained `AuditLog` starting from `GENESIS`, database-level `BEFORE UPDATE` / `BEFORE DELETE` triggers, non-deduplicable access/denial events, and cursor-batched verification (`GET /api/audit-logs/verify`).
- **Local WebGL Landing Scene**: The landing page's `PortalFieldScene` renders locally with bundled `three` (zero external CDN scripts), maintaining compatibility with production `script-src 'self'` CSP.

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS v4, React Router v7, Axios, Lucide React, Motion, Three.js (`three`) |
| **Backend** | Node.js, Express 4, TypeScript (`tsx`), Multer 2, Zod 4, `cookie-parser`, `cors`, `express-rate-limit` |
| **Database** | SQLite with Prisma ORM (`@prisma/client` / `prisma` v6.19.3) |
| **Cryptography & Auth** | `bcryptjs`, Node.js `crypto` (SHA-256 hashing, 32-byte session / 24-byte CSRF random tokens, constant-time comparison) |
| **Storage** | Private local filesystem (`backend/storage/`, excluded from Git and static web roots) |
| **Testing** | Vitest 5, Supertest 7 |

---

## Application Architecture

```text
Browser (React SPA — zero tokens in localStorage/sessionStorage)
  │  HttpOnly session cookie (tv_session) + X-CSRF-Token (in-memory) + Idempotency-Key
  ▼
Unified Express Server (server.ts, port 3000)
  ├── Static SPA Assets (Vite middleware in dev / dist/ in production)
  └── Express API (/api/* via backend/src/app.ts)
        ├── Security Headers (CSP, X-Frame-Options, HSTS in prod HTTPS, nosniff)
        ├── Strict CORS Allowlist + URL Path Traversal Guard + JSON Limit (1 MB)
        ├── Rate Limiters (API 400/15m, Auth 30/15m, Upload 30/15m, Audit Verify 20/15m)
        ├── Session Auth Middleware (SHA-256 cookie lookup in SQLite Session table)
        ├── CSRF Middleware (Origin/Referer check + constant-time X-CSRF-Token check)
        ├── Controllers & Zod / UUID Validators
        └── Services (atomic Prisma transactions + serialized SHA-256 audit write lock)
              ├── SQLite Database (backend/prisma/dev.db, mode 0600)
              └── Private Filesystem Storage (backend/storage/<uuid>.<ext>, mode 0700 / 0600)
```

For full lifecycle diagrams, model schemas, and security boundaries, see [`PROJECT_ARCHITECTURE.md`](./PROJECT_ARCHITECTURE.md).

---

## Frontend & Backend Structure

```text
.
├── server.ts                         # Unified full-stack Express + Vite/dist server (port 3000)
├── index.html                        # SPA entry HTML
├── .env.example                      # Documented environment variable template
├── backend/
│   ├── prisma/
│   │   ├── schema.prisma             # SQLite Prisma schema (6 models)
│   │   └── migrations/               # Versioned SQLite migrations (tables, triggers, CHECK)
│   ├── src/
│   │   ├── app.ts                    # Express API factory (routes, CORS, rate limiters, headers)
│   │   ├── server.ts                 # Standalone API server entry point (port 4000)
│   │   ├── config/
│   │   │   ├── env.ts                # Strict startup env parsing & validation
│   │   │   ├── prisma.ts             # Prisma client, PRAGMAs, triggers, 0600 DB hardening
│   │   │   └── storage.ts            # Private storage confinement, 0700/0600 perms, SHA-256 verify
│   │   ├── controllers/              # auth, document, permission, audit HTTP handlers
│   │   ├── middleware/               # auth, csrf, rateLimit, securityHeaders, error handlers
│   │   ├── routes/                   # auth, document, permission, audit Express routers
│   │   ├── services/                 # auth, document, permission, audit business logic
│   │   ├── utils/                    # errors, hash (SHA-256/canonicalJson), fileValidation
│   │   └── validators/               # Zod schemas & strict UUID validation
│   ├── storage/                      # Private uploaded files (gitignored, mode 0700)
│   └── tests/
│       └── security.test.ts          # Automated 50-test Vitest + Supertest security suite
└── src/
    ├── App.tsx                       # Router & route definitions
    ├── hooks/useAuth.tsx             # Auth context, session verification via /api/auth/me
    ├── services/api.ts               # Axios client, in-memory CSRF token, 401 session handler
    ├── layouts/                      # PublicLayout, AppLayout
    ├── components/                   # DocumentViewer, ProtectedRoute, AlertBanner, ConfirmDialog,
    │                                 # EmptyState, AnimatedAuthButton, SocialAuthSection,
    │                                 # landing/PortalFieldScene.tsx (local Three.js WebGL)
    ├── pages/                        # Landing, Login, Register, Dashboard, MyDocuments,
    │                                 # UploadDocument, DocumentDetails, SharedWithMe,
    │                                 # SharedByMe, ManagePermissions, AuditLogs, ProfileSettings
    ├── types/                        # Shared TypeScript interfaces
    └── utils/                        # Formatting and client idempotency key helpers
```

---

## Authentication & Session Architecture

1. **Registration & Login (`POST /api/auth/register`, `POST /api/auth/login`)**:
   - Passwords are validated for strength and the 72-byte UTF-8 bcrypt ceiling (`bcryptjs`, cost 12 outside test mode).
   - Unknown-email logins execute a dummy bcrypt comparison at the active cost factor to maintain timing consistency.
   - Successful authentication (`registerUser()`, `loginUser()`, and password rotation in `changeUserPassword()`) creates a 32-byte (256-bit) random session token (stored as a SHA-256 hex digest in `Session.tokenHash`) and a 24-byte (192-bit) random `csrfToken`, returning an `HttpOnly` cookie and the in-memory `csrfToken`.
2. **Frontend Session Verification**:
   - After login or registration, `useAuth.tsx` calls `GET /api/auth/me` before establishing authenticated client state, confirming that the browser accepted and returned the `HttpOnly` cookie.
   - No tokens or credentials are stored in `localStorage`, `sessionStorage`, or JavaScript-readable cookies.
3. **CSRF Protection**:
   - On state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`), `Origin` or `Referer` is validated whenever present (`403 INVALID_ORIGIN` on mismatch); non-browser requests omitting both still require a constant-time-verified `X-CSRF-Token` (`403 INVALID_CSRF_TOKEN`) matching the active session on every authenticated mutation.
4. **Password Rotation & Logout**:
   - `POST /api/auth/change-password` atomically updates `passwordHash`, revokes all active sessions for the user, creates a new session and CSRF token, logs `PASSWORD_CHANGE`, and issues a replacement `HttpOnly` cookie.
   - `POST /api/auth/logout` revokes the current session in SQLite and clears the cookie with matching attributes.
   - Any `401` response with code `SESSION_EXPIRED` or `UNAUTHENTICATED` (excluding `/auth/login` and `/auth/register`) clears in-memory auth/CSRF state via the Axios response interceptor and redirects to `/login`.
5. **Cookie Attributes by Environment**:
   - **Local HTTP development**: `HttpOnly; Path=/; SameSite=Lax`.
   - **Standalone production HTTPS (`NODE_ENV=production`)**: `HttpOnly; Path=/; Secure; SameSite=Lax` (unless cross-site embedding is explicitly configured via `CSP_FRAME_ANCESTORS`).
   - **Verified non-production AI Studio HTTPS preview only**: `HttpOnly; Path=/; Secure; SameSite=None; Partitioned` (never activated when `NODE_ENV=production`).

---

## Document Upload, Sharing, Viewing & Downloading Workflow

1. **Upload (`POST /api/documents`)**:
   - Enforces authentication, CSRF validation, and `uploadRateLimiter` (30 requests per 15 minutes) **before** Multer buffers up to `MAX_FILE_SIZE_BYTES` (default 10 MB, 1 file, max 5 fields / 6 parts).
   - Validates extension, MIME type, binary signatures, UTF-8/JSON syntax, or full bounded OOXML/ZIP structure for allowed types: `.pdf`, `.txt`, `.md`, `.csv`, `.json`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.docx`, `.xlsx`.
   - Saves bytes to `backend/storage/<uuid>.<ext>` (`0600`), records metadata and SHA-256 checksum in SQLite, and appends a `DOCUMENT_UPLOAD` audit entry.
2. **Sharing & Permission Management**:
   - Owners share owned documents with registered recipients via `POST /api/documents/:id/share` (`VIEW` or `DOWNLOAD`), update grants via `PATCH /api/permissions/:id`, and revoke access immediately via `DELETE /api/permissions/:id` (`revokedAt = now`).
3. **Viewing (`GET /api/documents/:id/view`)**:
   - Authorized for the document owner or recipients with active `VIEW` or `DOWNLOAD` permission.
   - Reads and verifies the file's SHA-256 checksum against SQLite before streaming bytes with `Content-Disposition: inline`, `Content-Security-Policy: default-src 'none'; sandbox; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, and `Cache-Control: private, no-store`.
   - Logs a non-deduplicable `DOCUMENT_VIEW` audit event.
4. **Downloading (`GET /api/documents/:id/download`)**:
   - Authorized strictly for the owner or recipients with active `DOWNLOAD` permission; `VIEW`-only recipients receive `403 DOWNLOAD_FORBIDDEN` and a logged `UNAUTHORIZED_ACCESS` event.
   - Verifies SHA-256 integrity and streams with `Content-Disposition: attachment` and RFC 6266/5987 safe filename encoding.
   - Logs a non-deduplicable `DOCUMENT_DOWNLOAD` audit event.
5. **Deletion (`DELETE /api/documents/:id`)**:
   - Owner-only; deletes the `Document` row (cascading `DocumentPermission` grants), deletes the physical file from `backend/storage/`, and preserves immutable audit history by appending `DOCUMENT_DELETE`.

---

## Audit Logging & Integrity Verification

- All 15 security event types (`USER_REGISTER`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `LOGOUT`, `PROFILE_UPDATE`, `PASSWORD_CHANGE`, `DOCUMENT_UPLOAD`, `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, `DOCUMENT_SHARE`, `PERMISSION_UPDATE`, `ACCESS_REVOKE`, `DOCUMENT_DELETE`, `UNAUTHORIZED_ACCESS`, `FILE_INTEGRITY_FAILURE`) are recorded sequentially in `AuditLog`.
- Each record computes `currentHash = SHA-256(canonicalJson({ id, sequence, actorId, eventType, documentId, documentOwnerId, recipientId, metadata, createdAt, previousHash }))`, starting from `previousHash = "GENESIS"`.
- SQLite triggers (`AuditLog_prevent_update`, `AuditLog_prevent_delete`) prohibit `UPDATE` and `DELETE` operations at the database layer, and mutation endpoints under `/api/audit-logs*` return `405 Method Not Allowed`.
- `GET /api/audit-logs/verify` (rate-limited at 20 requests per 15 minutes) walks the ledger in cursor-paginated batches of 500 records and returns a redacted verification summary (`{ valid, status, checkedAt, message }`).

---

## Installation Instructions

### Prerequisites

- **Node.js** 20+ (tested on Node.js 22)
- **npm** (or **Bun** if running `bun audit`)
- POSIX-compatible OS recommended for `0700`/`0600` filesystem permission enforcement

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` and adjust values for your environment:

```bash
cp .env.example .env
```

### 3. Generate Prisma Client & Apply Database Migrations

```bash
npm run db:generate
npm run db:migrate:deploy
```

*(For creating new schema migrations during local schema development, use `npm run db:migrate`.)*

---

## Development Setup & Environment Configuration

All variables are parsed and strictly validated at startup in `backend/src/config/env.ts` (invalid values fail fast). See [`.env.example`](./.env.example) for full inline comments.

| Variable | Default | Valid Range / Format | Notes |
| --- | --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `production`, `test` | Set to `production` for standalone deployments. |
| `DATABASE_URL` | `file:./dev.db` | SQLite `file:` URL | Relative paths resolve against `backend/prisma/`. |
| `PORT` | `3000` | Integer `1..65535` | Port for unified server (`server.ts`). |
| `BACKEND_PORT` | `4000` | Integer `1..65535` | Port for standalone API server (`backend/src/server.ts`). |
| `APP_URL` | *(unset)* | Exact `http(s)://` origin URL | Optional; its origin is accepted by CORS if set. |
| `CORS_ORIGIN` | Dev: `http://localhost:3000,http://localhost:5173`<br>Prod: *(empty)* | Comma-separated origins | Set explicitly in production when serving cross-origin clients. |
| `SESSION_COOKIE_NAME` | `tv_session` | `^[A-Za-z0-9_.-]{1,64}$` | Name of the `HttpOnly` session cookie. |
| `SESSION_TTL_HOURS` | `24` | Integer `1..720` | Session lifetime in hours (max 30 days). |
| `BCRYPT_ROUNDS` | `12` | Integer `10..16` (`4` in tests) | bcrypt work factor. |
| `MAX_FILE_SIZE_BYTES` | `10485760` (10 MiB) | Integer `1024..104857600` | Max upload size per file (1 KiB–100 MiB). |
| `STORAGE_DIR` | `./backend/storage` | Filesystem directory path | Must stay outside public web roots; tightened to `0700`. |
| `TRUST_PROXY` | `false` | `false`/`0`/`off`/`no`, `1..10`, `loopback`/`linklocal`/`uniquelocal`, or IP/CIDR list | **`true` and `/0` CIDRs are rejected at startup.** |
| `CSP_FRAME_ANCESTORS` | Standalone/Prod: `'self'` | `'none'`, `'self'`, or explicit `https://` / loopback `http://` origins | Wildcards (`*`) and control characters are rejected. |

---

## Running the Application

### Unified Development Server (Recommended — Port 3000)

Runs Express API + Vite middleware together on port `3000`:

```bash
npm run dev
```

### Split Development Servers (Ports 4000 & 5173)

Terminal 1 — Standalone Express API on port `4000`:

```bash
npm run dev:backend
```

Terminal 2 — Vite React frontend on port `5173` (proxies `/api` to `http://localhost:4000`):

```bash
npm run dev:frontend
```

### Production Build & Startup

```bash
npm run build
NODE_ENV=production npm start
```

Verify server liveness:

```bash
curl -s http://localhost:3000/api/health
# {"status":"ok"}
```

---

## Running Tests, Lint & Production Builds

All verification commands are defined in `package.json`:

```bash
# Run the 50-test automated Vitest + Supertest security suite
# (uses an isolated temporary SQLite DB and storage directory; does not touch dev.db)
npm test

# Run TypeScript static type checking across frontend and backend
npm run lint

# Compile the production frontend bundle into dist/
npm run build
```

For production dependency auditing (when using Bun):

```bash
bun audit --prod
```

---

## Known Limitations

- **Single-node architecture**: TrustVault uses local SQLite (`backend/prisma/dev.db`), local filesystem storage (`backend/storage/`), an in-process audit write lock (`withAuditWriteLock()`), and in-memory `express-rate-limit` counters. It is designed for a single backend instance.
- **No scheduled retention pruning**: Expired/revoked `Session` rows and `IdempotencyRecord` rows are not automatically purged on a background schedule yet.
- **Development-only dependency advisories**: `bun audit --prod` reports **0** production vulnerabilities, while `bun audit` reports 2 high-severity transitive advisories confined exclusively to the `prisma@6.19.3` CLI dev dependency (`deepmerge-ts@7.1.5` and `effect@3.21.0`).

See [`SECURITY.md`](./SECURITY.md), [`DEPLOYMENT.md`](./DEPLOYMENT.md), and [`OPERATIONS.md`](./OPERATIONS.md) for complete details.
