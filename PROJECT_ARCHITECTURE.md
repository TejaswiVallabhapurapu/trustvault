# TrustVault — Project Architecture

This document describes the verified runtime architecture, data models, request lifecycles, API surface, and security boundaries of TrustVault as implemented in the current codebase.

---

## 1. High-Level System Architecture

TrustVault is a **single-node, full-stack web application** combining a React + TypeScript Single-Page Application (SPA) with an Express + TypeScript backend, a local SQLite database accessed through Prisma ORM, and a private local filesystem storage directory.

```text
                          HTTPS (TLS terminated at reverse proxy in production)
                                               │
                                               ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│  Unified Node.js Process (server.ts — listens on 0.0.0.0:PORT, default 3000) │
│                                                                              │
│  ┌────────────────────────────────────┐   ┌───────────────────────────────┐  │
│  │ Static SPA Layer                   │   │ Express API App (/api/*)      │  │
│  │  • Dev: Vite middlewareMode        │   │ (backend/src/app.ts)          │  │
│  │  • Prod: express.static(dist/)     │   │  1. Security headers (CSP/etc)│  │
│  │    + SPA index.html fallback       │   │  2. Strict allowlist CORS     │  │
│  └────────────────────────────────────┘   │  3. Raw URL traversal filter  │  │
│                                           │  4. cookie-parser + 1MB JSON  │  │
│                                           │  5. API rate limiter          │  │
│                                           │  6. Route-specific middleware │  │
│                                           │     (auth, CSRF, upload/auth/ │  │
│                                           │      audit-verify limiters)   │  │
│                                           │  7. Controllers + Zod schemas │  │
│                                           │  8. Services + Prisma TX      │  │
│                                           └──────────────┬────────────────┘  │
└──────────────────────────────────────────────────────────┼───────────────────┘
                                                           │
                     ┌─────────────────────────────────────┴───────────────────┐
                     ▼                                                         ▼
┌─────────────────────────────────────────┐   ┌─────────────────────────────────────────┐
│ SQLite Database (backend/prisma/dev.db) │   │ Private Storage (backend/storage/)      │
│  • Mode 0600 (incl. -wal/-shm/-journal) │   │  • Directory mode 0700, files mode 0600 │
│  • PRAGMA foreign_keys = ON             │   │  • UUID filenames (<uuid>.<ext>)        │
│  • PRAGMA busy_timeout = 5000           │   │  • Outside static web roots             │
│  • AuditLog UPDATE/DELETE triggers      │   │  • SHA-256 verified before every read   │
│  • DocumentPermission CHECK constraint  │   └─────────────────────────────────────────┘
└─────────────────────────────────────────┘
```

A standalone backend-only entrypoint (`backend/src/server.ts`, port `BACKEND_PORT` default `4000`) is also available for split frontend/backend development (`npm run dev:backend` + `npm run dev:frontend`).

---

## 2. Frontend Architecture

- **Entry & Routing (`src/main.tsx`, `src/App.tsx`)**:
  - React 19 SPA using `react-router-dom` v7.
  - Public routes (`PublicLayout`): `/` (`LandingPage`), `/login` (`LoginPage`), `/register` (`RegisterPage`).
  - Protected routes (`ProtectedRoute` + `AppLayout`): `/dashboard`, `/documents`, `/upload`, `/documents/:id`, `/shared-with-me`, `/shared-by-me`, `/permissions`, `/audit-logs`, `/settings`.
- **Authentication Context (`src/hooks/useAuth.tsx`)**:
  - Bootstraps session state on mount via `GET /api/auth/me`.
  - During `login()` and `register()`, invokes `authenticateAndVerifySession()` which awaits `apiGetMe()` before setting `user`, verifying that the browser accepted and returned the `HttpOnly` session cookie.
  - Registers a single cleanup-safe `registerSessionExpiredHandler()` callback that clears `user`, `sessionExpiresAt`, and `inMemoryCsrfToken` whenever the backend signals session invalidation.
- **HTTP Client (`src/services/api.ts`)**:
  - Shared Axios instance (`baseURL: '/api'`, `withCredentials: true`, `X-Requested-With: XMLHttpRequest`).
  - Holds `inMemoryCsrfToken` strictly in module JS memory (never written to `localStorage`, `sessionStorage`, or non-HttpOnly cookies).
  - Request interceptor attaches `X-CSRF-Token` on `POST`, `PUT`, `PATCH`, and `DELETE` requests.
  - Response interceptor inspects `isSessionInvalidationResponse(status, code, url)`: on `401` with `SESSION_EXPIRED` or `UNAUTHENTICATED` (excluding `/auth/login` and `/auth/register`), clears the in-memory CSRF token and triggers the registered session-expired handler.
- **Document Preview (`src/components/DocumentViewer.tsx`)**:
  - Loads document content via authenticated `GET /api/documents/:id/view` as a `Blob`.
  - Renders plain text / Markdown / CSV / JSON as escaped React text nodes, images via `<img>` with `blob:` URLs, PDFs via a `blob:` `<iframe>`, and offers metadata/download guidance for Office formats (`.docx`, `.xlsx`), revoking object URLs on unmount.
- **Landing Page WebGL Visual (`src/components/landing/PortalFieldScene.tsx`)**:
  - Renders the PortalField shader canvas locally using bundled `three` (`THREE.WebGLRenderer`, custom vertex/fragment shaders), with zero external CDN scripts and zero `about:srcdoc` iframes.

---

## 3. Backend Architecture

The backend follows a layered Express architecture under `backend/src/`:

- **Configuration (`backend/src/config/`)**:
  - `env.ts`: Parses and validates all environment variables at startup; exposes `parseTrustProxy()`, `resolveFrameAncestors()`, `isAiStudioPreviewEnvironment()`, and `permitsCrossSiteEmbedding()`.
  - `prisma.ts`: Initializes the singleton `PrismaClient`, enforces `PRAGMA foreign_keys = ON` and `PRAGMA busy_timeout = 5000`, ensures schema & SQLite `AuditLog` immutability triggers exist, and hardens SQLite database file permissions to `0600`.
  - `storage.ts`: Enforces `0700` on `STORAGE_DIR` and `0600` on stored files, prevents path traversal (`resolveSafeStoragePath()`), writes UUID files (`writePrivateFile()`), verifies SHA-256 digests before reads (`readAndVerifyPrivateFile()`), and unlinks deleted files (`deletePrivateFile()`).
- **Middleware (`backend/src/middleware/`)**:
  - `securityHeaders.middleware.ts`: Applies API-strict CSP (`default-src 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`) vs. SPA CSP (`script-src 'self'` in production), HSTS on verified production HTTPS, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and `X-DNS-Prefetch-Control`.
  - `rateLimit.middleware.ts`: Configures four independent `express-rate-limit` instances (API, auth, upload, audit-verify).
  - `auth.middleware.ts`: Resolves environment-appropriate session cookie attributes (`resolveSessionCookieAttributes()`), issues/clears cookies identically, and validates incoming session cookies in `requireAuth()`.
  - `csrf.middleware.ts`: Enforces `Origin`/`Referer` host+scheme checks (`verifyOriginHeader()`), trusted-proxy peer verification via Express `proxy-addr`, and constant-time `X-CSRF-Token` validation (`requireCsrf()`).
  - `error.middleware.ts`: Normalizes `AppError`, `ZodError`, `MulterError`, `INVALID_UUID`, malformed JSON, and Prisma `P2002` errors into sanitized JSON responses; returns generic `500 INTERNAL_SERVER_ERROR` for unhandled failures.
- **Routers, Controllers, Validators & Services**:
  - `routes/` wires middleware pipelines per endpoint group.
  - `controllers/` extracts validated inputs and formats HTTP responses / headers.
  - `validators/schemas.ts` enforces strict Zod input schemas, 72-byte UTF-8 bcrypt password ceilings, and UUID validation (`assertValidUuid()`).
  - `services/` executes business rules inside Prisma transactions serialized with `withAuditWriteLock()` whenever audit records are appended.

---

## 4. Database Models & Relationships

Defined in `backend/prisma/schema.prisma` (SQLite):

```text
User (1) ───────< (N) Session                     [onDelete: Cascade]
User (1) ───────< (N) Document (owner)            [onDelete: Cascade]
User (1) ───────< (N) DocumentPermission (owner)  [onDelete: Cascade]
User (1) ───────< (N) DocumentPermission (recip)  [onDelete: Cascade]
Document (1) ───< (N) DocumentPermission          [onDelete: Cascade]

AuditLog             (standalone append-only hash-chained ledger; no FK cascade deletes)
IdempotencyRecord    (standalone replay-protection cache keyed by actor + operation + key)
```

| Model | Purpose | Key Constraints & Indexes |
| --- | --- | --- |
| **`User`** | Registered user accounts | `id` (UUID PK), `email` (unique + indexed), `name`, `passwordHash` |
| **`Session`** | Server-side auth & CSRF sessions | `id` (UUID PK), `userId` (FK → `User`), `tokenHash` (unique + indexed SHA-256), `csrfToken`, `userAgent`, `ipAddress`, `expiresAt` (indexed), `revokedAt` |
| **`Document`** | Private file metadata & integrity digest | `id` (UUID PK), `ownerId` (FK → `User`), `originalName`, `storageName` (unique `<uuid>.<ext>`), `mimeType`, `extension`, `sizeBytes`, `sha256Checksum`, `description` |
| **`DocumentPermission`** | Active and revoked sharing grants | `id` (UUID PK), `documentId`, `ownerId`, `recipientId`, `permission` (`CHECK ("permission" IN ('VIEW', 'DOWNLOAD'))`), `revokedAt`, `@@unique([documentId, recipientId])` |
| **`AuditLog`** | Append-only cryptographic audit ledger | `id` (UUID PK), `sequence` (unique monotonic int), `idempotencyKey` (unique nullable), `actorId`, `eventType`, `documentId`, `documentOwnerId`, `recipientId`, `metadata` (canonical JSON), `previousHash`, `currentHash`, SQLite `BEFORE UPDATE` & `BEFORE DELETE` abort triggers |
| **`IdempotencyRecord`** | Deduplication for retried mutations | `id` (UUID PK), `key` (unique), `actorId`, `operation`, `statusCode`, `responseBody`, `createdAt` |

---

## 5. Core Lifecycles

### 5.1 Authentication Lifecycle

1. **Register / Login**: `rateLimiter` → `verifyOriginHeader` → Zod schema validation → bcrypt hash/verify (with dummy hash on unknown email) → atomic transaction creates `Session` + appends `USER_REGISTER` / `LOGIN_SUCCESS` (or `LOGIN_FAILURE` on bad credentials) → sets `HttpOnly` cookie and returns `{ user, csrfToken }`.
2. **Session Hydration**: Client calls `GET /api/auth/me` → `requireAuth` hashes cookie with SHA-256, verifies active unrevoked `Session` in SQLite → returns `{ user, csrfToken, sessionExpiresAt }`.
3. **Authenticated Mutation**: Client sends cookie + `X-CSRF-Token` → `requireAuth` → `requireCsrf` (Origin/Referer check + constant-time CSRF match).
4. **Password Change**: `requireAuth` → `requireCsrf` → `authRateLimiter` → verifies current password → atomic transaction updates `passwordHash`, revokes all user sessions, creates replacement session + CSRF token, logs `PASSWORD_CHANGE` → emits replacement `HttpOnly` cookie and returns `{ updated: true, csrfToken, sessionExpiresAt }`.
5. **Logout**: `requireAuth` → `requireCsrf` → revokes session in SQLite, logs `LOGOUT`, clears cookie with identical attributes.

### 5.2 Document Lifecycle

1. **Upload**: `requireAuth` → `requireCsrf` → `uploadRateLimiter` (30/15m) → Multer memory buffer (1 file, max `MAX_FILE_SIZE_BYTES`, 5 fields, 6 parts) → `validateUploadedFile()` (extension, MIME, magic bytes / UTF-8 / JSON / bounded OOXML) → `writePrivateFile()` writes `<uuid>.<ext>` (`0600`) and computes SHA-256 → atomic DB insert (`Document` + `DOCUMENT_UPLOAD` audit entry + optional `IdempotencyRecord`). On DB failure, the newly written file is unlinked.
2. **Metadata Read**: `requireAuth` → `assertValidUuid()` → verifies owner or active recipient (non-authorized users receive uniform `404`). Active permission list is returned only to the owner.
3. **View / Download**: `requireAuth` → `assertValidUuid()` → checks live ownership/permission (`VIEW` blocked on `/download` with `403` + `UNAUTHORIZED_ACCESS` audit log) → `readAndVerifyPrivateFile()` checks confinement and constant-time SHA-256 integrity (mismatch logs `FILE_INTEGRITY_FAILURE` and fails closed) → streams bytes with sandboxed CSP, `X-Frame-Options: DENY`, `nosniff`, `Cache-Control: private, no-store`, and sanitized `Content-Disposition` → logs non-deduplicable `DOCUMENT_VIEW` or `DOCUMENT_DOWNLOAD`.
4. **Delete**: Owner-only `DELETE /api/documents/:id` → atomic DB delete (`Document` + cascading `DocumentPermission`) + `DOCUMENT_DELETE` audit log → `deletePrivateFile()` unlinks stored bytes.

### 5.3 Permission Lifecycle

1. **Grant (`POST /api/documents/:id/share`)**: Owner-only; resolves registered recipient by email, prevents self-sharing, creates or reactivates a `DocumentPermission` (`VIEW` or `DOWNLOAD`) inside an audited transaction (`DOCUMENT_SHARE`).
2. **Update (`PATCH /api/permissions/:id`)**: Owner-only; updates an active grant between `VIEW` and `DOWNLOAD` and appends `PERMISSION_UPDATE`.
3. **Revoke (`DELETE /api/permissions/:id`)**: Owner-only; sets `revokedAt = now` and appends `ACCESS_REVOKE`. Subsequent recipient access attempts immediately fail authorization with `404` and record `UNAUTHORIZED_ACCESS`.

### 5.4 Audit-Log Lifecycle

1. **Write Serialization**: All audit-generating transactions execute through `withAuditWriteLock()` so `sequence` and `previousHash` remain strictly linear inside the single Node.js process.
2. **Hash Calculation**: `currentHash` binds `id`, `sequence`, `actorId`, `eventType`, `documentId`, `documentOwnerId`, `recipientId`, canonical `metadata`, `createdAt`, and `previousHash`.
3. **Deduplication Guard**: `NON_DEDUPLICABLE_AUDIT_EVENTS` blocks `Idempotency-Key` suppression for `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, and `UNAUTHORIZED_ACCESS`.
4. **Immutability**: SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers abort out-of-band SQL edits; `/api/audit-logs*` mutation HTTP methods return `405`.
5. **Scoped Reading & Verification**: `GET /api/audit-logs` returns only events relevant to the authenticated user with allowlist redaction on `UNAUTHORIZED_ACCESS` for non-owners; `GET /api/audit-logs/verify` validates the full chain in 500-row batches and returns a redacted status payload.

---

## 6. Private File Storage Architecture

- **Location**: Resolved from `STORAGE_DIR` (default `./backend/storage`), outside `dist/` and never mounted on `express.static()`.
- **Naming**: All uploaded files are stored as `${crypto.randomUUID()}${cleanExt}`; client-supplied filenames are sanitized and kept solely in SQLite metadata for display and RFC 6266/5987 `Content-Disposition` headers.
- **Path Confinement**: `resolveSafeStoragePath()` rejects null bytes, `..`, `/`, `\`, basename mismatches, and any resolved path not starting with `baseDir + path.sep`.
- **POSIX Permissions**: `hardenStoragePermissions()` runs on startup and enforces `0700` on `STORAGE_DIR` and `0600` on UUID storage files; `writePrivateFile()` writes files with `{ mode: 0o600 }`.
- **Integrity**: SHA-256 checksum is computed on write, persisted in `Document.sha256Checksum`, and re-verified on every read before bytes are transmitted.

---

## 7. API Structure

All API routes are mounted under `/api` in `backend/src/app.ts` and protected by `apiRateLimiter` (400 req / 15 min) and the raw URL path-traversal filter.

| Group | Method & Path | Middleware / Access | Purpose |
| --- | --- | --- | --- |
| **Health** | `GET /api/health` | Public (API limiter) | Liveness check (`{ "status": "ok" }`) |
| **Auth** | `POST /api/auth/register` | `authRateLimiter`, `verifyOriginHeader` | Create account + session |
| **Auth** | `POST /api/auth/login` | `authRateLimiter`, `verifyOriginHeader` | Authenticate + create session |
| **Auth** | `POST /api/auth/logout` | `requireAuth`, `requireCsrf` | Revoke session + clear cookie |
| **Auth** | `GET /api/auth/me` | `requireAuth` | Fetch current user, CSRF token, expiry |
| **Auth** | `PATCH /api/auth/profile` | `requireAuth`, `requireCsrf` | Update display name |
| **Auth** | `POST /api/auth/change-password` | `requireAuth`, `requireCsrf`, `authRateLimiter` | Rotate password, sessions, and CSRF token |
| **Auth** | `GET /api/auth/dashboard` | `requireAuth` | Vault summary metrics + recent audit feed |
| **Documents** | `POST /api/documents` | `requireAuth`, `requireCsrf`, `uploadRateLimiter`, Multer | Validate & upload document |
| **Documents** | `GET /api/documents` | `requireAuth` | List owned documents |
| **Documents** | `GET /api/documents/shared-with-me` | `requireAuth` | List active incoming shares |
| **Documents** | `GET /api/documents/shared-by-me` | `requireAuth` | List outgoing shares |
| **Documents** | `GET /api/documents/:id` | `requireAuth` (Owner / Recipient) | Get document metadata (+ grants for owner) |
| **Documents** | `GET /api/documents/:id/view` | `requireAuth` (Owner / `VIEW` / `DOWNLOAD`) | Inline preview stream (SHA-256 verified) |
| **Documents** | `GET /api/documents/:id/download` | `requireAuth` (Owner / `DOWNLOAD`) | Attachment download stream (SHA-256 verified) |
| **Documents** | `DELETE /api/documents/:id` | `requireAuth`, `requireCsrf` (Owner) | Delete document + physical file |
| **Permissions** | `POST /api/documents/:id/share` | `requireAuth`, `requireCsrf` (Owner) | Grant `VIEW` or `DOWNLOAD` permission |
| **Permissions** | `GET /api/documents/:id/permissions` | `requireAuth` (Owner) | List grants for a document |
| **Permissions** | `PATCH /api/permissions/:id` | `requireAuth`, `requireCsrf` (Owner) | Update grant level |
| **Permissions** | `DELETE /api/permissions/:id` | `requireAuth`, `requireCsrf` (Owner) | Immediately revoke grant |
| **Audit** | `GET /api/audit-logs` | `requireAuth` | List user-scoped audit log entries |
| **Audit** | `GET /api/audit-logs/verify` | `requireAuth`, `auditVerifyRateLimiter` | Verify full SHA-256 audit chain |
| **Audit** | `POST/PUT/PATCH/DELETE /api/audit-logs*` | `requireAuth` | Rejected with `405 AUDIT_LOG_IMMUTABLE` |

Unknown `/api/*` paths return `404 ENDPOINT_NOT_FOUND` without falling through to the SPA HTML handler.

---

## 8. Security Boundaries

1. **Browser ↔ Server Boundary**: Untrusted client input; all authentication, authorization, CSRF, file validation, and audit logging happen exclusively on the server. Session cookies are `HttpOnly`; CSRF tokens never touch web storage.
2. **Reverse Proxy ↔ Express Boundary**: `X-Forwarded-Proto` and `X-Forwarded-Host` are ignored unless `TRUST_PROXY` explicitly trusts the connecting peer IP (`proxy-addr`).
3. **Tenant ↔ Tenant Boundary**: Strict `ownerId` / active `DocumentPermission` enforcement on every document and permission operation, with uniform `404` denial responses and redacted `UNAUTHORIZED_ACCESS` audit records.
4. **Application ↔ Filesystem Boundary**: Uploads are validated in memory before disk write, confined to `STORAGE_DIR` with UUID filenames (`0700`/`0600`), never served statically, and SHA-256 verified before every read.
5. **Application ↔ Audit Ledger Boundary**: Hash-chained writes are serialized in transactions, protected by SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers, and verifiable end-to-end via `verifyAuditChain()`.
6. **AI Studio Preview vs. Standalone Production Boundary**: Cross-site preview framing and `SameSite=None; Partitioned` preview cookies are strictly gated by `isAiStudioPreviewEnvironment()`, which unconditionally returns `false` whenever `NODE_ENV=production`.
