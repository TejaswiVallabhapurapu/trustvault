# TrustVault — Security Documentation

This document records the **verified, currently implemented** security controls in TrustVault following Phases 1, 1A, 2, 2A, 2B, 3A, 3B, the targeted session-expiration correction, and the Phase 3C independent security audit. Every control listed below has been verified against the active source code and the 50-test automated security suite (`backend/tests/security.test.ts`).

---

## 1. Password Hashing & Validation

- **Hashing Algorithm (`backend/src/services/auth.service.ts`)**: Passwords are hashed with `bcryptjs` using `BCRYPT_ROUNDS` (default `12`, strictly validated as an integer between `10` and `16`; forced to `4` only in `NODE_ENV=test` / Vitest).
- **Bcrypt 72-Byte Ceiling & Complexity (`backend/src/validators/schemas.ts`)**:
  - Registration and password changes require strong passwords and enforce `Buffer.byteLength(password, 'utf8') <= 72` so bcrypt silently truncating long UTF-8 passwords is impossible.
  - Login and `currentPassword` inputs are capped at 128 characters to prevent oversized hashing payloads.
- **Timing Consistency**: On module initialization, `auth.service.ts` generates a dummy bcrypt hash matching the active `env.bcryptRounds`. Failed logins for nonexistent email addresses still run `bcrypt.compare()` against this dummy hash before returning a generic `401 INVALID_CREDENTIALS` response.
- **Duplicate Registration Sanitization**: Concurrent duplicate registrations catching Prisma `P2002` return a sanitized `409 REGISTRATION_UNAVAILABLE` response (backed by a global `P2002` fallback in `backend/src/middleware/error.middleware.ts`), avoiding `500` errors or raw database error leakage.

---

## 2. Session Management & Revocation

- **Cryptographic Token Generation (`backend/src/services/auth.service.ts`)**: `registerUser()`, `loginUser()`, and `changeUserPassword()` generate **32 random bytes (256 bits)** via `generateSecureToken(32)` for the session token and **24 random bytes (192 bits)** via `generateSecureToken(24)` for the per-session CSRF token.
- **Hashed Token Storage**: Only `sha256Hex(rawToken)` is stored in `Session.tokenHash` in SQLite; plaintext session tokens are never persisted in the database.
- **Server-Side Validation (`backend/src/middleware/auth.middleware.ts`)**: `requireAuth()` hashes the `tv_session` (or `SESSION_COOKIE_NAME`) cookie and verifies an active, non-revoked (`revokedAt IS NULL`), non-expired (`expiresAt > now`) `Session` row in SQLite. Invalid or expired sessions trigger `clearSessionCookie()` and return `401 SESSION_EXPIRED`.
- **Atomic Password-Change Rotation**: `POST /api/auth/change-password` executes inside `withAuditWriteLock(() => prisma.$transaction(...))`: updates `passwordHash`, revokes all active sessions for the user (`revokedAt = now`), issues a replacement session and fresh CSRF token, appends `PASSWORD_CHANGE` to `AuditLog`, and sets the replacement `HttpOnly` cookie.
- **Logout Revocation**: `POST /api/auth/logout` sets `revokedAt = now` on the active session, appends `LOGOUT`, and clears the cookie.
- **Cookie Parity & Environment Modes (`resolveSessionCookieAttributes()`)**:
  - Both `setSessionCookie()` and `clearSessionCookie()` use identical cookie attributes (`Path=/`, `HttpOnly`, and the resolved `Secure`/`SameSite`/`Partitioned` flags).
  - **Standalone Production HTTPS (`NODE_ENV=production`)**: Emits `HttpOnly; Path=/; Secure; SameSite=Lax` over verified HTTPS (unless cross-site embedding is explicitly configured via `CSP_FRAME_ANCESTORS`).
  - **Local HTTP Development**: Emits `HttpOnly; Path=/; SameSite=Lax`.
  - **Verified Non-Production Google AI Studio Preview Only**: When `isAiStudioPreviewEnvironment()` (`nodeEnv !== 'production'`, `nodeEnv !== 'test'`, `APPLET_ID` present, and `APP_URL` matching `https://ais-(dev|pre)-*.run.app`) **and** `permitsCrossSiteEmbedding()` are both true, emits `HttpOnly; Path=/; Secure; SameSite=None; Partitioned` without enabling `TRUST_PROXY`. This branch is unconditionally unreachable when `NODE_ENV=production`.
- **Frontend Session Handling (`src/hooks/useAuth.tsx`, `src/services/api.ts`)**:
  - Zero tokens are written to `localStorage`, `sessionStorage`, or JS-accessible cookies.
  - Login and registration await `GET /api/auth/me` (`authenticateAndVerifySession()`) before establishing authenticated React state.
  - A single module-level Axios response interceptor clears `inMemoryCsrfToken` and invokes the registered auth state reset handler on `401 SESSION_EXPIRED` or `UNAUTHENTICATED` (excluding `/auth/login` and `/auth/register`).

---

## 3. CSRF Protection

Implemented in `backend/src/middleware/csrf.middleware.ts`:

- **Origin & Referer Verification**: `verifyOriginHeader()` validates the scheme and host of `Origin` (or `Referer` fallback) against the trusted request host and allowed CORS origins whenever either header is present (`403 INVALID_ORIGIN` on mismatch). Non-browser requests omitting both headers are permitted past the origin check, while browsers always send `Origin` on cross-origin mutations. Applied to `POST /api/auth/register`, `POST /api/auth/login`, and all `requireCsrf` routes.
- **Per-Session Constant-Time CSRF Token**: `requireCsrf()` always requires a valid `X-CSRF-Token` on authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`) and verifies it against `req.auth.session.csrfToken` using `crypto.timingSafeEqual()` (`constantTimeEqual()`), returning `403 INVALID_CSRF_TOKEN` on failure.
- **Client Delivery**: `src/services/api.ts` holds `inMemoryCsrfToken` exclusively in JavaScript memory and attaches it to `POST`, `PUT`, `PATCH`, and `DELETE` requests alongside `X-Requested-With: XMLHttpRequest`.

---

## 4. Authorization & Multi-Tenant Isolation

- **Server-Side Enforcement**: Every document, permission, and audit route runs `requireAuth`, enforces `requireCsrf` on all state-changing operations, and validates `:id` parameters via `assertValidUuid()`.
- **Uniform `404` Non-Owner Posture**: Unauthorized users attempting to read metadata, view, download, delete, share, inspect permissions, update permissions, or revoke permissions on another user's document receive the same `404` response returned for nonexistent UUIDs, preventing resource enumeration.
- **Granular `VIEW` vs. `DOWNLOAD` Enforcement**:
  - `GET /api/documents/:id/view` permits the owner and active `VIEW` or `DOWNLOAD` recipients.
  - `GET /api/documents/:id/download` permits only the owner and active `DOWNLOAD` recipients; `VIEW`-only recipients receive `403 DOWNLOAD_FORBIDDEN` and generate an `UNAUTHORIZED_ACCESS` audit entry.
- **Immediate Revocation & Deletion**: Revoking a grant sets `revokedAt` immediately, invalidating subsequent requests on the next lookup. Deleting a document removes the DB record (cascading grants) and physical file while retaining audit records.
- **Scoped & Redacted Audit Visibility**: `GET /api/audit-logs` returns only events belonging to the caller's scope and redacts `UNAUTHORIZED_ACCESS` metadata via an explicit allowlist for non-owners.

---

## 5. File Validation & Private Storage

- **Pre-Multer Rate Limiting & Multipart Limits (`backend/src/routes/document.routes.ts`)**: `uploadRateLimiter` (30 req / 15 min) runs before Multer buffers uploads in memory (`files: 1`, `fields: 5`, `fieldSize: 8 KB`, `parts: 6`, `fileSize: env.maxFileSizeBytes` default 10 MB).
- **Strict File Allowlist (`backend/src/utils/fileValidation.ts`)**:
  - Permitted extensions: `.pdf`, `.txt`, `.md`, `.csv`, `.json`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.docx`, `.xlsx`.
  - Rejects filenames with null bytes, `..`, `/`, `\`, or length outside `1..200`.
  - Enforces extension-to-MIME matching, binary magic-byte checks (`.pdf`, `.png`, `.jpg`/`.jpeg`, `.webp`), fatal UTF-8 & control-byte checks (`.txt`, `.md`, `.csv`), strict `JSON.parse()` (`.json`), and deep OOXML inspection (`.docx`, `.xlsx`).
- **Hardened OOXML / ZIP Parser**:
  - Rejects ZIP64 archives, multi-disk archives, encrypted entries, duplicate filenames, Zip-Slip traversal paths, JAR artifacts (`META-INF/`, `.class`), overlapping local header offsets, >500 entries, >15 MB per entry, >25 MB total actual decompressed bytes, >100:1 compression ratio (above 256 KB), XML DTD/ENTITY declarations (XXE), excessive XML nesting (>256 levels), and malformed OOXML XML roots (`[Content_Types].xml`, `word/document.xml`, `xl/workbook.xml`).
- **Private Storage Confinement (`backend/src/config/storage.ts`)**:
  - Stored under `STORAGE_DIR` (default `./backend/storage`), outside `dist/` and never exposed as static assets.
  - Filenames are generated with `crypto.randomUUID() + cleanExt`.
  - `resolveSafeStoragePath()` blocks traversal characters and enforces `resolvedPath.startsWith(baseDir + path.sep)`.
  - API URLs containing raw or encoded traversal patterns (`..`, `%2e%2e`, `%252e`, `%5c`, `%00`) are rejected at `/api` ingress in `backend/src/app.ts`.
- **Safe File Delivery Headers**: `/view` and `/download` emit `Content-Security-Policy: default-src 'none'; sandbox; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, and RFC 6266/5987 sanitized `Content-Disposition`.

---

## 6. SHA-256 File Integrity Verification

- `writePrivateFile()` calculates `sha256Checksum` during upload and persists it on the `Document` row.
- Before every `GET /api/documents/:id/view` and `GET /api/documents/:id/download` response, `readAndVerifyPrivateFile()` re-hashes the bytes read from disk and verifies them in constant time (`constantTimeEqual()`) against `Document.sha256Checksum`.
- On missing files, unreadable files, or checksum mismatches, TrustVault fails closed without sending unverified bytes and records a `FILE_INTEGRITY_FAILURE` audit event.

---

## 7. Audit-Log Hash Chain & Database Immutability

- **Cryptographic Hash Chain (`backend/src/services/audit.service.ts`)**: Each `AuditLog` entry links sequentially (`sequence`, `previousHash` starting from `GENESIS`) via SHA-256 over canonical JSON covering `id`, `sequence`, `actorId`, `eventType`, `documentId`, `documentOwnerId`, `recipientId`, `metadata`, `createdAt`, and `previousHash`.
- **Write Serialization**: All audit-writing transactions execute under `withAuditWriteLock()` so sequence order and hash links remain consistent within the single backend process.
- **Database-Level Immutability (`backend/src/config/prisma.ts`, migrations)**:
  - SQLite triggers `AuditLog_prevent_update` and `AuditLog_prevent_delete` abort any `UPDATE` or `DELETE` against `AuditLog`.
  - `PRAGMA foreign_keys = ON` and `DocumentPermission` `CHECK ("permission" IN ('VIEW', 'DOWNLOAD'))` are enforced by SQLite.
- **API Immutability**: `POST`, `PUT`, `PATCH`, and `DELETE` requests to `/api/audit-logs` or `/api/audit-logs/:id` return `405 AUDIT_LOG_IMMUTABLE`.
- **Anti-Suppression Guard**: `NON_DEDUPLICABLE_AUDIT_EVENTS` blocks client-supplied `Idempotency-Key` values from deduplicating or suppressing `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, or `UNAUTHORIZED_ACCESS`.
- **Bounded & Redacted Verification**: `verifyAuditChain()` reads in 500-row cursor batches; `GET /api/audit-logs/verify` returns only `{ valid, status, checkedAt, message }`.

---

## 8. Content Security Policy & HTTP Security Headers

Implemented in `backend/src/middleware/securityHeaders.middleware.ts`:

- **All Responses**:
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Cross-Origin-Opener-Policy: same-origin-allow-popups`
  - `X-DNS-Prefetch-Control: off`
  - `X-Powered-By` disabled (`app.disable('x-powered-by')`)
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (emitted **only** when `NODE_ENV=production` and the request arrived over verified HTTPS).
- **API Routes (`/api` and `/api/*`, case-insensitive)**:
  - `X-Frame-Options: DENY`
  - `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`
- **SPA HTML Routes**:
  - Production (`NODE_ENV=production`): `script-src 'self'` (strict — no `'unsafe-inline'`, no `'unsafe-eval'`), `default-src 'self'`, `base-uri 'self'`, `object-src 'none'`, `form-action 'self'`, `style-src 'self' 'unsafe-inline' https://fonts.googleapis.com`, `font-src 'self' data: https://fonts.gstatic.com`, `img-src 'self' data: blob:`, `connect-src 'self'`, `frame-src 'self' blob:`, `worker-src 'self' blob:`, `frame-ancestors <resolved>`.
  - Development (`NODE_ENV=development`): adds `'unsafe-inline'` to `script-src` solely for Vite React Fast Refresh preamble injection.
  - `frame-ancestors` defaults strictly to `'self'` (with `X-Frame-Options: SAMEORIGIN`) in standalone/production deployments. Only verified non-production AI Studio preview runtimes default to `'self' https://aistudio.google.com`. Explicit `CSP_FRAME_ANCESTORS` rejects wildcards and control characters at startup.

---

## 9. CORS & Trusted Proxy Configuration

- **Strict Allowlist CORS (`backend/src/app.ts`)**: Accepts only origins explicitly listed in `CORS_ORIGIN` (or matching `APP_URL` origin if set), with `credentials: true`, restricted methods (`GET`, `POST`, `PATCH`, `DELETE`, `OPTIONS`), and restricted headers (`Content-Type`, `X-CSRF-Token`, `X-Requested-With`, `Idempotency-Key`). Never uses wildcard `*` with credentials. In `NODE_ENV=production`, `CORS_ORIGIN` defaults to empty (`""`) unless configured explicitly.
- **Strict `TRUST_PROXY` (`backend/src/config/env.ts`, `csrf.middleware.ts`)**:
  - Defaults to `false` (direct peer IP; ignores spoofed `X-Forwarded-*` headers).
  - Startup parsing rejects `TRUST_PROXY=true`, invalid hop counts, and `/0` catch-all CIDRs (`0.0.0.0/0`, `::/0`).
  - Forwarded headers (`X-Forwarded-Proto`, `X-Forwarded-Host`) are trusted only when Express's compiled `proxy-addr` trust function confirms the connecting socket peer is trusted.

---

## 10. Rate Limiting

Implemented in `backend/src/middleware/rateLimit.middleware.ts` (`standardHeaders: true`, `legacyHeaders: false`, 15-minute sliding/fixed windows):

| Limiter | Scope | Default Limit (per 15 min) |
| --- | --- | --- |
| `apiRateLimiter` | All `/api/*` endpoints | 400 requests |
| `authRateLimiter` | `/api/auth/register`, `/api/auth/login`, `/api/auth/change-password` | 30 requests |
| `uploadRateLimiter` | `POST /api/documents` (applied **before** Multer buffering) | 30 requests |
| `auditVerifyRateLimiter` | `GET /api/audit-logs/verify` | 20 requests |

---

## 11. Filesystem Permissions

On POSIX platforms, startup routines automatically enforce restrictive permissions (skipping symlinks):

- `STORAGE_DIR` (`backend/storage/`): mode **`0700`** (owner read/write/execute only).
- Stored UUID document files (`backend/storage/<uuid>.<ext>`): written and hardened to mode **`0600`** (owner read/write only).
- SQLite database file (`backend/prisma/dev.db`) and companion `-wal`, `-shm`, `-journal` files: hardened to mode **`0600`** by `hardenDatabaseFilePermissions()`.

---

## 12. Known Security Limitations & Accepted Trade-Offs

The following verified limitations and accepted trade-offs were confirmed during the Phase 3C independent security audit:

1. **Development-Only Dependency Advisories (0 Production Advisories)**:
   - `bun audit --prod` reports **0 vulnerabilities** across all 132 production packages.
   - `bun audit` reports 2 high-severity transitive advisories confined exclusively to the `prisma@6.19.3` CLI dev dependency (`@prisma/config > deepmerge-ts@7.1.5` [`GHSA-ggr8-5vv4-36mx`] and `effect@3.21.0` [`GHSA-7589-6fvf-x4pw`]). Neither package runs in the production Express server or Vite bundle. Resolving them requires a breaking upgrade to Prisma 7.x.
2. **Single-Node In-Memory Concurrency & Rate-Limiting**:
   - `withAuditWriteLock()` (`backend/src/services/audit.service.ts`) and `express-rate-limit` counters (`backend/src/middleware/rateLimit.middleware.ts`) reside in Node.js process memory. Combined with SQLite and local filesystem storage, TrustVault must run as a **single backend instance**.
3. **No Scheduled Cleanup for Expired Sessions & Idempotency Records**:
   - Expired/revoked `Session` rows and historical `IdempotencyRecord` rows remain in SQLite until manually pruned during maintenance (see [`OPERATIONS.md`](./OPERATIONS.md)).
4. **Synchronous Bounded OOXML Decompression**:
   - `zlib.inflateRawSync()` in `backend/src/utils/fileValidation.ts` executes synchronously on the Node.js event loop, mitigated by the 10 MB upload cap, 25 MB total actual decompressed cap, 15 MB per-entry cap, 100:1 ratio limit, and `uploadRateLimiter` (30/15m).
5. **Recipient Email Existence Signal on Share (Intentional UX Trade-Off)**:
   - `POST /api/documents/:id/share` returns `404 RECIPIENT_NOT_FOUND` vs. `201` to authenticated document owners (rate-limited by `apiRateLimiter`) so owners know immediately if a recipient is unregistered.
6. **CSP `style-src 'unsafe-inline'` Trade-Off**:
   - SPA HTML responses permit `'unsafe-inline'` in `style-src` for Tailwind/React runtime styles while maintaining strict `script-src 'self'` in production.
7. **Inline PDF Preview via Client `blob:` `<iframe>`**:
   - `src/components/DocumentViewer.tsx` previews server-validated PDFs via a client-constructed `blob:` URL in an unsandboxed `<iframe>` (required for browser PDFium rendering). Direct `/api/documents/:id/view` responses still emit `Content-Security-Policy: default-src 'none'; sandbox; frame-ancestors 'none'`.
8. **Optional Phase 3C Defense-in-Depth Improvements (Not Yet Implemented)**:
   - **Symlink rejection on file read**: `readAndVerifyPrivateFile()` in `backend/src/config/storage.ts` reads via `fs.promises.readFile()` without an explicit `lstat` / `O_NOFOLLOW` symlink check (mitigated by `0700` storage permissions and mandatory SHA-256 verification).
   - **Structured 500 error logging**: `errorHandler()` in `backend/src/middleware/error.middleware.ts` logs raw `err` via `console.error('[TrustVault Error]', err)` on unexpected 500s (never leaked to HTTP clients, but server logs could record internal query metadata).
   - **Stale in-flight `401` after password rotation**: If an unrelated pre-rotation background request resolves with `401 SESSION_EXPIRED` after `POST /api/auth/change-password` succeeds, the frontend Axios interceptor fails closed and resets client auth state (UX edge case, not a security bypass).
