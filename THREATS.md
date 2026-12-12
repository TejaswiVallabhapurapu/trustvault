# TrustVault — Threat Model & Security Analysis

This document defines the security assumptions, protected assets, attacker profiles, attack surfaces, implemented mitigations, and honest known limitations of **TrustVault**.

---

## 1. Security Assumptions

1. **Trusted Server Runtime**: The Node.js/Express backend process, its environment configuration, and the host OS filesystem permissions protecting `backend/storage/` and `backend/prisma/dev.db` are assumed to be controlled by the deployment operator.
2. **Untrusted Client**: The browser, React frontend, network intermediaries, and all HTTP parameters (headers, cookies, multipart filenames, route IDs, and JSON bodies) are treated as untrusted.
3. **Transport Security in Production**: Production deployments must run behind TLS/HTTPS so HTTP-only cookies carry `Secure` and credentials cannot be intercepted in transit.

---

## 2. Assets to Protect

| Asset | Confidentiality | Integrity | Availability |
| --- | --- | --- | --- |
| Uploaded Private Documents (`backend/storage/`) | High — accessible only to owner or explicitly authorized recipients | High — SHA-256 checksum recorded on upload | Medium |
| User Credentials (`User.passwordHash`) | High — never stored in plaintext or returned in API responses | High | High |
| Session Tokens (`Session.tokenHash`, `tv_session` cookie) | High — raw token never persisted in SQLite | High | High |
| Permission Grants (`DocumentPermission`) | Medium — recipient lists visible only to document owners | High — owner-only mutation | High |
| Audit Ledger (`AuditLog`) | Medium — scoped to actor, recipient, or document owner | High — append-only SHA-256 hash chain | High |

---

## 3. Potential Attackers

1. **Unauthenticated External Attacker**: Probes `/api/documents/*`, guesses UUIDs, attempts brute-force login, or sends path traversal payloads.
2. **Malicious Authenticated User (Horizontal Escalation)**: Registers a valid account and attempts to read, download, share, revoke, or delete documents owned by other users.
3. **Over-Privileged Recipient (Vertical/Permission Escalation)**: Holds a legitimate `VIEW` grant and attempts to call `/download`, call `PATCH /api/permissions/:id` to upgrade themselves to `DOWNLOAD`, re-share the document with a third party, or delete the document.
4. **Revoked Former Recipient**: Retains a previously valid document UUID or browser tab after revocation and attempts to replay `/view` or `/download` requests.
5. **Cross-Site Attacker (CSRF / XSS)**: Attempts to trick an authenticated user's browser into issuing forged `POST`/`PATCH`/`DELETE` requests or executing embedded scripts via uploaded documents.
6. **Post-Hoc Log Tamperer**: Gains write access to the SQLite database file and attempts to edit or delete specific rows in `AuditLog` to erase evidence of unauthorized access.

---

## 4. Attack Surfaces & Threat Mitigations

### 4.1 Authentication Threats
- **Credential Stuffing & Brute Force**: Mitigated with `express-rate-limit` on `/api/auth/login` and `/api/auth/register`, minimum password complexity enforced via Zod, and `LOGIN_FAILURE` audit logging.
- **Password Database Compromise**: Passwords are salted and hashed using `bcryptjs` (12 rounds outside test mode). Plaintext passwords are never logged or stored.
- **Timing-Based Account Enumeration**: Failed logins against non-existent email addresses still run `bcrypt.compare` against a dummy bcrypt hash to equalize response timing, and return a generic `"Invalid email or password."` error.

### 4.2 Session & CSRF Security
- **XSS Session Theft**: Session tokens are issued strictly in `HttpOnly` cookies (`tv_session`) and are never stored in `localStorage` or `sessionStorage`.
- **Database Session Leakage**: SQLite stores only `SHA-256(rawSessionToken)` in `Session.tokenHash`, so read-only compromise of the `Session` table does not yield reusable cookies.
- **Session Fixation & Stale Sessions**: Sessions have an explicit `expiresAt` timestamp and `revokedAt` column. Logging out revokes the session row immediately; changing a user's password revokes all other active sessions.
- **Cross-Site Request Forgery (CSRF)**: State-changing authenticated routes (`POST`, `PATCH`, `DELETE`) verify both the `Origin` header (matching host or allowlisted `CORS_ORIGIN`) and a per-session `X-CSRF-Token` header held only in JS memory and checked using `crypto.timingSafeEqual`. Wildcard CORS (`*`) is never used with credentials.

### 4.3 Authorization Threats (G1, G3, G4)
- **Insecure Direct Object References (IDOR) & Enumeration**: Every document endpoint validates strict UUID format, queries SQLite for `ownerId` or an active `DocumentPermission` (`revokedAt IS NULL`), and returns an identical `404 Document not found or access denied` response for both unauthorized and non-existent document IDs.
- **Permission Bypass (`VIEW` -> `DOWNLOAD`)**: `/api/documents/:id/download` explicitly checks `role === 'OWNER' || role === 'DOWNLOAD'` on the server and returns `403 DOWNLOAD_FORBIDDEN` for `VIEW` recipients while recording `UNAUTHORIZED_ACCESS`.
- **Owner-Only Bypass**: `POST /api/documents/:id/share`, `PATCH /api/permissions/:id`, `DELETE /api/permissions/:id`, and `DELETE /api/documents/:id` verify `document.ownerId === req.auth.user.id` server-side before modifying state.

### 4.4 File Upload & Storage Threats
- **Path Traversal**:
  - URL middleware rejects raw or percent-encoded `..`, `%2e%2e`, `%5c`, and null bytes on `/api/*`.
  - Multer is configured with `preservePath: true` so raw client filenames reach `validateUploadedFile()`, which explicitly rejects filenames containing `..`, `/`, `\`, or `\0` with HTTP 400.
  - Physical files are never saved under user-supplied names; every file is stored under `${crypto.randomUUID()}${safeExtension}`.
  - `resolveSafeStoragePath()` normalizes with `path.resolve` and verifies `resolvedPath.startsWith(STORAGE_DIR + path.sep)`.
- **Unrestricted File Upload / Spoofing**: Enforces an explicit extension allowlist, MIME type allowlist, 10 MB size cap, and binary magic-byte checks for PDF, PNG, JPEG, WEBP, DOCX, and XLSX.
- **Direct Public Access & Stored XSS**: Files live in `backend/storage/`, completely outside Vite's public/dist serving tree. `/view` responses include `X-Content-Type-Options: nosniff` and `Content-Security-Policy: default-src 'none'; sandbox` so uploaded files cannot execute scripts in the application's origin.

### 4.5 Immediate Access Revocation Threats (G2)
- **Cached Authorization / Signed URL Replay**: TrustVault issues no pre-signed file URLs and maintains no long-lived permission cache. Every `/documents/:id`, `/view`, and `/download` request queries `DocumentPermission` live in SQLite (`revokedAt IS NULL`) and responds with `Cache-Control: no-store, no-cache, must-revalidate, private`.
- **Transactional Atomicity**: Setting `revokedAt` and appending `ACCESS_REVOKE` execute inside a single Prisma database transaction.

### 4.6 Audit Log Integrity Threats (G5)
- **Application-Level Mutation**: `AuditLog` has no `update` or `delete` methods in application services, and `POST`/`PUT`/`PATCH`/`DELETE` requests to `/api/audit-logs*` return `405 Method Not Allowed`. Document deletion does not cascade-delete audit entries.
- **Row Tampering or Deletion**: Each audit entry has a strictly monotonic `sequence` number and `currentHash = SHA-256(canonicalJson({ id, sequence, actorId, eventType, documentId, recipientId, metadata, createdAt, previousHash }))`. `verifyAuditChain()` recomputes the entire chain from `GENESIS` and detects modified payloads, broken hash links, or sequence gaps.
- **Duplicate Events on Retries**: For operations eligible for idempotency, clients pass `Idempotency-Key` headers; the backend records `IdempotencyRecord` and unique `AuditLog.idempotencyKey` inside the same serialized transaction so retried requests replay the original response without duplicating state or audit entries. Security-critical events, including `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, and `UNAUTHORIZED_ACCESS`, are excluded from client-controlled deduplication through `NON_DEDUPLICABLE_AUDIT_EVENTS`.

---

## 5. Honest Known Limitations

1. **Already Downloaded Copies**: Once a user with `DOWNLOAD` permission downloads a file to their local computer (or captures a screenshot while using `VIEW`), TrustVault cannot remotely delete or expire that local copy after revocation. Revocation guarantees only that all future server requests are blocked.
2. **Privileged Database / OS Administrator**: A SHA-256 hash chain stored solely inside a local SQLite database detects selective row edits, deletions, or reordering, **not** a privileged DBA or root host attacker who rewrites the entire SQLite file from `GENESIS` and recomputes every hash. Defending against a compromised host administrator requires periodically anchoring chain head hashes to an external append-only store or hardware-backed WORM service.
3. **Single-Process Write Serialization**: The audit chain lock (`withAuditWriteLock`) serializes writes within one Node.js process paired with SQLite's unique `sequence` constraint and busy timeout. Running multiple horizontal backend replicas against a single SQLite file is not supported; multi-node deployments would require a client-server database with serializable transactions or advisory locks.
4. **No Malware Antivirus Scanning**: File uploads validate extension, MIME type, size, and binary header signatures, but do not run a dedicated antivirus engine (e.g., ClamAV) against macro-embedded Office documents or polyglot PDFs.
5. **Browser PDF Inline Controls**: For `VIEW`-only PDF files, the server strictly enforces `Content-Disposition: inline` and blocks `/download` with HTTP 403, and the frontend hides the PDF toolbar via `#toolbar=0`, but a technical user inspecting network responses in browser DevTools can still save bytes rendered to their own browser memory. This is inherent to web-based viewing without proprietary DRM.
