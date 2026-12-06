# TrustVault Architecture Reference

## High-Level Data & Security Flows

### 1. Authenticated Request Pipeline
1. Browser sends `tv_session` HTTP-only cookie automatically (`withCredentials: true`).
2. For `POST`, `PATCH`, and `DELETE`, Axios attaches `X-CSRF-Token` from React in-memory auth state and `Idempotency-Key` for retry-safe mutations.
3. Express `securityHeaders`, `cors`, and raw-URL path traversal guards inspect the request.
4. `requireAuth` computes `SHA-256(cookieToken)` and verifies an active, non-expired `Session` row in SQLite.
5. `requireCsrf` checks `Origin` host matching and compares `X-CSRF-Token` against `session.csrfToken` using `crypto.timingSafeEqual`.

### 2. Live Document Access & Immediate Revocation Flow
1. `GET /api/documents/:id/view` or `/download` validates UUID format.
2. Service queries `Document` and active `DocumentPermission` (`revokedAt IS NULL`) live from SQLite—never from a cache or signed URL.
3. Access matrix:
   - `OWNER`: View, Download, Share, Update Permissions, Revoke, Delete.
   - `DOWNLOAD`: View, Download.
   - `VIEW`: View only (`403 DOWNLOAD_FORBIDDEN` on `/download`).
   - Revoked / Unshared / Non-existent: Uniform `404 Document not found or access denied`.
4. Backend reads private file via `resolveSafeStoragePath(doc.storageName)` inside `backend/storage/`, streams with `Cache-Control: no-store`, and appends a hash-chained `AuditLog` record.

### 3. Append-Only Audit Hash Chain
Each audit entry is appended inside a serialized Prisma transaction:
- `sequence = previous.sequence + 1` (unique integer index starting at `1`)
- `previousHash = previous.currentHash` (or `"GENESIS"` for sequence `1`)
- `currentHash = SHA-256(canonicalJson({ id, sequence, actorId, eventType, documentId, recipientId, metadata, createdAt, previousHash }))`
- `GET /api/audit-logs/verify` replays this computation from sequence `1` to `N` and flags any sequence gap, broken link, or modified payload.
