# TrustVault — Development Prompts & Engineering Log

This document is an honest historical engineering log of how **TrustVault — Secure Document Sharing System** was designed, built, audited, debugged, and deployed using AI-assisted development under human review and phase-gated approval for the **Snovasys Fresher Hiring Challenge 2026**.

Throughout development, the AI tool was used to propose implementations, perform read-only security investigations, and write regression tests, while I defined security goals, ran independent review prompts, executed manual multi-account browser testing, rejected incomplete or inaccurate outputs, and approved each targeted fix before moving forward.

---

## 1. Initial Specification & Architectural Planning

### Primary Assignment Prompt

Build **TrustVault — Secure Document Sharing System** as a local-first full-stack web application using React, TypeScript, Vite, Tailwind CSS, React Router, Axios, Node.js, Express.js, Prisma ORM, SQLite, bcrypt, HTTP-only session cookies, private local file storage, and Vitest + Supertest — strictly without Firebase or any paid external service — satisfying security guarantees **G1–G5** and passing the initial mandatory security test suite.

- **Initial Project Setup Commit:** [`8137725`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/8137725749153f04ad4a58758a3a29eae05f85b1)

### Key Architectural Decisions Established Early

1. **No Raw Session Tokens in SQLite**: Store `SHA-256(rawToken)` in `Session.tokenHash` so read-only database exposure cannot hijack active sessions.
2. **Per-Session In-Memory CSRF Tokens**: Generate a 24-byte random `csrfToken` per session, keep it strictly in React/JS memory (never `localStorage` or `sessionStorage`), and verify it using `crypto.timingSafeEqual` alongside `Origin`/`Referer` validation on mutating requests.
3. **Non-Cascading Audit Trail**: Keep `AuditLog.documentId` and `AuditLog.recipientId` as indexed string identifiers without cascading foreign-key deletes so deleting a document or user never erases or breaks the historical SHA-256 hash chain.
4. **Deterministic Hash Serialization**: Implement recursive sorted-key `canonicalJson()` before computing SHA-256 so hash verification is immune to JavaScript object key ordering differences.
5. **Memory-Buffered Upload Validation**: Buffer uploads in Multer `memoryStorage()` (capped at 10 MiB) and validate extension, MIME type, binary magic bytes, and path safety *before* writing any bytes to private storage (`<uuid><ext>`).
6. **Uniform Error Responses Against Enumeration**: Return identical `404` responses for unauthorized document IDs and nonexistent UUIDs so non-owners cannot distinguish private documents from missing IDs.

---

## 2. Initial Debugging Incidents (Early Implementation Milestone)

Running the initial automated Vitest + Supertest suite surfaced two real technical issues that were diagnosed and fixed rather than bypassed. *(Because these occurred during early setup before granular per-issue commits were tracked, no separate standalone commit hash is assigned to either fix.)*

### Incident A: Prisma SQLite `PRAGMA busy_timeout` Execution Mode

- **Failure Observed**: The initial test run failed in `beforeAll` with:
  `PrismaClientKnownRequestError: Execute returned results, which is not allowed in SQLite.` at `prisma.$executeRawUnsafe('PRAGMA busy_timeout = 5000;')`.
- **Root Cause**: Unlike `PRAGMA foreign_keys = ON;`, SQLite's `PRAGMA busy_timeout = 5000;` returns a single result row containing the configured timeout value. Prisma's `$executeRawUnsafe` rejects statements that return rows.
- **Correction**: Updated `backend/src/config/prisma.ts` to execute `prisma.$queryRawUnsafe('PRAGMA busy_timeout = 5000;')` and re-ran the suite.
- **Lesson Learned**: SQLite PRAGMAs that return values behave like queries under Prisma and must be tested directly against the real SQLite driver rather than assumed to behave identically to DDL statements.

### Incident B: Path Traversal Upload Filename Sanitization Layering

- **Failure Observed**: Security Test #11 (uploading a file named `../../etc/passwd.txt`) initially received `201 Created` instead of `400 Bad Request`.
- **Root Cause**: Two layers stripped directory components by default:
  1. Multer/Busboy strips path prefixes from `file.originalname` unless `preservePath: true` is configured.
  2. Supertest's underlying `superagent.attach(..., { filename })` also runs `path.basename()` client-side before transmitting the multipart payload.
- **Correction**:
  1. Enabled `preservePath: true` in `backend/src/routes/document.routes.ts` so raw client-supplied filenames reach `validateUploadedFile()`, which explicitly rejects `..`, `/`, `\`, and `\0` with HTTP `400 PATH_TRAVERSAL_REJECTED`.
  2. Updated Test #11 in `backend/tests/security.test.ts` to send a raw crafted `multipart/form-data` body (`filename="../../etc/passwd.txt"`), accurately simulating an attacker bypassing client-side sanitization.
  3. Kept `resolveSafeStoragePath()` confinement checks as defense-in-depth at the storage layer.
- **Lesson Learned**: Security tests can produce false negatives (or mask missing server validation) if the HTTP test client sanitizes malicious payloads before they reach the server.

### Early Milestone Verification

- Generated initial SQLite migration and Prisma Client v6.19.3 cleanly.
- Verified the initial **14-scenario** mandatory security suite (plus CSRF Test 15 in `backend/tests/security.test.ts`), TypeScript compilation (`npm run lint`), and Vite production build (`npm run build`).

---

## 3. Chronological Dated Engineering Entries

## Entry 1 — Audit-Trail Immutability, Database Constraints, and Pre-Retrieval File Integrity Verification
*(Authorization, Access-Control, and Audit-Trail Integrity)*

**Date:** December 7, 2026

**Request to AI:** Harden TrustVault's audit-trail integrity and file retrieval pipeline so that: (1) valid document permissions are enforced at the database layer, (2) document ownership remains traceable in audit logs even after document deletion, (3) audit rows cannot be mutated or deleted at the SQLite layer, and (4) stored files are verified against their SHA-256 checksum before any bytes are served.

**AI output:** The AI proposed and implemented a Prisma schema update and SQL migration (`20261207162500_phase1_audit_immutability_and_constraints/migration.sql`) adding `AuditLog.documentOwnerId`, a SQLite `CHECK ("permission" IN ('VIEW', 'DOWNLOAD'))` constraint on `DocumentPermission`, and SQLite `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers on `AuditLog`, alongside `readAndVerifyPrivateFile()` and `FILE_INTEGRITY_FAILURE` audit logging across `storage.ts`, `audit.service.ts`, `document.service.ts`, `permission.service.ts`, `hash.ts`, and `security.test.ts`.

**Problem or limitation discovered:** In the initial implementation, permission values (`VIEW` / `DOWNLOAD`) were validated only at the application layer, deleting a document severed the link needed to prove which owner should retain visibility into historical audit records, and serving a stored file without re-computing its SHA-256 digest risked returning silently corrupted or out-of-band tampered file contents—or leaking internal storage paths on read errors.

**Investigation and correction:** I reviewed the Phase 1 security requirements and approved database-level enforcement alongside service-level verification:

- Added `CHECK ("permission" IN ('VIEW', 'DOWNLOAD'))` and `AuditLog_prevent_update` / `AuditLog_prevent_delete` triggers in SQLite so direct database tampering or invalid writes fail closed at the engine layer.
- Added `documentOwnerId` to `AuditLog` and included it in the canonical SHA-256 audit hash calculation so out-of-band tampering of `documentOwnerId` breaks chain verification and owner-only visibility persists after deletion.
- Enforced `readAndVerifyPrivateFile()` before streaming bytes on `/view` and `/download`; missing, unreadable, or checksum-mismatched files fail closed without leaking paths or contents and append a `FILE_INTEGRITY_FAILURE` audit event.

**What was learned:** Application-layer validation alone is insufficient for audit and storage integrity; enforcing immutability triggers and `CHECK` constraints in SQLite and verifying SHA-256 digests immediately before retrieval closes out-of-band integrity gaps.

**Verification:** Covered by automated security tests in `backend/tests/security.test.ts` — specifically Test 17 (tampered/missing files blocked on `/view` and `/download` without path/content leakage), Test 18 (SQLite triggers block `UPDATE`/`DELETE` on `AuditLog`, `CHECK` rejects invalid permissions, foreign keys remain enabled), Test 19 (document deletion removes physical file while retaining owner-only audit history), Test 21 (unreadable storage file records `FILE_INTEGRITY_FAILURE`), and Test 23 (tampering with `AuditLog.documentOwnerId` detected by `verifyAuditChain()`).

**Related commit:** [`b922192`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/b9221925509bee3601ef09a341b6b78008860afb)

---

## Entry 2 — Audit-Log Authorization Scoping and UUID Existence Probing Prevention
*(Authorization, Access-Control, and Audit-Trail Integrity)*

**Date:** December 7, 2026

**Request to AI:** Audit and harden document-scoped audit-log queries (`GET /api/audit-logs?documentId=...`) and unauthorized-access log visibility so non-owners cannot probe whether private document UUIDs exist or read sensitive metadata from unauthorized audit records.

**AI output:** The AI updated `backend/src/services/audit.service.ts`, `backend/src/config/storage.ts`, and `backend/tests/security.test.ts` to tighten `listUserAuditLogs()` filtering and metadata redaction.

**Problem or limitation discovered:** Filtering audit logs by `documentId` as a non-owner created a cross-tenant UUID existence probing risk: if an attacker attempted an unauthorized action against a target document UUID and then queried their own audit logs filtered by that `documentId`, returning the resulting `UNAUTHORIZED_ACCESS` record—or exposing the target filename, UUID, or recipient email inside that entry—would confirm that the private document existed and reveal confidential metadata.

**Investigation and correction:** Following security review of audit-log authorization boundaries, I approved strict ownership and event-type scoping in `listUserAuditLogs()` (`backend/src/services/audit.service.ts`):

- When `options.documentId` is supplied, non-owner clauses explicitly exclude `UNAUTHORIZED_ACCESS` (`eventType: { not: AuditEventType.UNAUTHORIZED_ACCESS }`), preventing attackers from using the `documentId` query filter as an existence oracle.
- For any `UNAUTHORIZED_ACCESS` record where the requester is not the document owner (`!isOwnedByRequester(log)`), the serializer redacts `documentId`, target filename, and recipient PII—both before and after document deletion.

**What was learned:** Access-control hardening on primary document endpoints (`404` anti-enumeration) can be bypassed if secondary audit or reporting endpoints expose unfiltered cross-tenant references. Authorization scoping must be enforced consistently on both query predicates and response projections.

**Verification:** Covered by `backend/tests/security.test.ts` Test 20 (*Audit-log confidentiality redacts target filename, UUID, and recipient PII for unauthorized non-owners before and after deletion*) and reinforced in later cross-tenant probing checks (Test 41).

**Related commit:** [`05725d9`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/05725d987054d72556b31e3c0331529a475616de)

---

## Entry 3 — Authentication Timing Defense, Uniform 404 Masking, Content Validation, and Proxy/CSP Hardening
*(Authorization and Access Control)*

**Date:** December 7, 2026

**Request to AI:** Conduct Phase 2 security hardening across authentication, authorization responses, file upload content inspection, reverse-proxy trust handling, CSRF origin validation, rate limiting, and HTTP security headers (CSP/HSTS).

**AI output:** The AI produced updates across authentication, CSRF, error handling, rate limiting, security headers, document and permission services, file validation (`fileValidation.ts`), server configuration, `PortalFieldScene.tsx`, and expanded automated security tests in `backend/tests/security.test.ts`.

**Problem or limitation discovered:** Several defense-in-depth weaknesses remained before this pass:

1. Login requests for nonexistent emails could complete faster than valid-email password checks if a matching-cost dummy bcrypt verification was not performed.
2. Returning `403` vs `404` on non-owner resource mutations could let authenticated attackers distinguish existing private document/permission IDs from nonexistent IDs.
3. Extension and basic magic-byte checks alone did not validate deeper OOXML/ZIP structure (e.g., Zip-Slip, ZIP-bomb decompression ratios, ZIP64/duplicate entries, XXE) or UTF-8/JSON text validity.
4. Accepting arbitrary `X-Forwarded-Proto` / `X-Forwarded-Host` / `X-Forwarded-For` headers without verified `TRUST_PROXY` validation risked protocol/host spoofing and rate-limit bypass.

**Investigation and correction:** I reviewed and approved coordinated backend hardening across middleware and services:

- Added a dummy bcrypt hash matching configured `BCRYPT_ROUNDS` so nonexistent login attempts take consistent verification time without enabling email enumeration.
- Standardized non-owner resource access and mutation failures to return identical `404` responses to nonexistent IDs while still recording `UNAUTHORIZED_ACCESS` audit logs on the server.
- Strengthened `fileValidation.ts` with strict OOXML/ZIP structural checks, bounded decompression validation, XML/XXE rejection, UTF-8/JSON syntax validation, and multipart field/part limits.
- Hardened `env.ts`, `csrf.middleware.ts`, `securityHeaders.middleware.ts`, and `rateLimit.middleware.ts` with explicit `TRUST_PROXY` parsing (rejecting boolean `true` and `/0` catch-all CIDRs), strict `Origin`/`Referer` scheme+host validation, sandboxed document headers, enforcing CSP (`script-src 'self'` in production), and verified-HTTPS production HSTS.

**What was learned:** Security guarantees depend on closing side channels—timing differences, HTTP status discrepancies, spoofed forwarding headers, and malformed container files—not just checking nominal happy-path permissions.

**Verification:** Covered by automated tests in `backend/tests/security.test.ts` (Tests 24–39 covering OOXML/ZIP/UTF-8/JSON upload validation, Origin/Referer spoofing resistance, enforcing CSP, dummy bcrypt hash cost matching, uniform 404 masking, sandbox `Content-Disposition` headers, `TRUST_PROXY` IPv6/CIDR validation, auth rate limiting, and production HSTS).

**Related commit:** [`4785508`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/4785508bbfab9ae1d05397a657287383f9d746f4)

---

## Entry 4 — Phase 3 Security Review Corrections: Audit Non-Suppression, Cross-Tenant Probing, Environment Validation, and Session Rotation
*(Authorization, Access-Control, and Audit-Trail Integrity)*

**Request to AI:** Perform an independent Phase 3 security review and implement targeted corrections for confirmed findings (F1–F10) plus the observed preview session-expiration issue without breaking existing security guarantees.

**AI output:** The AI implemented backend and frontend hardening across `document.service.ts`, `permission.service.ts`, `audit.service.ts`, `audit.controller.ts`, `auth.service.ts`, `auth.controller.ts`, `auth.middleware.ts`, `env.ts`, `rateLimit.middleware.ts`, `storage.ts`, `prisma.ts`, `api.ts`, `useAuth.tsx`, and expanded `backend/tests/security.test.ts` to 50 tests.

**Problem or limitation discovered:** Independent security review surfaced several concrete issues:

1. **Audit-log suppression via client-supplied `Idempotency-Key` (F1):** A client reusing an `Idempotency-Key` could suppress recording repeated `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, or `UNAUTHORIZED_ACCESS` audit events.
2. **Cross-tenant existence probing and global audit-verify leakage (F2, F8):** Non-owners needed strictly uniform `404` responses and redacted audit feeds across all cross-tenant document/permission endpoints, and `GET /api/audit-logs/verify` needed to avoid leaking global event counts, hashes, or cross-tenant failure IDs.
3. **Configuration and credential hygiene (F3, F4, F7, F9):** Numeric/cookie environment variables needed strict bounds validation at startup; password changes needed bounded `currentPassword`, bcrypt 72-byte limits, and transactional rotation of active session and CSRF tokens; concurrent duplicate registrations needed sanitized `409` handling for Prisma `P2002`; and SQLite/storage POSIX permissions needed automatic `0600`/`0700` hardening.
4. **Session-expiration state handling:** In the embedded Google AI Studio HTTPS preview environment, session cookies required `Secure; SameSite=None; Partitioned` (without enabling `TRUST_PROXY` or weakening standalone production's `Secure; SameSite=Lax`), and frontend login/registration needed to await `apiGetMe()` verification before marking React state authenticated while clearing stale state on `401 SESSION_EXPIRED`/`UNAUTHENTICATED`.

**Investigation and correction:** I required read-only investigation before each fix, approved strictly scoped changes, and requested an independent read-only Phase 3C verification audit afterward:

- Enforced non-deduplicable audit recording for `DOCUMENT_VIEW`, `DOCUMENT_DOWNLOAD`, and `UNAUTHORIZED_ACCESS` while preserving mutation idempotency.
- Enforced uniform cross-tenant `404` responses, redacted audit-verification output (`status: "VERIFIED"` without global counts/hashes), dedicated upload and audit-verify rate limiters, strict startup env parsing, transactional password-change session/CSRF rotation, and automatic POSIX `0600`/`0700` file hardening.
- Scoped preview `SameSite=None; Partitioned` cookies strictly to verified non-production AI Studio preview contexts (`isAiStudioPreviewEnvironment()` always returns `false` when `NODE_ENV=production`).

**What was learned:** Even well-intentioned reliability features like idempotency keys can undermine security audit trails if applied to read/denial events, and security fixes must be re-verified with read-only audits to confirm no regressions were introduced.

**Verification:** Verified by `backend/tests/security.test.ts` (**50/50 tests passed**, including the 12 test cases covering F1–F10—audit non-suppression, cross-tenant probing, startup environment validation, password-change session/CSRF rotation, cookie `SameSite` policy, dedicated upload/audit-verify rate limiters, concurrent duplicate-registration `409` handling, redacted `/api/audit-logs/verify`, POSIX `0700`/`0600` hardening, and dependency/UI sync—plus verified AI Studio preview cookie attributes and `apiGetMe()` frontend session verification), `bun audit --prod` (0 production vulnerabilities), and the Phase 3C independent read-only security audit (`PASS WITH WARNINGS`, 0 Critical/High/Medium findings).

**Related commit:** Included in consolidated December 8 commit [`d6b29d3`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/d6b29d336c5f615907574fe86eb530f243f19ed9) *(not a dedicated commit exclusively for Entry 4—this consolidated update contained related Phase 3 backend/frontend changes and tests alongside broader December 8 documentation and application updates across 38 files).*

---

## Entry 5 — Cross-Account Logout Redirect Leak & Permission Ledger Authorization Investigation
*(Authorization, Access-Control, and Audit-Trail Integrity)*

**Request to AI:** Perform a strictly read-only investigation of an unexpected `UNAUTHORIZED_ACCESS` audit event (`action: LIST_DOCUMENT_PERMISSIONS`, Event ID `9ccd9236-95f9-4630-b362-f84430dab70d`) that appeared in Account A's audit log during manual multi-account testing when Account B signed in—even though Account B never intentionally opened the Permission Ledger—then implement a narrowly scoped frontend-only fix once the root cause was verified.

**AI output:** In the read-only investigation, the AI traced the exact multi-account event timeline and React navigation flow across `AppLayout.tsx`, `ProtectedRoute.tsx`, `LoginPage.tsx`, `useAuth.tsx`, and `ManagePermissionsPage.tsx`. After my approval, the AI implemented the frontend-only fix and added 5 regression tests in `backend/tests/frontend-navigation.test.ts`.

**Problem or limitation discovered:** Two interacting frontend bugs caused a cross-account unauthorized API request:

1. When Account A clicked **Logout** while viewing `/documents/:id/permissions`, `ProtectedRoute` intercepted the cleared auth state and forwarded Account A's protected URL into `/login` via `location.state.from`. When Account B signed in next in the same browser tab, `LoginPage` redirected Account B directly to Account A's Permission Ledger URL.
2. On mount, `ManagePermissionsPage` initialized `selectedDocId` directly from the route parameter and immediately called `apiListDocumentPermissions(routeDocId)` before confirming whether the signed-in user owned that document.
3. Importantly, the **backend authorization logic behaved correctly**: it rejected Account B's request and logged `UNAUTHORIZED_ACCESS` (`LIST_DOCUMENT_PERMISSIONS`) in Account A's audit log.

**Investigation and correction:** I mandated a read-only root-cause audit first (confirming backend authorization was intact and should not be weakened) and then approved a strictly frontend-only fix:

- Added `didExplicitLogout` state and `clearExplicitLogout()` in `src/hooks/useAuth.tsx`, updated `AppLayout.tsx` and `ProtectedRoute.tsx` (`buildProtectedRedirectState()`) so explicit logout emits `{ loggedOut: true }` instead of leaking `from: pathname`, and updated `LoginPage.tsx` (`resolvePostLoginRedirect()`) so explicit logout always routes the next signed-in user to `/dashboard` while preserving legitimate unauthenticated redirects.
- Updated `src/pages/ManagePermissionsPage.tsx` (`resolveManagedDocumentTarget()`) to fetch `apiListMyDocuments()` first, verify ownership of `routeDocId` before ever calling `apiListDocumentPermissions()`, and redirect non-owners cleanly to `/permissions` with an informational notice.

**What was learned:** Manual multi-account testing and inspecting real audit logs catches subtle cross-account SPA state leaks that unit-level backend tests alone cannot expose—and an accurate audit trail was instrumental in pinpointing the exact browser navigation defect.

**Verification:** Added 5 regression tests in `backend/tests/frontend-navigation.test.ts` covering explicit logout redirect clearing, non-owner Permission Ledger gating, owner access, normal redirects, and session-expiration behavior. Full automated suite passed at **55/55 tests** (`50/50` in `backend/tests/security.test.ts` + `5/5` in `backend/tests/frontend-navigation.test.ts`), alongside `npm run lint` (0 errors) and `npm run build` (succeeded), with no backend application-logic modifications.

**Related commit:** Included in consolidated commit [`d6b29d3`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/d6b29d336c5f615907574fe86eb530f243f19ed9) *(not a separate dedicated commit—this consolidated December 8 update included the frontend logout/Permission Ledger changes and `backend/tests/frontend-navigation.test.ts` alongside broader documentation and application updates across 38 files).*

---

## Entry 6 — Phase 4 Documentation Suite, Independent Documentation Audit, and Consolidated December 8 Update

**Date:** December 8, 2026

**Request to AI:** Prepare complete production documentation (`README.md`, `SECURITY.md`, `DEPLOYMENT.md`, `PROJECT_ARCHITECTURE.md`, `OPERATIONS.md`, and `.env.example`) without modifying application code, then conduct a strictly read-only independent review cross-checking every technical claim and command against the actual repository.

**AI output:** The AI authored and updated the six documentation files and then, during the independent read-only audit, flagged four concrete inaccuracies between the initial documentation draft and the actual codebase before applying a documentation-only patch.

**Problem or limitation discovered:** The independent documentation review caught four real discrepancies in the AI's first documentation draft:

1. `DEPLOYMENT.md` documented `npm ci`, which would fail because the repository uses `bun.lock` and has no `package-lock.json`.
2. `README.md` and `SECURITY.md` misstated the CSRF token size (32 bytes instead of the actual 24 random bytes / 192 bits) and referenced a nonexistent `createSessionRecord()` helper instead of the actual `registerUser()`, `loginUser()`, and `changeUserPassword()` functions.
3. `OPERATIONS.md`, `README.md`, and `SECURITY.md` cited inaccurate CSRF error codes (`CSRF_TOKEN_INVALID`/`ORIGIN_NOT_ALLOWED` instead of `INVALID_CSRF_TOKEN`/`INVALID_ORIGIN`) and imprecise `Origin`/`Referer` header wording.
4. `SECURITY.md` and `PROJECT_ARCHITECTURE.md` referenced `assertUuid()` instead of the actual exported validator `assertValidUuid()`.

**Investigation and correction:** I rejected approving Phase 4 until the read-only audit ran, reviewed the four findings, and authorized a strictly documentation-only patch replacing `npm ci` with `bun install --frozen-lockfile`, correcting token sizes (`32`-byte session / `24`-byte CSRF), fixing all function and error-code names, and verifying zero stale references remained across all six files.

**What was learned:** AI-generated documentation frequently drifts from exact source-code identifiers, lockfiles, and error codes; running a read-only cross-check against actual source files prevents broken deployment instructions and misleading security claims.

**Verification:** Verified zero remaining mismatched references across all six documentation files. Consolidated documentation and application updates across 38 files were committed to GitHub on December 8, 2026.

**Related commit:** [`d6b29d3`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/d6b29d336c5f615907574fe86eb530f243f19ed9)

---

## Entry 7 — Ephemeral Container Investigation, Railway Persistent-Volume Docker Packaging, and Sign-Up Confirm Password Toggle

**Date:** December 9, 2026

**Request to AI:**

1. Add an independent show/hide visibility toggle to the Confirm Password field on the Sign Up page (`src/pages/RegisterPage.tsx`).
2. Perform a read-only investigation into why accounts registered in Google AI Studio were no longer recognized after closing and reopening the project.
3. Perform a read-only Railway persistent-volume deployment readiness audit, then create strictly scoped production container files (`Dockerfile`, `.dockerignore`) and update `DEPLOYMENT.md` and `OPERATIONS.md` without altering application or security logic.

**AI output:**

1. Updated `src/pages/RegisterPage.tsx` with independent `showConfirmPassword` state, right-side padding class (`tv-dossier-input--with-toggle`), and an accessible `Eye`/`EyeOff` button.
2. Read-only filesystem and SQLite inspection proved that Google AI Studio runs on an ephemeral `overlay` container filesystem: reopening the project recreated the container from tracked source files, leaving gitignored `backend/prisma/dev.db` and `backend/storage/*` behind while `ensureSchemaInitialized()` auto-bootstrapped a fresh empty database.
3. Created a multi-stage Node.js 22 `Dockerfile` (using Bun strictly for `bun install --frozen-lockfile`, running `npm run db:generate` and `npm run build` at build time, running `npm run db:migrate:deploy && exec node --import tsx server.ts` at startup without hardcoding `PORT`), created `.dockerignore` excluding `.env*`, `*.db*`, `backend/storage/`, `node_modules/`, `dist/`, `.git/`, and `.aistudio/`, and added Railway deployment and operations runbooks to `DEPLOYMENT.md` and `OPERATIONS.md`.

**Problem or limitation discovered:**

1. On the Sign Up page, the Confirm Password input previously shared `showPassword` state and had no independent toggle button.
2. Relying on local SQLite inside Google AI Studio's ephemeral container caused registered accounts and uploaded documents to disappear across container recycles—requiring deployment to Railway with a persistent `/data` volume (`DATABASE_URL="file:/data/trustvault.db"`, `STORAGE_DIR="/data/storage"`), start-time Prisma migrations (since Railway volumes are mounted at container runtime rather than during image build), and `TRUST_PROXY=1`.

**Investigation and correction:** I required read-only persistence and deployment audits before approving changes, restricted edits strictly to `RegisterPage.tsx` (separately) and the four deployment/documentation files (`Dockerfile`, `.dockerignore`, `DEPLOYMENT.md`, `OPERATIONS.md`), and ran a final 12-point read-only review of `Dockerfile` and `.dockerignore` before pushing and deploying to Railway.

**What was learned:** Ephemeral preview sandboxes mask stateful persistence constraints; productionizing a local-SQLite + local-storage app requires explicit container separation of build-time client generation vs. runtime volume migrations, strict `.dockerignore` hygiene, and verified reverse-proxy configuration (`TRUST_PROXY=1`, never `true`).

**Verification:**

- Local automated verification: `npm test` (**55/55 passed**), `npm run lint` (0 errors), `npm run build` (succeeded), and 12/12 PASS on the read-only `Dockerfile`/`.dockerignore` review.
- Production Railway verification: Railway Docker build and deployment succeeded, and production SQLite user accounts and uploaded-document persistence on the `/data` volume were verified across redeployment.

**Related commit:** [`7215dfa`](https://github.com/TejaswiVallabhapurapu/trustvault/commit/7215dfa29ce4b2d8248de5bdb63d1a4524199c92)

---

## 4. Summary of Automated Verification Milestones

- **Initial Milestone:** 14 mandatory security scenarios (plus CSRF Test 15) passing in `backend/tests/security.test.ts` with clean TypeScript (`npm run lint`) and Vite production build (`npm run build`).
- **Final Verified Milestone:** **55 / 55 automated tests passing** (`50/50` in `backend/tests/security.test.ts` covering G1–G5, Phase 1–3B hardening, and session-cookie/auth verification; `5/5` in `backend/tests/frontend-navigation.test.ts` covering cross-account logout redirect clearing and Permission Ledger ownership gating), `0` TypeScript errors (`tsc --noEmit`), clean Vite production build (`vite build`), `0` production dependency vulnerabilities (`bun audit --prod`), and verified Railway production Docker deployment with persistent SQLite and document storage across redeployment.
