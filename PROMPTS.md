# TrustVault — Development Prompts & Engineering Log

This document records the development workflow, architectural decisions, debugging discoveries, security verification checks, and honest test execution results during the implementation of TrustVault.

---

## 1. Initial Specification & Architectural Planning

### Primary Assignment Prompt
Build **TrustVault — Secure Document Sharing System** as a local-first full-stack web application using React, TypeScript, Vite, Tailwind CSS, React Router, Axios, Node.js, Express.js, Prisma ORM, SQLite, bcrypt, HTTP-only session cookies, private local file storage, and Vitest + Supertest — strictly without Firebase or any paid external service — satisfying security guarantees **G1–G5** and passing 14 mandatory security tests.

### Key Architectural Decisions Made Before Coding
1. **No Raw Session Tokens in SQLite**: Store `SHA-256(rawToken)` in `Session.tokenHash` so read-only database exposure cannot hijack active sessions.
2. **Per-Session In-Memory CSRF Tokens**: Generate a 24-byte random `csrfToken` per session, store it only in React/JS memory (never `localStorage` or `sessionStorage`), and verify it using `crypto.timingSafeEqual` alongside `Origin` host matching on all mutating requests.
3. **Non-Cascading Audit Trail**: Keep `AuditLog.documentId` and `AuditLog.recipientId` as indexed string identifiers without cascading foreign-key deletes so deleting a document or user never erases or breaks the historical SHA-256 hash chain.
4. **Deterministic Hash Serialization**: Implement recursive sorted-key `canonicalJson()` before computing SHA-256 so hash verification is immune to JavaScript object key ordering differences.
5. **Memory-Buffered Upload Validation**: Buffer uploads in Multer `memoryStorage()` (capped at 10 MB) and validate extension, MIME type, binary magic bytes, and path safety *before* writing any bytes to `backend/storage/<uuid><ext>`.
6. **Uniform Error Responses Against Enumeration**: Return an identical `404 Document not found or access denied` response for both unauthorized document IDs and non-existent UUIDs so attackers cannot distinguish private documents from missing IDs.

---

## 2. Debugging & Real Fixes Encountered During Implementation

Running the automated Vitest + Supertest suite surfaced two real technical issues that were diagnosed and fixed rather than bypassed:

### Issue 1: Prisma SQLite `PRAGMA busy_timeout` Execution Mode
- **Failure Observed**: Initial test run failed in `beforeAll` with:
  `PrismaClientKnownRequestError: Execute returned results, which is not allowed in SQLite.` at `prisma.$executeRawUnsafe('PRAGMA busy_timeout = 5000;')`.
- **Root Cause**: Unlike `PRAGMA foreign_keys = ON;`, SQLite's `PRAGMA busy_timeout = 5000;` returns a single result row containing the configured timeout value. Prisma's `$executeRawUnsafe` rejects queries that return rows.
- **Fix Applied**: Changed `backend/src/config/prisma.ts` to call `prisma.$queryRawUnsafe('PRAGMA busy_timeout = 5000;')`, then re-ran the test suite.

### Issue 2: Path Traversal Upload Filename Sanitization Layering
- **Failure Observed**: Security Test #11 (uploading a file named `../../etc/passwd.txt`) initially received `201 Created` instead of `400 Bad Request`.
- **Root Cause**: Two separate layers stripped directory components by default:
  1. Multer/Busboy strips path prefixes from `file.originalname` unless `preservePath: true` is configured.
  2. Supertest's underlying `superagent.attach(..., { filename })` also runs `path.basename()` client-side before transmitting the multipart request.
- **Fix Applied**:
  1. Enabled `preservePath: true` in `backend/src/routes/document.routes.ts` so raw client-supplied filenames reach `validateUploadedFile()`, which explicitly rejects `..`, `/`, `\`, and `\0` with HTTP `400 PATH_TRAVERSAL_REJECTED`.
  2. Updated Test #11 in `backend/tests/security.test.ts` to transmit a raw crafted `multipart/form-data` payload (`filename="../../etc/passwd.txt"`), accurately simulating an attacker bypassing client-side sanitization.
  3. Kept `resolveSafeStoragePath()` confinement checks as defense-in-depth at the storage layer.

---

## 3. Security Review & Verification Prompts Applied

During implementation, every backend and frontend module was audited against the following checks:
- **Secret Hygiene**: Verified zero hardcoded credentials, API keys, or secrets in source code; `.env` and `backend/storage/*` excluded in `.gitignore`.
- **Cookie & Iframe Compatibility**: Verified `Set-Cookie` emits `HttpOnly` always, plus `Secure; SameSite=None; Partitioned` over HTTPS/proxied HTTPS and `SameSite=Lax` over local HTTP, without storing any auth token in `localStorage`.
- **SQL & Path Injection**: Confirmed Prisma parameterized queries across all services (and parameterized bindings even in the tamper-simulation test) and `path.resolve` + `path.sep` confinement in `storage.ts`.
- **XSS Prevention**: Verified React safe text bindings throughout the UI (zero `dangerouslySetInnerHTML`) and `Content-Security-Policy: default-src 'none'; sandbox` plus `X-Content-Type-Options: nosniff` on document streaming endpoints.
- **G1–G5 Automated Coverage**: Verified all 14 mandatory security test cases plus CSRF rejection actually execute and pass via `npm test` against an isolated migrated SQLite database.

---

## 4. Verification Performed

The following automated verifications were actually executed in the workspace environment:
- `npx prisma migrate dev --name init --schema=backend/prisma/schema.prisma` — generated SQLite migration and Prisma Client v6.19.3 cleanly.
- `npm test` (Vitest + Supertest) — all 14 test blocks in `backend/tests/security.test.ts` (covering scenarios 1–14 from the specification plus CSRF test 15) executed and passed.
- TypeScript compilation (`npm run lint`) and Vite production build (`npm run build`) verified with zero errors.
- Live runtime check of the full-stack server (`server.ts`) verified health, auth, and SPA serving.
