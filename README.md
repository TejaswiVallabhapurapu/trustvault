# TrustVault — Secure Document Sharing System

TrustVault is a local-first, full-stack secure document sharing application built with **React, TypeScript, Vite, Tailwind CSS, Express.js, Prisma ORM, and SQLite**. Every authorization rule, permission boundary, revocation check, and tamper-evident audit record is enforced on the backend without relying on Firebase or any paid third-party service.

---

## Core Features

- **Server-Side Session Authentication**: User registration, login, logout, profile updates, and password rotation backed by bcrypt password hashing, SHA-256 hashed session tokens in SQLite, HTTP-only cookies, and CSRF protection.
- **Private Local Document Storage**: Uploads are validated by extension, MIME type, file size (max 10 MB), and binary file signatures, renamed to unpredictable UUID filenames, and written outside public web roots (`backend/storage/`).
- **Granular Sharing (`VIEW` vs `DOWNLOAD`)**: Document owners can share files with registered users using either `VIEW` (inline preview only; server blocks downloads with HTTP 403) or `DOWNLOAD` (view and attachment download).
- **Immediate Access Revocation**: Every document metadata, view, and download request checks live SQLite permissions with `Cache-Control: no-store` headers and zero long-lived authorization caches or unrevoked signed URLs.
- **Append-Only, Tamper-Evident Audit Ledger**: All security-sensitive events are stored in SQLite inside serialized transactions and linked using a SHA-256 hash chain from `GENESIS`, with idempotency keys preventing duplicate event creation on retries and a live cryptographic chain verifier (`GET /api/audit-logs/verify`).

---

## Technology Stack

| Layer | Technologies |
| --- | --- |
| Frontend | React 19, TypeScript, Vite, Tailwind CSS v4, React Router, Axios |
| Backend | Node.js, Express.js, TypeScript, Multer, Zod, express-rate-limit |
| Database | SQLite, Prisma ORM v6 |
| Authentication | `bcryptjs`, HTTP-only session cookies, per-session CSRF tokens |
| Storage | Private local filesystem (`backend/storage/`, excluded from Git and web root) |
| Testing | Vitest, Supertest |

---

## Architecture Overview

```text
Browser (React SPA)
  │  HttpOnly cookie (tv_session) + X-CSRF-Token (in-memory) + Idempotency-Key
  ▼
Express API (/api/*)
  ├── Security Headers, Strict CORS, Rate Limiters, URL Path Traversal Guard
  ├── Auth Middleware (validates SHA-256(cookie) against Session table)
  ├── CSRF Middleware (validates Origin host + constant-time X-CSRF-Token)
  ├── Controllers & Zod Validators (strict UUID & payload validation)
  └── Services (transactional DB updates + serialized SHA-256 audit chain)
        ├── SQLite via Prisma ORM (User, Session, Document, DocumentPermission, AuditLog, IdempotencyRecord)
        └── Private Filesystem Storage (backend/storage/<uuid>.<ext>)
```

See `docs/ARCHITECTURE.md` for detailed request and data-flow diagrams and `THREATS.md` for the full security threat model.

---

## Project Structure

```text
.
├── backend/
│   ├── prisma/
│   │   ├── migrations/        # Prisma SQLite migrations
│   │   └── schema.prisma      # Normalized SQLite schema
│   ├── src/
│   │   ├── config/            # Environment, Prisma client, private storage confinement
│   │   ├── controllers/       # Auth, Document, Permission, Audit controllers
│   │   ├── middleware/        # Auth, CSRF, rate limiting, security headers, errors
│   │   ├── routes/            # Express API routers
│   │   ├── services/          # Business logic & SHA-256 hash-chained audit service
│   │   ├── utils/             # Hashing, file validation, AppError
│   │   ├── validators/        # Zod request schemas & UUID validation
│   │   ├── app.ts             # Express app factory (used by servers & Supertest)
│   │   └── server.ts          # Standalone backend dev server (port 4000)
│   ├── storage/               # Private uploaded documents (gitignored)
│   └── tests/
│       └── security.test.ts   # Automated Vitest + Supertest security suite
├── src/                       # React + TypeScript + Tailwind frontend
│   ├── components/            # AlertBanner, ConfirmDialog, DocumentViewer, ProtectedRoute
│   ├── hooks/                 # useAuth context (in-memory CSRF, no localStorage tokens)
│   ├── layouts/               # PublicLayout, AppLayout
│   ├── pages/                 # All 12 application views
│   ├── services/              # Axios API client
│   ├── types/                 # Shared frontend TypeScript interfaces
│   └── utils/                 # Formatting & client idempotency helpers
├── docs/
│   └── ARCHITECTURE.md        # System architecture reference
├── server.ts                  # Unified Express + Vite server (port 3000)
├── .env.example               # Environment variable template
├── README.md
├── THREATS.md
└── PROMPTS.md
```

---

## Installation & Setup

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment Variables

Copy `.env.example` to `.env` (optional for local defaults, recommended for custom ports or settings):

```bash
cp .env.example .env
```

Key variables in `.env.example`:

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_URL` | `file:./dev.db` | Local SQLite database path relative to `backend/prisma/schema.prisma` |
| `PORT` | `3000` | Unified full-stack server port (`server.ts`) |
| `BACKEND_PORT` | `4000` | Standalone Express backend port (`backend/src/server.ts`) |
| `CORS_ORIGIN` | `http://localhost:3000,http://localhost:5173` | Comma-separated trusted frontend origins |
| `SESSION_COOKIE_NAME` | `tv_session` | HTTP-only session cookie name |
| `SESSION_TTL_HOURS` | `24` | Session expiration window in hours |
| `BCRYPT_ROUNDS` | `12` | bcrypt cost factor (minimum 10 outside test mode) |
| `MAX_FILE_SIZE_BYTES` | `10485760` | Maximum upload size in bytes (10 MB) |
| `STORAGE_DIR` | `./backend/storage` | Private filesystem directory for uploaded documents |

### 3. Initialize SQLite Database & Run Prisma Migrations

```bash
npx prisma migrate deploy --schema=backend/prisma/schema.prisma
npx prisma generate --schema=backend/prisma/schema.prisma
```

*(For creating new schema migrations during development, run `npm run db:migrate`.)*

---

## Running the Application Locally

### Option A: Separate Backend and Frontend Development Servers

Start the Express API server on port `4000`:

```bash
npm run dev:backend
```

In a second terminal, start the Vite React frontend on port `5173` (configured to proxy `/api` requests to `http://localhost:4000`):

```bash
npm run dev:frontend
```

Open `http://localhost:5173` in your browser.

### Option B: Unified Local Server (Port 3000)

```bash
npm run dev
```

### Production Build & Start

```bash
npm run build
NODE_ENV=production npm start
```

---

## Running Automated Security Tests

The automated Vitest + Supertest suite provisions an isolated temporary SQLite database and private storage directory, runs all Prisma migrations, executes all 14 mandatory security test scenarios plus CSRF enforcement checks, and cleans up temporary files on completion:

```bash
npm test
```

Run TypeScript type checking:

```bash
npm run lint
```

---

## REST API Reference

All state-changing authenticated endpoints require both a valid `tv_session` HTTP-only cookie and the session's `X-CSRF-Token` header. Security-sensitive operations also support an `Idempotency-Key` header to prevent duplicate mutations or duplicate audit entries on retries.

### Authentication
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Public | Register a new user, hash password with bcrypt, set HttpOnly session cookie |
| `POST` | `/api/auth/login` | Public | Verify credentials, create session, log `LOGIN_SUCCESS` or `LOGIN_FAILURE` |
| `POST` | `/api/auth/logout` | Session + CSRF | Revoke active session in SQLite and clear cookie |
| `GET` | `/api/auth/me` | Session | Return current user profile, CSRF token, and session expiry |
| `PATCH` | `/api/auth/profile` | Session + CSRF | Update authenticated user's display name |
| `POST` | `/api/auth/change-password` | Session + CSRF | Rotate password and revoke all other active sessions |
| `GET` | `/api/auth/dashboard` | Session | Return vault counters and recent scoped audit activity |

### Documents
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/documents` | Session + CSRF | Upload private document (`multipart/form-data`, field `file`, optional `description`) |
| `GET` | `/api/documents` | Session | List documents owned by the authenticated user |
| `GET` | `/api/documents/:id` | Session (Owner/Recipient) | Return safe document metadata (and active recipients for owner only) |
| `GET` | `/api/documents/:id/view` | Session (Owner/VIEW/DOWNLOAD) | Stream document inline (`Content-Disposition: inline`, `Cache-Control: no-store`) |
| `GET` | `/api/documents/:id/download` | Session (Owner/DOWNLOAD) | Stream document as download (`403` for `VIEW`-only recipients) |
| `DELETE` | `/api/documents/:id` | Session + CSRF (Owner only) | Delete document record, active grants, and physical file; preserve audit history |

### Sharing & Permissions
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/documents/:id/share` | Session + CSRF (Owner only) | Grant `VIEW` or `DOWNLOAD` permission to a registered user by email |
| `GET` | `/api/documents/shared-with-me` | Session | List documents with active (`revokedAt IS NULL`) grants to current user |
| `GET` | `/api/documents/shared-by-me` | Session | List outgoing grants created by the current user |
| `GET` | `/api/documents/:id/permissions` | Session (Owner only) | List active and historical grants for a specific owned document |
| `PATCH` | `/api/permissions/:id` | Session + CSRF (Owner only) | Change an active recipient grant between `VIEW` and `DOWNLOAD` |
| `DELETE` | `/api/permissions/:id` | Session + CSRF (Owner only) | Immediately revoke recipient access (`revokedAt = now`) |

### Audit Logs
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/audit-logs` | Session | List audit events scoped to the user or their owned documents |
| `GET` | `/api/audit-logs/verify` | Session | Recompute SHA-256 hash chain from `GENESIS` and report integrity status |
| `POST/PUT/PATCH/DELETE` | `/api/audit-logs*` | Session | Explicitly rejected with `405 Method Not Allowed` (`AUDIT_LOG_IMMUTABLE`) |
