# =============================================================================
# TrustVault — Production Dockerfile (Node.js 22 + SQLite + Persistent Volume)
# =============================================================================
# Build stage: uses Bun strictly for frozen-lockfile dependency installation,
# then generates Prisma Client and builds the Vite frontend bundle with Node.js.
# Database migrations are intentionally NOT run during image build because
# persistent volumes (e.g., Railway /data) are mounted only at container runtime.
# =============================================================================

FROM node:22-bookworm-slim AS builder

WORKDIR /app

# OpenSSL is required by Prisma's native engines during client generation
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl \
    && rm -rf /var/lib/apt/lists/*

# Copy the official Bun binary strictly for frozen-lockfile installation
COPY --from=oven/bun:1-slim /usr/local/bin/bun /usr/local/bin/bun

# Install dependencies strictly from bun.lock (devDependencies are required
# for Vite build and Prisma CLI client generation / runtime migrate deploy)
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

# Generate Prisma Client from schema without creating or modifying any database
COPY backend/prisma/schema.prisma ./backend/prisma/schema.prisma
RUN npm run db:generate

# Copy remaining source and build config (filtered by .dockerignore)
COPY . .

# Compile the production frontend SPA bundle into dist/
RUN npm run build

# =============================================================================
# Production runtime stage: minimal Node.js 22 image without Bun or raw UI src
# =============================================================================
FROM node:22-bookworm-slim AS runner

WORKDIR /app

# Install required OpenSSL (Prisma runtime) and SQLite CLI (operational checks/backups)
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates openssl sqlite3 \
    && rm -rf /var/lib/apt/lists/*

# Copy only runtime-required artifacts (explicitly excludes any local DB or storage files)
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/tsconfig.json ./tsconfig.json
COPY --from=builder /app/server.ts ./server.ts
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/backend/src ./backend/src
COPY --from=builder /app/backend/prisma/schema.prisma ./backend/prisma/schema.prisma
COPY --from=builder /app/backend/prisma/migrations ./backend/prisma/migrations

# Production mode (strict CSP, static dist/ serving, HSTS on verified HTTPS)
# PORT is intentionally not hardcoded so Railway's dynamically injected PORT is used.
ENV NODE_ENV=production

# Apply versioned Prisma migrations against the mounted volume before starting
# the verified production entry point (`node --import tsx server.ts`).
CMD ["sh", "-c", "npm run db:migrate:deploy && exec node --import tsx server.ts"]
