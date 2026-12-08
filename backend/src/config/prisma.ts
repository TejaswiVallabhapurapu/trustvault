import './env.js';
import fs from 'fs';
import path from 'path';
import { PrismaClient } from '@prisma/client';
import { enforceRestrictivePosixMode } from './storage.js';

const globalForPrisma = globalThis as unknown as {
  prisma?: PrismaClient;
};

export const prisma =
  globalForPrisma.prisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['error', 'warn'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') {
  globalForPrisma.prisma = prisma;
}

const BOOTSTRAP_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS "User" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "email" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
  );`,
  `CREATE TABLE IF NOT EXISTS "Session" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "csrfToken" TEXT NOT NULL,
    "userAgent" TEXT,
    "ipAddress" TEXT,
    "expiresAt" DATETIME NOT NULL,
    "revokedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "Session_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
  );`,
  `CREATE TABLE IF NOT EXISTS "Document" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ownerId" TEXT NOT NULL,
    "originalName" TEXT NOT NULL,
    "storageName" TEXT NOT NULL,
    "mimeType" TEXT NOT NULL,
    "extension" TEXT NOT NULL,
    "sizeBytes" INTEGER NOT NULL,
    "sha256Checksum" TEXT NOT NULL,
    "description" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "Document_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
  );`,
  `CREATE TABLE IF NOT EXISTS "DocumentPermission" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "documentId" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "recipientId" TEXT NOT NULL,
    "permission" TEXT NOT NULL CHECK ("permission" IN ('VIEW', 'DOWNLOAD')),
    "grantedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    "revokedAt" DATETIME,
    CONSTRAINT "DocumentPermission_documentId_fkey" FOREIGN KEY ("documentId") REFERENCES "Document" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "DocumentPermission_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
    CONSTRAINT "DocumentPermission_recipientId_fkey" FOREIGN KEY ("recipientId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
  );`,
  `CREATE TABLE IF NOT EXISTS "AuditLog" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "sequence" INTEGER NOT NULL,
    "idempotencyKey" TEXT,
    "actorId" TEXT,
    "eventType" TEXT NOT NULL,
    "documentId" TEXT,
    "documentOwnerId" TEXT,
    "recipientId" TEXT,
    "metadata" TEXT NOT NULL,
    "previousHash" TEXT NOT NULL,
    "currentHash" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE TABLE IF NOT EXISTS "IdempotencyRecord" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "key" TEXT NOT NULL,
    "actorId" TEXT NOT NULL,
    "operation" TEXT NOT NULL,
    "statusCode" INTEGER NOT NULL,
    "responseBody" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
  );`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "User_email_key" ON "User"("email");`,
  `CREATE INDEX IF NOT EXISTS "User_email_idx" ON "User"("email");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "Session_tokenHash_key" ON "Session"("tokenHash");`,
  `CREATE INDEX IF NOT EXISTS "Session_userId_idx" ON "Session"("userId");`,
  `CREATE INDEX IF NOT EXISTS "Session_tokenHash_idx" ON "Session"("tokenHash");`,
  `CREATE INDEX IF NOT EXISTS "Session_expiresAt_idx" ON "Session"("expiresAt");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "Document_storageName_key" ON "Document"("storageName");`,
  `CREATE INDEX IF NOT EXISTS "Document_ownerId_idx" ON "Document"("ownerId");`,
  `CREATE INDEX IF NOT EXISTS "Document_createdAt_idx" ON "Document"("createdAt");`,
  `CREATE INDEX IF NOT EXISTS "DocumentPermission_documentId_recipientId_revokedAt_idx" ON "DocumentPermission"("documentId", "recipientId", "revokedAt");`,
  `CREATE INDEX IF NOT EXISTS "DocumentPermission_recipientId_revokedAt_idx" ON "DocumentPermission"("recipientId", "revokedAt");`,
  `CREATE INDEX IF NOT EXISTS "DocumentPermission_ownerId_revokedAt_idx" ON "DocumentPermission"("ownerId", "revokedAt");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "DocumentPermission_documentId_recipientId_key" ON "DocumentPermission"("documentId", "recipientId");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "AuditLog_sequence_key" ON "AuditLog"("sequence");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "AuditLog_idempotencyKey_key" ON "AuditLog"("idempotencyKey");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_actorId_idx" ON "AuditLog"("actorId");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_documentId_idx" ON "AuditLog"("documentId");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_documentOwnerId_idx" ON "AuditLog"("documentOwnerId");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_recipientId_idx" ON "AuditLog"("recipientId");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_eventType_idx" ON "AuditLog"("eventType");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_createdAt_idx" ON "AuditLog"("createdAt");`,
  `CREATE INDEX IF NOT EXISTS "AuditLog_sequence_idx" ON "AuditLog"("sequence");`,
  `CREATE UNIQUE INDEX IF NOT EXISTS "IdempotencyRecord_key_key" ON "IdempotencyRecord"("key");`,
  `CREATE INDEX IF NOT EXISTS "IdempotencyRecord_actorId_operation_idx" ON "IdempotencyRecord"("actorId", "operation");`,
  `CREATE INDEX IF NOT EXISTS "IdempotencyRecord_createdAt_idx" ON "IdempotencyRecord"("createdAt");`,
];

export const AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS: readonly string[] = [
  `CREATE TRIGGER IF NOT EXISTS "AuditLog_prevent_update"
   BEFORE UPDATE ON "AuditLog"
   BEGIN
     SELECT RAISE(ABORT, 'AuditLog is append-only: UPDATE operations are prohibited');
   END;`,
  `CREATE TRIGGER IF NOT EXISTS "AuditLog_prevent_delete"
   BEFORE DELETE ON "AuditLog"
   BEGIN
     SELECT RAISE(ABORT, 'AuditLog is append-only: DELETE operations are prohibited');
   END;`,
];

async function ensureSchemaInitialized(): Promise<void> {
  const existing = await prisma.$queryRawUnsafe<Array<{ name: string }>>(
    `SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'User';`
  );
  if (existing.length === 0) {
    for (const statement of BOOTSTRAP_STATEMENTS) {
      await prisma.$executeRawUnsafe(statement);
    }
  }

  for (const triggerSql of AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS) {
    await prisma.$executeRawUnsafe(triggerSql);
  }
}

/**
 * Resolves the local filesystem path for a SQLite `file:` DATABASE_URL.
 * Relative paths are resolved against `backend/prisma` (matching Prisma's schema directory).
 */
export function resolveSqliteDbFilePath(
  databaseUrl: string | undefined = process.env.DATABASE_URL
): string | null {
  if (!databaseUrl || !databaseUrl.startsWith('file:')) {
    return null;
  }

  const rawPath = databaseUrl.slice('file:'.length).split('?')[0].trim();
  if (!rawPath || rawPath === ':memory:') {
    return null;
  }

  if (path.isAbsolute(rawPath)) {
    return rawPath;
  }

  const schemaRelative = path.resolve(process.cwd(), 'backend/prisma', rawPath);
  if (fs.existsSync(schemaRelative)) {
    return schemaRelative;
  }

  return path.resolve(process.cwd(), rawPath);
}

/**
 * Tightens POSIX file permissions to 0600 on the SQLite database file and any existing
 * companion WAL/SHM/journal files without touching unrelated files.
 */
export function hardenDatabaseFilePermissions(
  databaseUrl: string | undefined = process.env.DATABASE_URL
): string[] {
  const dbPath = resolveSqliteDbFilePath(databaseUrl);
  if (!dbPath || process.platform === 'win32') {
    return [];
  }

  const candidates = [dbPath, `${dbPath}-wal`, `${dbPath}-shm`, `${dbPath}-journal`];
  const hardened: string[] = [];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && enforceRestrictivePosixMode(candidate, 0o600)) {
      hardened.push(candidate);
    }
  }

  return hardened;
}

export async function initDatabasePragmas(): Promise<void> {
  await prisma.$executeRawUnsafe('PRAGMA foreign_keys = ON;');
  await prisma.$queryRawUnsafe('PRAGMA busy_timeout = 5000;');
  await ensureSchemaInitialized();
  hardenDatabaseFilePermissions();
}
