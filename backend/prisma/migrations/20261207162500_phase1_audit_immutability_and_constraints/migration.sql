-- Phase 1 Security Migration:
-- 1. Preserve document ownership on AuditLog for post-deletion owner visibility
-- 2. Enforce VIEW | DOWNLOAD CHECK constraint on DocumentPermission.permission
-- 3. Enforce database-level append-only immutability on AuditLog via SQLite triggers

-- 1. Add documentOwnerId column and index to AuditLog
ALTER TABLE "AuditLog" ADD COLUMN "documentOwnerId" TEXT;
CREATE INDEX "AuditLog_documentOwnerId_idx" ON "AuditLog"("documentOwnerId");

-- 2. Rebuild DocumentPermission with CHECK constraint on permission
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;

CREATE TABLE "new_DocumentPermission" (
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
);

INSERT INTO "new_DocumentPermission" ("id", "documentId", "ownerId", "recipientId", "permission", "grantedAt", "updatedAt", "revokedAt")
SELECT "id", "documentId", "ownerId", "recipientId", "permission", "grantedAt", "updatedAt", "revokedAt"
FROM "DocumentPermission";

DROP TABLE "DocumentPermission";
ALTER TABLE "new_DocumentPermission" RENAME TO "DocumentPermission";

CREATE INDEX "DocumentPermission_documentId_recipientId_revokedAt_idx" ON "DocumentPermission"("documentId", "recipientId", "revokedAt");
CREATE INDEX "DocumentPermission_recipientId_revokedAt_idx" ON "DocumentPermission"("recipientId", "revokedAt");
CREATE INDEX "DocumentPermission_ownerId_revokedAt_idx" ON "DocumentPermission"("ownerId", "revokedAt");
CREATE UNIQUE INDEX "DocumentPermission_documentId_recipientId_key" ON "DocumentPermission"("documentId", "recipientId");

PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;

-- 3. Enforce append-only immutability on AuditLog at the SQLite engine layer
CREATE TRIGGER IF NOT EXISTS "AuditLog_prevent_update"
BEFORE UPDATE ON "AuditLog"
BEGIN
    SELECT RAISE(ABORT, 'AuditLog is append-only: UPDATE operations are prohibited');
END;

CREATE TRIGGER IF NOT EXISTS "AuditLog_prevent_delete"
BEFORE DELETE ON "AuditLog"
BEGIN
    SELECT RAISE(ABORT, 'AuditLog is append-only: DELETE operations are prohibited');
END;
