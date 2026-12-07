import { execSync } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-test-'));
const testDbPath = path.join(tempRoot, 'test.db');
const testStorageDir = path.join(tempRoot, 'storage');
fs.mkdirSync(testStorageDir, { recursive: true });

// Configure isolated test DB and storage BEFORE importing backend modules
process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = `file:${testDbPath}`;
process.env.STORAGE_DIR = testStorageDir;

// Apply Prisma schema migrations cleanly to the isolated test SQLite DB
execSync(
  `npx prisma migrate deploy --schema=backend/prisma/schema.prisma`,
  {
    env: { ...process.env, DATABASE_URL: `file:${testDbPath}` },
    stdio: 'pipe',
  }
);

const { createApiApp } = await import('../src/app.js');
const { prisma, initDatabasePragmas, AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS } = await import(
  '../src/config/prisma.js'
);
const { resolveSafeStoragePath } = await import('../src/config/storage.js');
const { verifyAuditChain } = await import('../src/services/audit.service.js');

const app = createApiApp();

interface TestActor {
  agent: ReturnType<typeof request.agent>;
  user: { id: string; email: string; name: string };
  csrfToken: string;
}

async function registerTestUser(
  name: string,
  email: string,
  password: string
): Promise<TestActor> {
  const agent = request.agent(app);
  const res = await agent
    .post('/api/auth/register')
    .send({ name, email, password })
    .expect(201);

  expect(res.body.user).toBeDefined();
  expect(res.body.user.passwordHash).toBeUndefined();
  expect(res.body.csrfToken).toBeTypeOf('string');

  const setCookieHeader = res.headers['set-cookie'];
  expect(setCookieHeader).toBeDefined();
  expect(String(setCookieHeader)).toContain('HttpOnly');

  return {
    agent,
    user: res.body.user,
    csrfToken: res.body.csrfToken,
  };
}

describe('TrustVault Mandatory Security Guarantees (G1–G5)', () => {
  let alice: TestActor;
  let bob: TestActor;
  let charlie: TestActor;

  beforeAll(async () => {
    await initDatabasePragmas();
    alice = await registerTestUser('Alice Owner', 'alice@trustvault.local', 'SecurePass123');
    bob = await registerTestUser('Bob Recipient', 'bob@trustvault.local', 'SecurePass456');
    charlie = await registerTestUser(
      'Charlie Outsider',
      'charlie@trustvault.local',
      'SecurePass789'
    );
  });

  afterAll(async () => {
    await prisma.$disconnect();
    fs.rmSync(tempRoot, { recursive: true, force: true });
  });

  it('1. Unauthenticated users cannot access private documents or audit endpoints', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Confidential financial brief'), {
        filename: 'unauth-test.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;
    expect(uploadRes.body.document.storageName).toBeUndefined();

    await request(app).get('/api/documents').expect(401);
    await request(app).get(`/api/documents/${docId}`).expect(401);
    await request(app).get(`/api/documents/${docId}/view`).expect(401);
    await request(app).get(`/api/documents/${docId}/download`).expect(401);
    await request(app).get('/api/audit-logs').expect(401);
  });

  it('2. User A cannot access User B private document (G1)', async () => {
    const uploadRes = await bob.agent
      .post('/api/documents')
      .set('X-CSRF-Token', bob.csrfToken)
      .attach('file', Buffer.from('Bob private salary plan'), {
        filename: 'bob-private.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const bobDocId = uploadRes.body.document.id;

    const detailRes = await alice.agent.get(`/api/documents/${bobDocId}`).expect(404);
    expect(JSON.stringify(detailRes.body)).not.toContain('bob-private.txt');

    await alice.agent.get(`/api/documents/${bobDocId}/view`).expect(404);
    await alice.agent.get(`/api/documents/${bobDocId}/download`).expect(404);
  });

  it('3 & 4. VIEW recipient can view inline but CANNOT download (G3)', async () => {
    const content = 'Board meeting minutes — strictly view only';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from(content), {
        filename: 'board-minutes.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    // VIEW succeeds inline with no-store cache headers
    const viewRes = await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    expect(viewRes.text).toBe(content);
    expect(viewRes.headers['content-disposition']).toContain('inline');
    expect(viewRes.headers['cache-control']).toContain('no-store');

    // DOWNLOAD must be blocked by server
    const downloadRes = await bob.agent
      .get(`/api/documents/${docId}/download`)
      .expect(403);
    expect(downloadRes.body.code).toBe('DOWNLOAD_FORBIDDEN');
  });

  it('5. DOWNLOAD recipient can both view and download (G3)', async () => {
    const content = 'Approved vendor contract v2';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from(content), {
        filename: 'vendor-contract.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);

    const viewRes = await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    expect(viewRes.text).toBe(content);

    const dlRes = await bob.agent.get(`/api/documents/${docId}/download`).expect(200);
    expect(dlRes.text).toBe(content);
    expect(dlRes.headers['content-disposition']).toContain('attachment');
  });

  it('6. Revoked users cannot access documents through any subsequent request (G2)', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Time-sensitive audit draft'), {
        filename: 'revoke-me.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // Confirm Bob initially has access
    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(200);

    // Alice revokes Bob's permission
    await alice.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    // Every subsequent request by Bob must fail immediately
    await bob.agent.get(`/api/documents/${docId}`).expect(404);
    await bob.agent.get(`/api/documents/${docId}/view`).expect(404);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(404);

    // Document must no longer appear in Bob's shared-with-me list
    const sharedRes = await bob.agent.get('/api/documents/shared-with-me').expect(200);
    const stillListed = sharedRes.body.shares.some(
      (s: { documentId: string }) => s.documentId === docId
    );
    expect(stillListed).toBe(false);
  });

  it('7. A recipient cannot modify their own permissions or re-share (G4)', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Restricted spec'), {
        filename: 'owner-only-perm.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // Bob attempts to upgrade himself to DOWNLOAD
    await bob.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(403);

    // Bob attempts to re-share Alice's document with Charlie
    await bob.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ recipientEmail: charlie.user.email, permission: 'VIEW' })
      .expect(403);

    // Verify Bob still cannot download
    await bob.agent.get(`/api/documents/${docId}/download`).expect(403);
  });

  it('8. A non-owner cannot revoke another user access (G4)', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Shared project roadmap'), {
        filename: 'roadmap.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // Charlie (non-owner) attempts to revoke Bob's permission
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(403);

    // Bob's access must remain intact
    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
  });

  it('9. A non-owner cannot delete another user document (G4)', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Protected ledger'), {
        filename: 'protected-ledger.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    // Share DOWNLOAD access with Bob; Bob still cannot delete
    await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);

    await bob.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .expect(403);

    await charlie.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(403);

    // Document remains intact for Alice
    await alice.agent.get(`/api/documents/${docId}`).expect(200);
  });

  it('10. Invalid document IDs do not reveal private information', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Secret merger details'), {
        filename: 'secret-merger.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const realOtherUserId = uploadRes.body.document.id;
    const nonexistentUuid = '11111111-2222-4333-8444-555555555555';

    const unauthorizedRes = await charlie.agent
      .get(`/api/documents/${realOtherUserId}`)
      .expect(404);
    const missingRes = await charlie.agent
      .get(`/api/documents/${nonexistentUuid}`)
      .expect(404);

    // Identical error message and code prevent document ID enumeration
    expect(unauthorizedRes.body).toEqual(missingRes.body);
    expect(JSON.stringify(unauthorizedRes.body)).not.toContain('secret-merger');

    // Malformed non-UUID ID is cleanly rejected with 400
    await charlie.agent.get('/api/documents/not-a-valid-uuid').expect(400);
  });

  it('11. Path traversal attempts are rejected across upload, API routes, and storage layer', async () => {
    // Raw crafted multipart upload with traversal filename (bypasses client-side basename stripping)
    const boundary = '----TrustVaultSecurityTestBoundary';
    const rawMultipart = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="file"; filename="../../etc/passwd.txt"',
      'Content-Type: text/plain',
      '',
      'malicious payload',
      `--${boundary}--`,
      '',
    ].join('\r\n');

    const uploadTraversalRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Content-Type', `multipart/form-data; boundary=${boundary}`)
      .send(rawMultipart)
      .expect(400);
    expect(uploadTraversalRes.body.code).toBe('PATH_TRAVERSAL_REJECTED');

    // URL path traversal rejected
    await alice.agent
      .get('/api/documents/..%2F..%2Fetc%2Fpasswd/view')
      .expect(400);

    // Storage utility defense-in-depth confinement
    expect(() => resolveSafeStoragePath('../escape.txt')).toThrow();
    expect(() => resolveSafeStoragePath('nested/file.txt')).toThrow();
    expect(() => resolveSafeStoragePath('bad\0name.txt')).toThrow();
  });

  it('12. Audit logs cannot be modified or deleted through application APIs (G5)', async () => {
    const logsRes = await alice.agent.get('/api/audit-logs').expect(200);
    expect(logsRes.body.logs.length).toBeGreaterThan(0);
    const sampleId = logsRes.body.logs[0].id;

    await alice.agent
      .post('/api/audit-logs')
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ eventType: 'FORGED' })
      .expect(405);

    await alice.agent
      .put(`/api/audit-logs/${sampleId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ metadata: '{}' })
      .expect(405);

    await alice.agent
      .patch(`/api/audit-logs/${sampleId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ eventType: 'TAMPERED' })
      .expect(405);

    await alice.agent
      .delete(`/api/audit-logs/${sampleId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(405);
  });

  it('13. Retried security-sensitive operations with same Idempotency-Key do not create duplicate audit events (G5)', async () => {
    const uploadKey = 'idem-upload-001';
    const beforeUploadCount = await prisma.auditLog.count({
      where: { eventType: 'DOCUMENT_UPLOAD', actorId: alice.user.id },
    });

    const firstUpload = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', uploadKey)
      .attach('file', Buffer.from('Idempotent upload payload'), {
        filename: 'idempotent-doc.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const retryUpload = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', uploadKey)
      .attach('file', Buffer.from('Idempotent upload payload'), {
        filename: 'idempotent-doc.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    expect(retryUpload.body.document.id).toBe(firstUpload.body.document.id);

    const afterUploadCount = await prisma.auditLog.count({
      where: { eventType: 'DOCUMENT_UPLOAD', actorId: alice.user.id },
    });
    expect(afterUploadCount).toBe(beforeUploadCount + 1);

    // Now test idempotent share retry
    const docId = firstUpload.body.document.id;
    const shareKey = 'idem-share-001';
    const beforeShareCount = await prisma.auditLog.count({
      where: { eventType: 'DOCUMENT_SHARE', documentId: docId },
    });

    const share1 = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', shareKey)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const share2 = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', shareKey)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    expect(share2.body.permission.id).toBe(share1.body.permission.id);
    const afterShareCount = await prisma.auditLog.count({
      where: { eventType: 'DOCUMENT_SHARE', documentId: docId },
    });
    expect(afterShareCount).toBe(beforeShareCount + 1);
  });

  it('14. Audit-chain verification succeeds cleanly and detects database tampering (G5)', async () => {
    // Verify chain is valid before tampering
    const initialVerifyRes = await alice.agent.get('/api/audit-logs/verify').expect(200);
    expect(initialVerifyRes.body.verification.valid).toBe(true);
    expect(initialVerifyRes.body.verification.totalEvents).toBeGreaterThan(5);

    // Pick a middle audit entry
    const targetEntry = await prisma.auditLog.findFirst({
      where: { sequence: 2 },
    });
    expect(targetEntry).not.toBeNull();

    // First confirm SQLite trigger actively blocks direct UPDATE
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = '{"tampered":true}' WHERE id = ?`,
        targetEntry!.id
      )
    ).rejects.toThrow(/AuditLog is append-only/i);

    // Simulate an out-of-band DBA/file-level tamper that bypasses DB triggers,
    // proving hash-chain verification still catches the payload modification
    const originalMetadata = targetEntry!.metadata;
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "AuditLog_prevent_update";`);
    try {
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = '{"tampered":true}' WHERE id = ?`,
        targetEntry!.id
      );

      const tamperedVerifyRes = await alice.agent.get('/api/audit-logs/verify').expect(200);
      expect(tamperedVerifyRes.body.verification.valid).toBe(false);
      expect(tamperedVerifyRes.body.verification.firstInvalidSequence).toBe(2);
      expect(tamperedVerifyRes.body.verification.reason).toContain('Tampered payload');

      // Restore original metadata
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = ? WHERE id = ?`,
        originalMetadata,
        targetEntry!.id
      );
    } finally {
      for (const triggerSql of AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS) {
        await prisma.$executeRawUnsafe(triggerSql);
      }
    }

    const restoredCheck = await verifyAuditChain();
    expect(restoredCheck.valid).toBe(true);
  });

  it('15. CSRF protection blocks state-changing requests missing a valid X-CSRF-Token', async () => {
    const res = await alice.agent
      .post('/api/documents')
      .attach('file', Buffer.from('forged request'), {
        filename: 'csrf-test.txt',
        contentType: 'text/plain',
      })
      .expect(403);

    expect(res.body.code).toBe('INVALID_CSRF_TOKEN');
  });

  // --- Phase 1 Security Verification Tests ---

  it('16. Unauthorized share, permission update, revoke, and delete persist UNAUTHORIZED_ACCESS logs without modifying records or breaking chain', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Phase 1 audit persistence target'), {
        filename: 'audit-persist.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // 1) Unauthorized share attempt (with retry using same Idempotency-Key)
    const shareRetryKey = 'unauth-share-retry-1';
    await bob.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', bob.csrfToken)
      .set('Idempotency-Key', shareRetryKey)
      .send({ recipientEmail: charlie.user.email, permission: 'DOWNLOAD' })
      .expect(403);

    await bob.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', bob.csrfToken)
      .set('Idempotency-Key', shareRetryKey)
      .send({ recipientEmail: charlie.user.email, permission: 'DOWNLOAD' })
      .expect(403);

    // 2) Unauthorized permission upgrade attempt
    await bob.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(403);

    // 3) Unauthorized revocation attempt
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(403);

    // 4) Unauthorized delete attempt (concurrent rejected requests)
    await Promise.all([
      bob.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', bob.csrfToken)
        .expect(403),
      charlie.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .expect(403),
    ]);

    // Verify document and permission records remain completely unmodified
    const dbDoc = await prisma.document.findUnique({ where: { id: docId } });
    expect(dbDoc).not.toBeNull();
    const dbPerm = await prisma.documentPermission.findUnique({ where: { id: permissionId } });
    expect(dbPerm?.permission).toBe('VIEW');
    expect(dbPerm?.revokedAt).toBeNull();
    const charliePerm = await prisma.documentPermission.findUnique({
      where: { documentId_recipientId: { documentId: docId, recipientId: charlie.user.id } },
    });
    expect(charliePerm).toBeNull();

    // Verify every unauthorized attempt persisted in AuditLog (and retried share did not duplicate)
    const persistedUnauthLogs = await prisma.auditLog.findMany({
      where: {
        documentId: docId,
        eventType: 'UNAUTHORIZED_ACCESS',
      },
      orderBy: { sequence: 'asc' },
    });

    const actions = persistedUnauthLogs.map(
      (entry) => (JSON.parse(entry.metadata) as { action?: string }).action
    );
    expect(actions.filter((a) => a === 'SHARE_DOCUMENT')).toHaveLength(1);
    expect(actions.filter((a) => a === 'UPDATE_PERMISSION')).toHaveLength(1);
    expect(actions.filter((a) => a === 'REVOKE_PERMISSION')).toHaveLength(1);
    expect(actions.filter((a) => a === 'DELETE_DOCUMENT')).toHaveLength(2);

    // Audit chain remains valid with contiguous sequences
    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('17. File integrity verification blocks tampered and missing files on /view and /download without leaking paths or contents', async () => {
    const originalContent = 'Sensitive original quarterly statement';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from(originalContent), {
        filename: 'integrity-check.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);

    // Baseline: unmodified file succeeds
    const okView = await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    expect(okView.text).toBe(originalContent);

    // Tamper with the stored file on disk
    const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
    const storedPath = resolveSafeStoragePath(dbDoc.storageName);
    const tamperedContent = 'TAMPERED PAYLOAD BY ATTACKER';
    fs.writeFileSync(storedPath, tamperedContent);

    const tamperedView = await bob.agent.get(`/api/documents/${docId}/view`).expect(500);
    expect(tamperedView.body.code).toBe('FILE_INTEGRITY_ERROR');
    expect(JSON.stringify(tamperedView.body)).not.toContain(tamperedContent);
    expect(JSON.stringify(tamperedView.body)).not.toContain(dbDoc.storageName);
    expect(JSON.stringify(tamperedView.body)).not.toContain(testStorageDir);

    const tamperedDownload = await bob.agent.get(`/api/documents/${docId}/download`).expect(500);
    expect(tamperedDownload.body.code).toBe('FILE_INTEGRITY_ERROR');
    expect(JSON.stringify(tamperedDownload.body)).not.toContain(tamperedContent);
    expect(JSON.stringify(tamperedDownload.body)).not.toContain(dbDoc.storageName);
    expect(JSON.stringify(tamperedDownload.body)).not.toContain(testStorageDir);

    // Remove the file from disk to test safe missing-file handling
    fs.unlinkSync(storedPath);

    const missingView = await alice.agent.get(`/api/documents/${docId}/view`).expect(500);
    expect(missingView.body.code).toBe('DOCUMENT_STORAGE_UNAVAILABLE');
    expect(JSON.stringify(missingView.body)).not.toContain(dbDoc.storageName);
    expect(JSON.stringify(missingView.body)).not.toContain(testStorageDir);

    const missingDownload = await alice.agent.get(`/api/documents/${docId}/download`).expect(500);
    expect(missingDownload.body.code).toBe('DOCUMENT_STORAGE_UNAVAILABLE');
    expect(JSON.stringify(missingDownload.body)).not.toContain(dbDoc.storageName);
    expect(JSON.stringify(missingDownload.body)).not.toContain(testStorageDir);

    // Verify FILE_INTEGRITY_FAILURE audit logs were persisted cleanly
    const integrityLogs = await prisma.auditLog.findMany({
      where: {
        documentId: docId,
        eventType: 'FILE_INTEGRITY_FAILURE',
      },
    });
    expect(integrityLogs).toHaveLength(4);
    const reasons = integrityLogs.map(
      (log) => (JSON.parse(log.metadata) as { reason?: string }).reason
    );
    expect(reasons.filter((r) => r === 'CHECKSUM_MISMATCH')).toHaveLength(2);
    expect(reasons.filter((r) => r === 'STORAGE_FILE_MISSING')).toHaveLength(2);

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('18. SQLite triggers enforce AuditLog immutability, CHECK rejects invalid permissions, and foreign keys stay enabled', async () => {
    // Re-running startup bootstrap must preserve triggers and foreign-key enforcement
    await initDatabasePragmas();

    const fkRows = await prisma.$queryRawUnsafe<Array<{ foreign_keys: number | bigint }>>(
      `PRAGMA foreign_keys;`
    );
    expect(Number(fkRows[0]?.foreign_keys)).toBe(1);

    const sampleLog = await prisma.auditLog.findFirst({ orderBy: { sequence: 'asc' } });
    expect(sampleLog).not.toBeNull();

    // Direct UPDATE must be rejected by SQLite trigger
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET eventType = 'FORGED' WHERE id = ?`,
        sampleLog!.id
      )
    ).rejects.toThrow(/AuditLog is append-only/i);

    // Direct DELETE must be rejected by SQLite trigger
    await expect(
      prisma.$executeRawUnsafe(`DELETE FROM "AuditLog" WHERE id = ?`, sampleLog!.id)
    ).rejects.toThrow(/AuditLog is append-only/i);

    // Normal audit INSERT continues working via application flow
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Constraint check file'), {
        filename: 'constraint-check.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    // Invalid DocumentPermission.permission value must be rejected by SQLite CHECK constraint
    await expect(
      prisma.$executeRawUnsafe(
        `INSERT INTO "DocumentPermission" ("id", "documentId", "ownerId", "recipientId", "permission", "grantedAt", "updatedAt")
         VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)`,
        '99999999-9999-4999-8999-999999999999',
        docId,
        alice.user.id,
        bob.user.id,
        'ADMIN'
      )
    ).rejects.toThrow(/CHECK constraint failed/i);

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('19. Document deletion removes physical file, preserves audit history, and retains owner-only audit visibility', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Confidential contract to delete'), {
        filename: 'deleted-history.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;
    const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
    const storedPath = resolveSafeStoragePath(dbDoc.storageName);
    expect(fs.existsSync(storedPath)).toBe(true);

    // Share with Bob, let Bob view & download, and have Charlie attempt unauthorized view
    await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);

    await bob.agent.get(`/api/documents/${docId}/view`).expect(200);
    await bob.agent.get(`/api/documents/${docId}/download`).expect(200);
    await charlie.agent.get(`/api/documents/${docId}/view`).expect(404);

    // Alice deletes the document
    await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    // Physical file and Document row must be removed
    expect(fs.existsSync(storedPath)).toBe(false);
    const deletedDoc = await prisma.document.findUnique({ where: { id: docId } });
    expect(deletedDoc).toBeNull();

    // Alice (owner) still sees full historical activity on the deleted document
    const aliceLogsRes = await alice.agent
      .get(`/api/audit-logs?documentId=${docId}`)
      .expect(200);
    const aliceEvents = aliceLogsRes.body.logs as Array<{
      eventType: string;
      actorId: string | null;
      documentName: string | null;
    }>;
    const aliceEventTypes = aliceEvents.map((e) => e.eventType);

    expect(aliceEventTypes).toContain('DOCUMENT_UPLOAD');
    expect(aliceEventTypes).toContain('DOCUMENT_SHARE');
    expect(aliceEventTypes).toContain('DOCUMENT_VIEW');
    expect(aliceEventTypes).toContain('DOCUMENT_DOWNLOAD');
    expect(aliceEventTypes).toContain('UNAUTHORIZED_ACCESS');
    expect(aliceEventTypes).toContain('DOCUMENT_DELETE');
    expect(aliceEvents.every((e) => e.documentName === 'deleted-history.txt')).toBe(true);

    // Bob (former recipient) sees only his own/recipient-scoped events, never Alice's delete or Charlie's unauthorized attempt
    const bobLogsRes = await bob.agent.get(`/api/audit-logs?documentId=${docId}`).expect(200);
    const bobEventTypes = (bobLogsRes.body.logs as Array<{ eventType: string }>).map(
      (e) => e.eventType
    );
    expect(bobEventTypes).toContain('DOCUMENT_VIEW');
    expect(bobEventTypes).toContain('DOCUMENT_DOWNLOAD');
    expect(bobEventTypes).not.toContain('DOCUMENT_UPLOAD');
    expect(bobEventTypes).not.toContain('DOCUMENT_DELETE');
    expect(bobEventTypes).not.toContain('UNAUTHORIZED_ACCESS');

    // Charlie (outsider) cannot see Alice's or Bob's historical records for the deleted document
    const charlieLogsRes = await charlie.agent
      .get(`/api/audit-logs?documentId=${docId}`)
      .expect(200);
    const charlieLogs = charlieLogsRes.body.logs as Array<{
      eventType: string;
      actorId: string | null;
    }>;
    expect(charlieLogs.every((e) => e.actorId === charlie.user.id)).toBe(true);
    expect(charlieLogs.some((e) => e.eventType === 'DOCUMENT_UPLOAD')).toBe(false);
    expect(charlieLogs.some((e) => e.eventType === 'DOCUMENT_VIEW')).toBe(false);
    expect(charlieLogs.some((e) => e.eventType === 'DOCUMENT_DOWNLOAD')).toBe(false);
    expect(charlieLogs.some((e) => e.eventType === 'DOCUMENT_DELETE')).toBe(false);

    // Audit chain remains valid after document deletion
    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('20. Audit-log confidentiality redacts target filename, UUID, and recipient PII for unauthorized non-owners before and after deletion', async () => {
    const secretFilename = 'confidential-acquisition-plan.txt';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Top secret M&A strategy'), {
        filename: secretFilename,
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // Charlie (unauthorized outsider) probes Alice's private document and Bob's permission
    await charlie.agent.get(`/api/documents/${docId}`).expect(404);
    await charlie.agent.get(`/api/documents/${docId}/view`).expect(404);
    await charlie.agent.get(`/api/documents/${docId}/download`).expect(404);
    await charlie.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(403);
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(403);

    const verifyCharlieRedacted = async () => {
      // Unfiltered audit logs must never leak Alice's filename, documentId, or Bob's email
      const charlieAllRes = await charlie.agent.get('/api/audit-logs').expect(200);
      expect(JSON.stringify(charlieAllRes.body)).not.toContain(secretFilename);
      expect(JSON.stringify(charlieAllRes.body)).not.toContain(bob.user.email);

      const charlieUnauth = (
        charlieAllRes.body.logs as Array<{
          eventType: string;
          documentId: string | null;
          documentName: string | null;
          recipientId: string | null;
          recipient: unknown;
          metadata: Record<string, unknown>;
        }>
      ).filter((l) => l.eventType === 'UNAUTHORIZED_ACCESS');

      expect(charlieUnauth.length).toBeGreaterThanOrEqual(5);
      for (const entry of charlieUnauth) {
        expect(entry.documentId).toBeNull();
        expect(entry.documentName).toBeNull();
        expect(entry.metadata.originalName).toBeUndefined();
        expect(entry.recipientId).toBeNull();
        expect(entry.recipient).toBeNull();
      }

      // Filtering by Alice's documentId must return empty list (no existence oracle)
      const charlieFilteredRes = await charlie.agent
        .get(`/api/audit-logs?documentId=${docId}`)
        .expect(200);
      expect(charlieFilteredRes.body.logs).toEqual([]);
    };

    const verifyAliceFullVisibility = async (expectDeleted: boolean) => {
      const aliceLogsRes = await alice.agent
        .get(`/api/audit-logs?documentId=${docId}`)
        .expect(200);
      const aliceLogs = aliceLogsRes.body.logs as Array<{
        eventType: string;
        documentId: string | null;
        documentName: string | null;
        metadata: Record<string, unknown>;
      }>;

      const unauthForAlice = aliceLogs.filter((l) => l.eventType === 'UNAUTHORIZED_ACCESS');
      expect(unauthForAlice.length).toBeGreaterThanOrEqual(5);
      for (const entry of unauthForAlice) {
        expect(entry.documentId).toBe(docId);
        expect(entry.documentName).toBe(secretFilename);
        expect(entry.metadata.originalName).toBe(secretFilename);
      }
      if (expectDeleted) {
        expect(aliceLogs.some((l) => l.eventType === 'DOCUMENT_DELETE')).toBe(true);
      }
    };

    // Verify before deletion
    await verifyCharlieRedacted();
    await verifyAliceFullVisibility(false);

    // Underlying database rows must remain complete and unmutated
    const rawDbLogs = await prisma.auditLog.findMany({
      where: { documentId: docId, actorId: charlie.user.id, eventType: 'UNAUTHORIZED_ACCESS' },
    });
    expect(rawDbLogs.length).toBeGreaterThanOrEqual(5);
    expect(rawDbLogs.every((row) => row.documentOwnerId === alice.user.id)).toBe(true);

    // Alice deletes the document; repeat both Charlie and Alice checks
    await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .expect(200);

    await verifyCharlieRedacted();
    await verifyAliceFullVisibility(true);

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('21. Unreadable storage file returns safe 500 error without leaking paths or contents and records FILE_INTEGRITY_FAILURE', async () => {
    const secretPayload = 'Unreadable file test content';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from(secretPayload), {
        filename: 'unreadable-doc.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;
    const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
    const storedPath = resolveSafeStoragePath(dbDoc.storageName);

    // Replace file with a directory of the same name to trigger a reliable non-ENOENT EISDIR read error
    fs.unlinkSync(storedPath);
    fs.mkdirSync(storedPath);

    try {
      const viewRes = await alice.agent.get(`/api/documents/${docId}/view`).expect(500);
      expect(viewRes.body.code).toBe('DOCUMENT_STORAGE_UNAVAILABLE');
      expect(JSON.stringify(viewRes.body)).not.toContain(dbDoc.storageName);
      expect(JSON.stringify(viewRes.body)).not.toContain(testStorageDir);
      expect(JSON.stringify(viewRes.body)).not.toContain(secretPayload);

      const dlRes = await alice.agent.get(`/api/documents/${docId}/download`).expect(500);
      expect(dlRes.body.code).toBe('DOCUMENT_STORAGE_UNAVAILABLE');
      expect(JSON.stringify(dlRes.body)).not.toContain(dbDoc.storageName);
      expect(JSON.stringify(dlRes.body)).not.toContain(testStorageDir);
      expect(JSON.stringify(dlRes.body)).not.toContain(secretPayload);

      const failureLogs = await prisma.auditLog.findMany({
        where: { documentId: docId, eventType: 'FILE_INTEGRITY_FAILURE' },
      });
      expect(failureLogs).toHaveLength(2);
      for (const entry of failureLogs) {
        const meta = JSON.parse(entry.metadata) as { reason?: string };
        expect(meta.reason).toBe('STORAGE_FILE_UNREADABLE');
      }
    } finally {
      fs.rmSync(storedPath, { recursive: true, force: true });
    }

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('22. Repeated unauthorized updatePermission, revokePermission, and deleteDocument retries with same Idempotency-Key do not duplicate audit entries', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Idempotent unauthorized target'), {
        filename: 'unauth-idem-all.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const shareRes = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const permissionId = shareRes.body.permission.id;

    // Repeated unauthorized updatePermission
    const updateKey = 'unauth-update-idem-001';
    for (let i = 0; i < 2; i++) {
      await bob.agent
        .patch(`/api/permissions/${permissionId}`)
        .set('X-CSRF-Token', bob.csrfToken)
        .set('Idempotency-Key', updateKey)
        .send({ permission: 'DOWNLOAD' })
        .expect(403);
    }

    // Repeated unauthorized revokePermission
    const revokeKey = 'unauth-revoke-idem-001';
    for (let i = 0; i < 2; i++) {
      await charlie.agent
        .delete(`/api/permissions/${permissionId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', revokeKey)
        .expect(403);
    }

    // Repeated unauthorized deleteDocument
    const deleteKey = 'unauth-delete-idem-001';
    for (let i = 0; i < 2; i++) {
      await charlie.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', deleteKey)
        .expect(403);
    }

    // Verify document and permission remain untouched
    const dbDoc = await prisma.document.findUnique({ where: { id: docId } });
    expect(dbDoc).not.toBeNull();
    const dbPerm = await prisma.documentPermission.findUnique({ where: { id: permissionId } });
    expect(dbPerm?.permission).toBe('VIEW');
    expect(dbPerm?.revokedAt).toBeNull();

    // Verify exactly 1 UNAUTHORIZED_ACCESS entry per retried action
    const unauthLogs = await prisma.auditLog.findMany({
      where: { documentId: docId, eventType: 'UNAUTHORIZED_ACCESS' },
    });
    const actions = unauthLogs.map(
      (entry) => (JSON.parse(entry.metadata) as { action?: string }).action
    );
    expect(actions.filter((a) => a === 'UPDATE_PERMISSION')).toHaveLength(1);
    expect(actions.filter((a) => a === 'REVOKE_PERMISSION')).toHaveLength(1);
    expect(actions.filter((a) => a === 'DELETE_DOCUMENT')).toHaveLength(1);

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('23. Out-of-band tampering of AuditLog.documentOwnerId is detected by verifyAuditChain()', async () => {
    const targetEntry = await prisma.auditLog.findFirst({
      where: {
        eventType: 'DOCUMENT_UPLOAD',
        documentOwnerId: alice.user.id,
      },
      orderBy: { sequence: 'desc' },
    });
    expect(targetEntry).not.toBeNull();

    const beforeCheck = await verifyAuditChain();
    expect(beforeCheck.valid).toBe(true);

    // Confirm trigger blocks direct documentOwnerId UPDATE first
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET documentOwnerId = ? WHERE id = ?`,
        bob.user.id,
        targetEntry!.id
      )
    ).rejects.toThrow(/AuditLog is append-only/i);

    // Simulate out-of-band DBA tampering of documentOwnerId (to another user and to NULL)
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "AuditLog_prevent_update";`);
    try {
      await prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET documentOwnerId = ? WHERE id = ?`,
        bob.user.id,
        targetEntry!.id
      );

      const swappedOwnerCheck = await verifyAuditChain();
      expect(swappedOwnerCheck.valid).toBe(false);
      expect(swappedOwnerCheck.firstInvalidSequence).toBe(targetEntry!.sequence);
      expect(swappedOwnerCheck.reason).toContain('Tampered payload');

      await prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET documentOwnerId = NULL WHERE id = ?`,
        targetEntry!.id
      );

      const nullOwnerCheck = await verifyAuditChain();
      expect(nullOwnerCheck.valid).toBe(false);
      expect(nullOwnerCheck.firstInvalidSequence).toBe(targetEntry!.sequence);
      expect(nullOwnerCheck.reason).toContain('Tampered payload');

      // Restore original documentOwnerId safely
      await prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET documentOwnerId = ? WHERE id = ?`,
        targetEntry!.documentOwnerId,
        targetEntry!.id
      );
    } finally {
      for (const triggerSql of AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS) {
        await prisma.$executeRawUnsafe(triggerSql);
      }
    }

    const restoredCheck = await verifyAuditChain();
    expect(restoredCheck.valid).toBe(true);

    // Confirm trigger is active again after restoration
    await expect(
      prisma.$executeRawUnsafe(
        `UPDATE "AuditLog" SET documentOwnerId = ? WHERE id = ?`,
        charlie.user.id,
        targetEntry!.id
      )
    ).rejects.toThrow(/AuditLog is append-only/i);
  });
});
