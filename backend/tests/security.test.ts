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
const { prisma, initDatabasePragmas } = await import('../src/config/prisma.js');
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

    // Pick a middle audit entry and tamper directly with SQLite (simulating unauthorized DB edit)
    const targetEntry = await prisma.auditLog.findFirst({
      where: { sequence: 2 },
    });
    expect(targetEntry).not.toBeNull();

    const originalMetadata = targetEntry!.metadata;
    await prisma.$executeRawUnsafe(
      `UPDATE AuditLog SET metadata = '{"tampered":true}' WHERE id = ?`,
      targetEntry!.id
    );

    const tamperedVerifyRes = await alice.agent.get('/api/audit-logs/verify').expect(200);
    expect(tamperedVerifyRes.body.verification.valid).toBe(false);
    expect(tamperedVerifyRes.body.verification.firstInvalidSequence).toBe(2);
    expect(tamperedVerifyRes.body.verification.reason).toContain('Tampered payload');

    // Restore original metadata and verify chain returns to valid
    await prisma.$executeRawUnsafe(
      `UPDATE AuditLog SET metadata = ? WHERE id = ?`,
      originalMetadata,
      targetEntry!.id
    );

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
});
