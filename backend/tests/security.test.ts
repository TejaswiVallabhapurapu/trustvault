import bcrypt from 'bcryptjs';
import { execSync } from 'child_process';
import express from 'express';
import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import zlib from 'zlib';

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
const {
  env,
  isLoopbackHost,
  parseBcryptRounds,
  parseMaxFileSizeBytes,
  parsePort,
  parseSessionCookieName,
  parseSessionTtlHours,
  parseTrustProxy,
  permitsCrossSiteEmbedding,
  resolveFrameAncestors,
} = await import('../src/config/env.js');
const {
  prisma,
  initDatabasePragmas,
  hardenDatabaseFilePermissions,
  AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS,
} = await import('../src/config/prisma.js');
const { hardenStoragePermissions, resolveSafeStoragePath } = await import(
  '../src/config/storage.js'
);
const {
  API_CONTENT_SECURITY_POLICY,
  buildSpaContentSecurityPolicy,
  createSecurityHeaders,
} = await import('../src/middleware/securityHeaders.middleware.js');
const { verifyAuditChain } = await import('../src/services/audit.service.js');
const { getDummyPasswordHash } = await import('../src/services/auth.service.js');
const { buildContentDispositionHeader } = await import('../src/utils/fileValidation.js');

const app = createApiApp();

// Minimal spec-compliant in-memory ZIP builder for testing OOXML structural validation & ZIP-bomb limits
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc = CRC32_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZipBuffer(
  entries: Array<{ name: string; content: string | Buffer; compress?: boolean }>
): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.isBuffer(entry.content)
      ? entry.content
      : Buffer.from(entry.content, 'utf8');
    const method = entry.compress ? 8 : 0;
    const dataBuf = entry.compress ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const checksum = crc32(rawBuf);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(method, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(checksum, 14);
    localHeader.writeUInt32LE(dataBuf.length, 18);
    localHeader.writeUInt32LE(rawBuf.length, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBuf, dataBuf);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(method, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(checksum, 16);
    centralHeader.writeUInt32LE(dataBuf.length, 20);
    centralHeader.writeUInt32LE(rawBuf.length, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBuf);
    offset += localHeader.length + nameBuf.length + dataBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDir, eocd]);
}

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

    // Bob attempts to upgrade himself to DOWNLOAD (uniform 404 prevents resource existence leakage)
    await bob.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);

    // Bob attempts to re-share Alice's document with Charlie (uniform 404 prevents existence leakage)
    await bob.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ recipientEmail: charlie.user.email, permission: 'VIEW' })
      .expect(404);

    // Verify Bob still cannot download (403 retained for legitimate VIEW recipient)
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

    // Charlie (non-owner) attempts to revoke Bob's permission (uniform 404)
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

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
      .expect(404);

    await charlie.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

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
    // Verify chain is valid before tampering (HTTP endpoint returns sanitized F8 status)
    const initialVerifyRes = await alice.agent.get('/api/audit-logs/verify').expect(200);
    expect(initialVerifyRes.body.verification.valid).toBe(true);
    expect(initialVerifyRes.body.verification.status).toBe('VERIFIED');
    expect(initialVerifyRes.body.verification.totalEvents).toBeUndefined();
    expect(initialVerifyRes.body.verification.latestHash).toBeUndefined();

    const internalInitial = await verifyAuditChain();
    expect(internalInitial.valid).toBe(true);
    expect(internalInitial.totalEvents).toBeGreaterThan(5);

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
      expect(tamperedVerifyRes.body.verification.status).toBe('TAMPERING_DETECTED');
      expect(tamperedVerifyRes.body.verification.firstInvalidSequence).toBeUndefined();
      expect(tamperedVerifyRes.body.verification.firstInvalidId).toBeUndefined();

      const internalTampered = await verifyAuditChain();
      expect(internalTampered.valid).toBe(false);
      expect(internalTampered.firstInvalidSequence).toBe(2);
      expect(internalTampered.reason).toContain('Tampered payload');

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
      .expect(404);

    await bob.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', bob.csrfToken)
      .set('Idempotency-Key', shareRetryKey)
      .send({ recipientEmail: charlie.user.email, permission: 'DOWNLOAD' })
      .expect(404);

    // 2) Unauthorized permission upgrade attempt
    await bob.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', bob.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);

    // 3) Unauthorized revocation attempt
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

    // 4) Unauthorized delete attempt (concurrent rejected requests)
    await Promise.all([
      bob.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', bob.csrfToken)
        .expect(404),
      charlie.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .expect(404),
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

    // Verify every unauthorized attempt persisted in AuditLog (including repeated attempts with same Idempotency-Key)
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
    expect(actions.filter((a) => a === 'SHARE_DOCUMENT')).toHaveLength(2);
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
      .expect(404);
    await charlie.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);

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

  it('22. Repeated unauthorized updatePermission, revokePermission, and deleteDocument attempts with same Idempotency-Key ALWAYS record distinct UNAUTHORIZED_ACCESS entries', async () => {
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
        .expect(404);
    }

    // Repeated unauthorized revokePermission
    const revokeKey = 'unauth-revoke-idem-001';
    for (let i = 0; i < 2; i++) {
      await charlie.agent
        .delete(`/api/permissions/${permissionId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', revokeKey)
        .expect(404);
    }

    // Repeated unauthorized deleteDocument
    const deleteKey = 'unauth-delete-idem-001';
    for (let i = 0; i < 2; i++) {
      await charlie.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', deleteKey)
        .expect(404);
    }

    // Verify document and permission remain untouched
    const dbDoc = await prisma.document.findUnique({ where: { id: docId } });
    expect(dbDoc).not.toBeNull();
    const dbPerm = await prisma.documentPermission.findUnique({ where: { id: permissionId } });
    expect(dbPerm?.permission).toBe('VIEW');
    expect(dbPerm?.revokedAt).toBeNull();

    // Verify EVERY unauthorized attempt recorded a distinct UNAUTHORIZED_ACCESS entry (no suppression)
    const unauthLogs = await prisma.auditLog.findMany({
      where: { documentId: docId, eventType: 'UNAUTHORIZED_ACCESS' },
    });
    const actions = unauthLogs.map(
      (entry) => (JSON.parse(entry.metadata) as { action?: string }).action
    );
    expect(actions.filter((a) => a === 'UPDATE_PERMISSION')).toHaveLength(2);
    expect(actions.filter((a) => a === 'REVOKE_PERMISSION')).toHaveLength(2);
    expect(actions.filter((a) => a === 'DELETE_DOCUMENT')).toHaveLength(2);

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

  // --- Phase 2 Backend Security Hardening Tests ---

  it('24. File upload validation enforces OOXML structure, ZIP-bomb/Zip-Slip limits, UTF-8/JSON syntax, MIME matching, and size limits', async () => {
    const DOCX_MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';

    // Valid minimal .docx OOXML archive
    const validDocx = buildZipBuffer([
      {
        name: '[Content_Types].xml',
        content:
          '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        compress: true,
      },
      {
        name: 'word/document.xml',
        content: '<w:document><w:body><w:p><w:r><w:t>TrustVault Valid Docx</w:t></w:r></w:p></w:body></w:document>',
        compress: true,
      },
    ]);

    const docxRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', validDocx, { filename: 'policy.docx', contentType: DOCX_MIME })
      .expect(201);
    expect(docxRes.body.document.extension).toBe('.docx');

    // Valid minimal .xlsx OOXML archive
    const validXlsx = buildZipBuffer([
      {
        name: '[Content_Types].xml',
        content:
          '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>',
        compress: true,
      },
      {
        name: 'xl/workbook.xml',
        content: '<workbook><sheets><sheet name="Sheet1" sheetId="1"/></sheets></workbook>',
        compress: true,
      },
    ]);

    const xlsxRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', validXlsx, { filename: 'budget.xlsx', contentType: XLSX_MIME })
      .expect(201);
    expect(xlsxRes.body.document.extension).toBe('.xlsx');

    // Valid JSON and valid UTF-8 text (with Unicode, tabs, newlines) and valid PDF
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from(JSON.stringify({ status: 'ok', quarter: 'Q4' }), 'utf8'), {
        filename: 'report.json',
        contentType: 'application/json',
      })
      .expect(201);

    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Quarterly summary — résumé\t2026\r\nApproved', 'utf8'), {
        filename: 'notes-utf8.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n', 'utf8'), {
        filename: 'brief.pdf',
        contentType: 'application/pdf',
      })
      .expect(201);

    // Reject arbitrary ZIP renamed as .docx or .xlsx
    const genericZip = buildZipBuffer([{ name: 'hello.txt', content: 'just a zip' }]);
    const fakeDocxRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', genericZip, { filename: 'fake.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(fakeDocxRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');

    const fakeXlsxRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', genericZip, { filename: 'fake.xlsx', contentType: XLSX_MIME })
      .expect(400);
    expect(fakeXlsxRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');

    // Reject JAR archive renamed as .docx
    const fakeJar = buildZipBuffer([
      { name: 'META-INF/MANIFEST.MF', content: 'Manifest-Version: 1.0\r\nMain-Class: Evil\r\n' },
      { name: '[Content_Types].xml', content: '<Types>wordprocessingml</Types>' },
      { name: 'word/document.xml', content: '<w:document/>' },
    ]);
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', fakeJar, { filename: 'malware.docx', contentType: DOCX_MIME })
      .expect(400);

    // Reject valid .xlsx renamed as .docx (mismatched Office structure)
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', validXlsx, { filename: 'swapped.docx', contentType: DOCX_MIME })
      .expect(400);

    // Reject malformed / truncated ZIP with PK header
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00, 0xde, 0xad]), {
        filename: 'corrupt.docx',
        contentType: DOCX_MIME,
      })
      .expect(400);

    // Reject ZIP containing Zip Slip traversal entry
    const zipSlip = buildZipBuffer([
      { name: '[Content_Types].xml', content: '<Types>wordprocessingml</Types>' },
      { name: 'word/document.xml', content: '<w:document/>' },
      { name: '../escaped.txt', content: 'pwned' },
    ]);
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', zipSlip, { filename: 'zipslip.docx', contentType: DOCX_MIME })
      .expect(400);

    // Reject high compression-ratio ZIP bomb (2 MB of zeroes compressed into a few KB)
    const zipBomb = buildZipBuffer([
      {
        name: '[Content_Types].xml',
        content: '<Types>wordprocessingml</Types>',
      },
      {
        name: 'word/document.xml',
        content: Buffer.alloc(2 * 1024 * 1024, 0x41),
        compress: true,
      },
    ]);
    const bombRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', zipBomb, { filename: 'bomb.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(bombRes.body.code).toBe('ARCHIVE_LIMIT_EXCEEDED');

    // Reject malformed JSON syntax
    const badJsonRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('{ "unclosed": true', 'utf8'), {
        filename: 'broken.json',
        contentType: 'application/json',
      })
      .expect(400);
    expect(badJsonRes.body.code).toBe('INVALID_JSON_CONTENT');

    // Reject .txt with null bytes, binary control chars, or invalid UTF-8
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('hello\0binary'), {
        filename: 'nullbyte.txt',
        contentType: 'text/plain',
      })
      .expect(400);

    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from([0x48, 0x69, 0x07, 0x08]), {
        filename: 'control.txt',
        contentType: 'text/plain',
      })
      .expect(400);

    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from([0xff, 0xfe, 0x80, 0x81]), {
        filename: 'badutf8.txt',
        contentType: 'text/plain',
      })
      .expect(400);

    // Reject spoofed MIME type / mismatched extension
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('%PDF-1.4\n%%EOF'), {
        filename: 'spoof.pdf',
        contentType: 'text/plain',
      })
      .expect(400);

    // Reject oversized upload (> 10 MB)
    const oversizedBuf = Buffer.alloc(10 * 1024 * 1024 + 128, 0x61);
    const oversizeRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', oversizedBuf, {
        filename: 'too-big.txt',
        contentType: 'text/plain',
      })
      .expect(413);
    expect(oversizeRes.body.code).toBe('FILE_TOO_LARGE');
  });

  it('25. Public auth mutations enforce strict Origin/Referer verification and resist X-Forwarded-Host spoofing', async () => {
    // Trusted Origin succeeds on login
    await request(app)
      .post('/api/auth/login')
      .set('Origin', 'http://localhost:3000')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);

    // Trusted Origin succeeds on register
    await request(app)
      .post('/api/auth/register')
      .set('Origin', 'http://localhost:3000')
      .send({
        name: 'Origin Valid User',
        email: 'origin-valid@trustvault.local',
        password: 'ValidPassword123',
      })
      .expect(201);

    // Untrusted Origin blocked on login and register
    const evilLoginRes = await request(app)
      .post('/api/auth/login')
      .set('Origin', 'https://evil.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);
    expect(evilLoginRes.body.code).toBe('INVALID_ORIGIN');

    const evilRegisterRes = await request(app)
      .post('/api/auth/register')
      .set('Origin', 'https://evil.example')
      .send({
        name: 'Blocked User',
        email: 'blocked-origin@trustvault.local',
        password: 'ValidPassword123',
      })
      .expect(403);
    expect(evilRegisterRes.body.code).toBe('INVALID_ORIGIN');

    // Origin: null blocked on both endpoints
    await request(app)
      .post('/api/auth/login')
      .set('Origin', 'null')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    await request(app)
      .post('/api/auth/register')
      .set('Origin', 'null')
      .send({
        name: 'Null Origin User',
        email: 'null-origin@trustvault.local',
        password: 'ValidPassword123',
      })
      .expect(403);

    // Missing Origin with untrusted Referer is blocked; trusted Referer succeeds
    await request(app)
      .post('/api/auth/login')
      .set('Referer', 'https://attacker.example/login')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    await request(app)
      .post('/api/auth/login')
      .set('Referer', 'http://localhost:3000/login')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);

    // Missing both Origin and Referer (non-browser API client) is allowed
    await request(app)
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);

    // Spoofed X-Forwarded-Host must NOT bypass Origin validation when trust proxy is false
    const directApp = createApiApp({ trustProxy: false });
    await request(directApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Host', 'evil.example')
      .set('Origin', 'https://evil.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);
  });

  it('26. Global security headers and enforcing CSP apply cleanly to API and SPA routes', async () => {
    const apiRes = await request(app).get('/api/health').expect(200);
    expect(apiRes.headers['content-security-policy']).toBe(API_CONTENT_SECURITY_POLICY);
    expect(apiRes.headers['x-frame-options']).toBe('DENY');
    expect(apiRes.headers['x-content-type-options']).toBe('nosniff');
    expect(apiRes.headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(apiRes.headers['permissions-policy']).toContain('camera=()');
    expect(apiRes.headers['x-dns-prefetch-control']).toBe('off');
    expect(apiRes.headers['x-powered-by']).toBeUndefined();

    // Non-API SPA route defaults strictly to 'self' for standalone, localhost, generic .run.app, and ALL production deployments
    const defaultFrameAncestors = resolveFrameAncestors(undefined);
    expect(defaultFrameAncestors).toBe("'self'");
    expect(resolveFrameAncestors('')).toBe("'self'");
    expect(
      resolveFrameAncestors(undefined, {
        nodeEnv: 'production',
        appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
        appUrl: 'https://ais-dev-example-123.asia-east1.run.app',
      })
    ).toBe("'self'");
    expect(
      resolveFrameAncestors(undefined, {
        nodeEnv: 'development',
        appUrl: 'https://generic-app-123.us-central1.run.app',
      })
    ).toBe("'self'");
    expect(
      resolveFrameAncestors(undefined, {
        nodeEnv: 'development',
        appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
        appUrl: 'http://localhost:3000',
      })
    ).toBe("'self'");

    // Verified non-production AI Studio preview allows ONLY 'self' and exact https://aistudio.google.com (no wildcards)
    const previewFrameAncestors = resolveFrameAncestors(undefined, {
      nodeEnv: 'development',
      appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
      appUrl: 'https://ais-dev-example-123.asia-east1.run.app',
    });
    expect(previewFrameAncestors).toBe("'self' https://aistudio.google.com");

    // Explicit CSP_FRAME_ANCESTORS overrides preview default (e.g. locking down to 'self' or 'none')
    expect(
      resolveFrameAncestors("'self'", {
        nodeEnv: 'development',
        appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
        appUrl: 'https://ais-dev-example-123.asia-east1.run.app',
      })
    ).toBe("'self'");

    // Explicit narrow CSP_FRAME_ANCESTORS is permitted; broad wildcards and injection are rejected
    expect(resolveFrameAncestors("'self' https://aistudio.google.com")).toBe(
      "'self' https://aistudio.google.com"
    );
    expect(() => resolveFrameAncestors("'self' https://*.google.com")).toThrow(/wildcard/i);
    expect(() => resolveFrameAncestors('*')).toThrow(/wildcard/i);
    expect(() => resolveFrameAncestors("'self'; script-src *")).toThrow(/prohibited/i);

    const spaTestApp = express();
    spaTestApp.use(createSecurityHeaders({ frameAncestors: defaultFrameAncestors }));
    spaTestApp.get('/', (_req, res) => {
      res.type('html').send('<!doctype html><html><body>TrustVault</body></html>');
    });

    const spaRes = await request(spaTestApp).get('/').expect(200);
    const spaCsp = spaRes.headers['content-security-policy'];
    expect(spaCsp).toContain("default-src 'self'");
    expect(spaCsp).toContain("object-src 'none'");
    expect(spaCsp).toContain("base-uri 'self'");
    expect(spaCsp).toContain("img-src 'self' data: blob:");
    expect(spaCsp).toContain("frame-src 'self' blob:");
    expect(spaCsp).toContain('https://fonts.googleapis.com');
    expect(spaCsp).toContain('https://fonts.gstatic.com');
    expect(spaCsp).toContain("frame-ancestors 'self'");
    expect(spaRes.headers['x-frame-options']).toBe('SAMEORIGIN');

    // Preview SPA app emits exact AI Studio frame-ancestors without conflicting X-Frame-Options,
    // while API routes STILL enforce X-Frame-Options: DENY and frame-ancestors 'none'
    const previewSpaApp = express();
    previewSpaApp.use(createSecurityHeaders({ frameAncestors: previewFrameAncestors }));
    previewSpaApp.get('/', (_req, res) => {
      res.type('html').send('<!doctype html><html><body>TrustVault Preview</body></html>');
    });
    previewSpaApp.get('/api/health', (_req, res) => {
      res.json({ status: 'ok' });
    });

    const previewSpaRes = await request(previewSpaApp).get('/').expect(200);
    expect(previewSpaRes.headers['content-security-policy']).toContain(
      "frame-ancestors 'self' https://aistudio.google.com"
    );
    expect(previewSpaRes.headers['content-security-policy']).not.toContain('*.google.com');
    expect(previewSpaRes.headers['x-frame-options']).toBeUndefined();

    const previewApiRes = await request(previewSpaApp).get('/api/health').expect(200);
    expect(previewApiRes.headers['x-frame-options']).toBe('DENY');
    expect(previewApiRes.headers['content-security-policy']).toBe(API_CONTENT_SECURITY_POLICY);

    // Production SPA CSP forbids unsafe-inline and unsafe-eval scripts
    const prodCsp = buildSpaContentSecurityPolicy('production', "'self'");
    expect(prodCsp).toContain("script-src 'self';");
    expect(prodCsp).not.toContain('unsafe-eval');
  });

  it('27. Dummy bcrypt hash cost matches configured env.bcryptRounds and prevents login email enumeration', async () => {
    const dummyHash = getDummyPasswordHash();
    expect(bcrypt.getRounds(dummyHash)).toBe(env.bcryptRounds);

    const dbAlice = await prisma.user.findUniqueOrThrow({ where: { id: alice.user.id } });
    expect(bcrypt.getRounds(dbAlice.passwordHash)).toBe(env.bcryptRounds);

    const wrongPassRes = await request(app)
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'WrongPassword999' })
      .expect(401);

    const unknownEmailRes = await request(app)
      .post('/api/auth/login')
      .send({ email: 'does-not-exist@trustvault.local', password: 'WrongPassword999' })
      .expect(401);

    expect(wrongPassRes.body).toEqual(unknownEmailRes.body);
    expect(wrongPassRes.body.code).toBe('INVALID_CREDENTIALS');
  });

  it('28. Non-owner resource mutations return identical 404 responses to nonexistent IDs while preserving audit logs and 403/401 semantics', async () => {
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Resource non-enumeration test doc'), {
        filename: 'enum-secret.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    const realDocId = uploadRes.body.document.id;
    const missingDocId = '00000000-0000-4000-8000-000000000001';

    const shareRes = await alice.agent
      .post(`/api/documents/${realDocId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);

    const realPermId = shareRes.body.permission.id;
    const missingPermId = '00000000-0000-4000-8000-000000000002';

    // DELETE document: non-owner vs nonexistent -> identical 404 body
    const delNonOwner = await charlie.agent
      .delete(`/api/documents/${realDocId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);
    const delMissing = await charlie.agent
      .delete(`/api/documents/${missingDocId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);
    expect(delNonOwner.body).toEqual(delMissing.body);

    // SHARE document: non-owner vs nonexistent -> identical 404 body
    const shareNonOwner = await charlie.agent
      .post(`/api/documents/${realDocId}/share`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(404);
    const shareMissing = await charlie.agent
      .post(`/api/documents/${missingDocId}/share`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(404);
    expect(shareNonOwner.body).toEqual(shareMissing.body);

    // PATCH permission: non-owner vs nonexistent -> identical 404 body
    const patchNonOwner = await charlie.agent
      .patch(`/api/permissions/${realPermId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);
    const patchMissing = await charlie.agent
      .patch(`/api/permissions/${missingPermId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);
    expect(patchNonOwner.body).toEqual(patchMissing.body);

    // DELETE permission: non-owner vs nonexistent -> identical 404 body
    const revokeNonOwner = await charlie.agent
      .delete(`/api/permissions/${realPermId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);
    const revokeMissing = await charlie.agent
      .delete(`/api/permissions/${missingPermId}`)
      .set('X-CSRF-Token', charlie.csrfToken)
      .expect(404);
    expect(revokeNonOwner.body).toEqual(revokeMissing.body);

    // Audit records still captured all 4 unauthorized attempts against real resources
    const unauthForDoc = await prisma.auditLog.findMany({
      where: {
        documentId: realDocId,
        actorId: charlie.user.id,
        eventType: 'UNAUTHORIZED_ACCESS',
      },
    });
    expect(unauthForDoc).toHaveLength(4);

    // VIEW recipient attempting /download STILL returns 403 DOWNLOAD_FORBIDDEN
    const viewDownloadRes = await bob.agent
      .get(`/api/documents/${realDocId}/download`)
      .expect(403);
    expect(viewDownloadRes.body.code).toBe('DOWNLOAD_FORBIDDEN');

    // Unauthenticated request STILL returns 401
    await request(app).delete(`/api/documents/${realDocId}`).expect(401);
  });

  it('29. Document view and download responses emit strict sandbox security headers and injection-safe Content-Disposition filenames', async () => {
    const unicodeFilename = 'résumé—2026; "Q4".txt';
    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Download header hardening content', 'utf8'), {
        filename: unicodeFilename,
        contentType: 'text/plain',
      })
      .expect(201);

    const docId = uploadRes.body.document.id;

    const viewRes = await alice.agent.get(`/api/documents/${docId}/view`).expect(200);
    expect(viewRes.headers['x-content-type-options']).toBe('nosniff');
    expect(viewRes.headers['cache-control']).toContain('no-store');
    expect(viewRes.headers['cache-control']).toContain('private');
    expect(viewRes.headers['x-frame-options']).toBe('DENY');
    expect(viewRes.headers['content-security-policy']).toBe(
      "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    expect(viewRes.headers['content-disposition']).toMatch(/^inline; filename="[^"]+"; filename\*=UTF-8''/);

    const dlRes = await alice.agent.get(`/api/documents/${docId}/download`).expect(200);
    expect(dlRes.headers['x-content-type-options']).toBe('nosniff');
    expect(dlRes.headers['cache-control']).toContain('no-store');
    expect(dlRes.headers['cache-control']).toContain('private');
    expect(dlRes.headers['x-frame-options']).toBe('DENY');
    expect(dlRes.headers['content-security-policy']).toBe(
      "default-src 'none'; sandbox; frame-ancestors 'none'"
    );
    expect(dlRes.headers['content-disposition']).toMatch(
      /^attachment; filename="[^"]+"; filename\*=UTF-8''/
    );

    // Direct header injection sanitization verification (CRLF, quotes, semicolons, Unicode)
    const sanitized = buildContentDispositionHeader(
      'attachment',
      'evil\r\nX-Injected: yes; "quote" résumé.txt'
    );
    expect(sanitized).not.toMatch(/[\r\n]/);
    expect(sanitized.startsWith('attachment; filename="')).toBe(true);
    expect(sanitized).toContain("filename*=UTF-8''");
    expect(sanitized).not.toContain('filename="evil\r\n');
    // ASCII fallback between quotes must contain no quotes or semicolons
    const asciiMatch = sanitized.match(/filename="([^"]*)"/);
    expect(asciiMatch).not.toBeNull();
    expect(asciiMatch![1]).not.toMatch(/[";\\]/);
  });

  it('30. Express trust proxy requires explicit valid config, recognizes IPv6 loopback, and resists X-Forwarded-For spoofing', async () => {
    // Unset / empty TRUST_PROXY strictly defaults to false (never inferred from APP_URL)
    expect(parseTrustProxy(undefined)).toBe(false);
    expect(parseTrustProxy('')).toBe(false);
    expect(parseTrustProxy('false')).toBe(false);
    expect(parseTrustProxy('0')).toBe(false);

    // Explicit valid proxy configurations
    expect(parseTrustProxy('1')).toBe(1);
    expect(parseTrustProxy('2')).toBe(2);
    expect(parseTrustProxy('loopback')).toBe('loopback');
    expect(parseTrustProxy('127.0.0.1')).toBe('127.0.0.1');
    expect(parseTrustProxy('10.0.0.0/8, 192.168.1.1')).toBe('10.0.0.0/8, 192.168.1.1');
    expect(parseTrustProxy('[::1]')).toBe('::1');
    expect(parseTrustProxy('::1/128')).toBe('::1/128');

    // IPv6 loopback recognition including bracketed URL form
    expect(isLoopbackHost('http://[::1]:3000')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('https://vault.example.com')).toBe(false);

    // Invalid hop counts, boolean 'true', and malformed IP/CIDR configurations fail fast
    expect(() => parseTrustProxy('true')).toThrow(/prohibited/i);
    expect(() => parseTrustProxy('-1')).toThrow(/hop count/i);
    expect(() => parseTrustProxy('11')).toThrow(/hop count/i);
    expect(() => parseTrustProxy('999.999.999.999/32')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('10.0.0.1/33')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('::1/129')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('not-an-ip')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('...')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('10.0.0.1, ')).toThrow(/empty proxy entry/i);

    // Direct deployment (trustProxy: false): spoofed X-Forwarded-For MUST NOT bypass rate limit
    const directLimitedApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 2,
    });

    await request(directLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '198.51.100.1')
      .expect(200);
    await request(directLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '198.51.100.2')
      .expect(200);
    const blockedSpoofRes = await request(directLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '198.51.100.3')
      .expect(429);
    expect(blockedSpoofRes.body.code).toBe('RATE_LIMIT_EXCEEDED');

    // Reverse-proxy deployment (trustProxy: 1): distinct forwarded client IPs get independent buckets
    const proxiedLimitedApp = createApiApp({
      trustProxy: 1,
      enableRateLimitInTest: true,
      apiRateLimitMax: 2,
    });

    await request(proxiedLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '203.0.113.10')
      .expect(200);
    await request(proxiedLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '203.0.113.10')
      .expect(200);
    const clientABlocked = await request(proxiedLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '203.0.113.10')
      .expect(429);
    expect(clientABlocked.body.code).toBe('RATE_LIMIT_EXCEEDED');

    // Separate client behind same proxy is not blocked by Client A
    await request(proxiedLimitedApp)
      .get('/api/health')
      .set('X-Forwarded-For', '203.0.113.20')
      .expect(200);
  });

  // --- Phase 2A Targeted Security Hardening Tests ---

  it('31. Forwarded-proto/host spoofing, cross-scheme Origin, and malformed/cross-scheme Referer are blocked at HTTP level', async () => {
    const directApp = createApiApp({ trustProxy: false });
    const proxiedApp = createApiApp({ trustProxy: 1 });

    // 1) X-Forwarded-Proto spoofing when trustProxy: false MUST NOT alter session cookie flags
    const spoofProtoRes = await request(directApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const directCookie = String(spoofProtoRes.headers['set-cookie']);
    expect(directCookie).toContain('SameSite=Lax');
    expect(directCookie).not.toContain('SameSite=None');

    // 2) Trusted proxy with X-Forwarded-Proto: https sets Secure + SameSite=Lax on standalone deployments (F5)
    const proxiedHttpsRes = await request(proxiedApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const proxiedCookie = String(proxiedHttpsRes.headers['set-cookie']);
    expect(proxiedCookie).toContain('Secure');
    expect(proxiedCookie).toContain('SameSite=Lax');
    expect(proxiedCookie).not.toContain('SameSite=None');
    expect(proxiedCookie).not.toContain('Partitioned');

    // 3) Multi-value X-Forwarded-Proto uses rightmost proxy value (attacker prepended 'https', proxy appended 'http')
    const spoofMultiProtoRes = await request(proxiedApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https, http')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const multiProtoCookie = String(spoofMultiProtoRes.headers['set-cookie']);
    expect(multiProtoCookie).toContain('SameSite=Lax');
    expect(multiProtoCookie).not.toContain('Secure');

    // 4) Cross-scheme Origin rejection: HTTP Origin MUST be rejected for HTTPS host behind trusted proxy
    const crossSchemeRes = await request(proxiedApp)
      .post('/api/auth/login')
      .set('Host', 'vault.example.com')
      .set('X-Forwarded-Proto', 'https')
      .set('Origin', 'http://vault.example.com')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);
    expect(crossSchemeRes.body.code).toBe('INVALID_ORIGIN');

    // Matching HTTPS Origin for HTTPS host succeeds
    await request(proxiedApp)
      .post('/api/auth/login')
      .set('Host', 'vault.example.com')
      .set('X-Forwarded-Proto', 'https')
      .set('Origin', 'https://vault.example.com')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);

    // 5) Leftmost attacker-supplied X-Forwarded-Host cannot bypass Origin validation behind proxy
    await request(proxiedApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'evil.example, vault.example.com')
      .set('Origin', 'https://evil.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    // 6) Cross-scheme Referer, malformed Referer, and empty Referer are rejected
    await request(proxiedApp)
      .post('/api/auth/login')
      .set('Host', 'vault.example.com')
      .set('X-Forwarded-Proto', 'https')
      .set('Referer', 'http://vault.example.com/signin')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    await request(directApp)
      .post('/api/auth/login')
      .set('Referer', 'not-a-valid-url')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    await request(directApp)
      .post('/api/auth/login')
      .set('Referer', '')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);

    // Valid matching HTTPS Referer succeeds
    await request(proxiedApp)
      .post('/api/auth/login')
      .set('Host', 'vault.example.com')
      .set('X-Forwarded-Proto', 'https')
      .set('Referer', 'https://vault.example.com/signin')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
  });

  it('32. ZIP/OOXML parser rejects ZIP64, multi-disk, duplicate entries, overlapping offsets, >500 entries, and case-insensitive JAR manifests', async () => {
    const DOCX_MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    const validContentTypes =
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>';
    const validWordDoc = '<w:document><w:body><w:p><w:r><w:t>OK</w:t></w:r></w:p></w:body></w:document>';

    // 1) Multi-disk ZIP archive (diskNumber = 1 in EOCD)
    const multiDiskZip = Buffer.from(
      buildZipBuffer([
        { name: '[Content_Types].xml', content: validContentTypes },
        { name: 'word/document.xml', content: validWordDoc },
      ])
    );
    multiDiskZip.writeUInt16LE(1, multiDiskZip.length - 18); // EOCD diskNumber = 1
    const multiDiskRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', multiDiskZip, { filename: 'multidisk.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(multiDiskRes.body.code).toBe('INVALID_ARCHIVE_STRUCTURE');

    // 2) ZIP64 sentinel (totalEntries = 0xffff in EOCD)
    const zip64Sentinel = Buffer.from(
      buildZipBuffer([
        { name: '[Content_Types].xml', content: validContentTypes },
        { name: 'word/document.xml', content: validWordDoc },
      ])
    );
    zip64Sentinel.writeUInt16LE(0xffff, zip64Sentinel.length - 12); // EOCD totalEntries = 0xffff
    const zip64Res = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', zip64Sentinel, { filename: 'zip64.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(zip64Res.body.code).toBe('ARCHIVE_LIMIT_EXCEEDED');

    // 3) Case-insensitive duplicate ZIP entries ([Content_Types].xml + [content_types].xml)
    const dupEntriesZip = buildZipBuffer([
      { name: '[Content_Types].xml', content: validContentTypes },
      { name: '[content_types].xml', content: '<Types>duplicate</Types>' },
      { name: 'word/document.xml', content: validWordDoc },
    ]);
    const dupRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', dupEntriesZip, { filename: 'dup.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(dupRes.body.code).toBe('INVALID_ARCHIVE_STRUCTURE');

    // 4) Overlapping local-file data ranges (entry #2 has a valid LFH nested inside entry #1's stored payload)
    const entry2Name = Buffer.from('word/document.xml', 'utf8');
    const entry2Data = Buffer.from(validWordDoc, 'utf8');
    const embeddedLfh2 = Buffer.alloc(30 + entry2Name.length + entry2Data.length);
    embeddedLfh2.writeUInt32LE(0x04034b50, 0);
    embeddedLfh2.writeUInt16LE(20, 4);
    embeddedLfh2.writeUInt16LE(0, 6);
    embeddedLfh2.writeUInt16LE(0, 8);
    embeddedLfh2.writeUInt32LE(entry2Data.length, 18);
    embeddedLfh2.writeUInt32LE(entry2Data.length, 22);
    embeddedLfh2.writeUInt16LE(entry2Name.length, 26);
    embeddedLfh2.writeUInt16LE(0, 28);
    entry2Name.copy(embeddedLfh2, 30);
    entry2Data.copy(embeddedLfh2, 30 + entry2Name.length);

    const entry1Payload = Buffer.concat([Buffer.from(validContentTypes, 'utf8'), embeddedLfh2]);
    const overlapZip = Buffer.from(
      buildZipBuffer([
        { name: '[Content_Types].xml', content: entry1Payload },
        { name: 'word/document.xml', content: entry2Data },
      ])
    );
    const eocdOff = overlapZip.length - 22;
    const cdStart = overlapZip.readUInt32LE(eocdOff + 16);
    const firstNameLen = overlapZip.readUInt16LE(cdStart + 28);
    const secondCdOffset = cdStart + 46 + firstNameLen;
    // Point entry #2's localHeaderOffset directly at embeddedLfh2 inside entry #1's data range
    const embeddedLfh2Offset = 30 + firstNameLen + Buffer.byteLength(validContentTypes, 'utf8');
    overlapZip.writeUInt32LE(embeddedLfh2Offset, secondCdOffset + 42);
    const overlapRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', overlapZip, { filename: 'overlap.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(overlapRes.body.code).toBe('INVALID_ARCHIVE_STRUCTURE');
    expect(overlapRes.body.error).toMatch(/overlapping/i);

    // 5) Excessive ZIP entry count (> 500 entries)
    const manyEntries: Array<{ name: string; content: string }> = [
      { name: '[Content_Types].xml', content: validContentTypes },
      { name: 'word/document.xml', content: validWordDoc },
    ];
    for (let i = 0; i < 500; i++) {
      manyEntries.push({ name: `word/extra_${i}.xml`, content: '<x/>' });
    }
    const tooManyEntriesZip = buildZipBuffer(manyEntries);
    const entryCountRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', tooManyEntriesZip, { filename: 'many.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(entryCountRes.body.code).toBe('ARCHIVE_LIMIT_EXCEEDED');

    // 6) Case-insensitive JAR manifest detection (meta-inf/manifest.mf)
    const lowercaseJar = buildZipBuffer([
      { name: 'meta-inf/manifest.mf', content: 'Manifest-Version: 1.0\r\n' },
      { name: '[Content_Types].xml', content: validContentTypes },
      { name: 'word/document.xml', content: validWordDoc },
    ]);
    const jarRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', lowercaseJar, { filename: 'jar-lower.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(jarRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');
  });

  it('33. OOXML validation catches spoofed Central Directory uncompressedSize via bounded actual decompression and rejects invalid XML/XXE', async () => {
    const DOCX_MIME = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    const XLSX_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
    const validDocxContentTypes =
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>';
    const validXlsxContentTypes =
      '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/></Types>';

    // 1) Spoofed header ZIP bomb: real deflated payload inflates to 512 KB, but both LFH and CD lie and claim 64 bytes
    const realBigPayload = Buffer.from(
      `<w:document><w:body>${'A'.repeat(512 * 1024)}</w:body></w:document>`,
      'utf8'
    );
    const spoofedZip = Buffer.from(
      buildZipBuffer([
        { name: '[Content_Types].xml', content: validDocxContentTypes, compress: true },
        { name: 'word/document.xml', content: realBigPayload, compress: true },
      ])
    );
    // Patch uncompressedSize to 64 in both LFH and CD for entry #2 (word/document.xml)
    const eocdOff = spoofedZip.length - 22;
    const cdStart = spoofedZip.readUInt32LE(eocdOff + 16);
    const cd1NameLen = spoofedZip.readUInt16LE(cdStart + 28);
    const cd2Off = cdStart + 46 + cd1NameLen;
    const lfh2Off = spoofedZip.readUInt32LE(cd2Off + 42);
    spoofedZip.writeUInt32LE(64, cd2Off + 24);
    spoofedZip.writeUInt32LE(64, lfh2Off + 22);

    const spoofBombRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', spoofedZip, { filename: 'spoof-bomb.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(spoofBombRes.body.code).toBe('ARCHIVE_LIMIT_EXCEEDED');

    // 2) Malformed / unclosed XML in word/document.xml
    const malformedDocx = buildZipBuffer([
      { name: '[Content_Types].xml', content: validDocxContentTypes, compress: true },
      { name: 'word/document.xml', content: '<w:document><w:body>unclosed', compress: true },
    ]);
    const malformedRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', malformedDocx, { filename: 'bad-xml.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(malformedRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');

    // 3) Wrong XML root element in word/document.xml
    const wrongRootDocx = buildZipBuffer([
      { name: '[Content_Types].xml', content: validDocxContentTypes, compress: true },
      { name: 'word/document.xml', content: '<html lang="en"><body>not word</body></html>', compress: true },
    ]);
    const wrongRootRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', wrongRootDocx, { filename: 'wrong-root.docx', contentType: DOCX_MIME })
      .expect(400);
    expect(wrongRootRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');

    // 4) Prohibited XXE / DOCTYPE declaration inside xl/workbook.xml
    const xxeXlsx = buildZipBuffer([
      { name: '[Content_Types].xml', content: validXlsxContentTypes, compress: true },
      {
        name: 'xl/workbook.xml',
        content:
          '<?xml version="1.0"?><!DOCTYPE workbook [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><workbook>&xxe;</workbook>',
        compress: true,
      },
    ]);
    const xxeRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', xxeXlsx, { filename: 'xxe.xlsx', contentType: XLSX_MIME })
      .expect(400);
    expect(xxeRes.body.code).toBe('INVALID_OFFICE_DOCUMENT');
  });

  it('34. Multipart upload enforces explicit field count, field size, file count, and part count limits with safe errors', async () => {
    // Legitimate upload with description succeeds
    await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .field('description', 'Legitimate quarterly filing')
      .attach('file', Buffer.from('Valid body'), {
        filename: 'valid-multipart.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    // Oversized text field (> 8 KB) rejected safely with 413 FIELD_TOO_LARGE
    const bigFieldRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .field('description', 'X'.repeat(9 * 1024))
      .attach('file', Buffer.from('Valid body'), {
        filename: 'big-field.txt',
        contentType: 'text/plain',
      })
      .expect(413);
    expect(bigFieldRes.body.code).toBe('FIELD_TOO_LARGE');

    // Too many multipart form fields (> 5 fields) rejected safely with 400
    const manyFieldsReq = alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken);
    for (let i = 1; i <= 7; i++) {
      manyFieldsReq.field(`extra_${i}`, `val_${i}`);
    }
    const manyFieldsRes = await manyFieldsReq
      .attach('file', Buffer.from('Valid body'), {
        filename: 'many-fields.txt',
        contentType: 'text/plain',
      })
      .expect(400);
    expect(['TOO_MANY_FIELDS', 'TOO_MANY_PARTS']).toContain(manyFieldsRes.body.code);

    // Multiple files in one request rejected safely with 400
    const multiFileRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('File 1'), {
        filename: 'one.txt',
        contentType: 'text/plain',
      })
      .attach('file', Buffer.from('File 2'), {
        filename: 'two.txt',
        contentType: 'text/plain',
      })
      .expect(400);
    expect(['TOO_MANY_FILES', 'UNEXPECTED_FILE_FIELD']).toContain(multiFileRes.body.code);
  });

  it('35. Authentication rate limiter actively enforces 429 RATE_LIMIT_EXCEEDED on login, register, and change-password', async () => {
    // Separate app instance for login rate-limit check
    const loginLimitApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 100,
      authRateLimitMax: 2,
    });

    await request(loginLimitApp)
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'WrongPass1' })
      .expect(401);
    await request(loginLimitApp)
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'WrongPass2' })
      .expect(401);
    const login429 = await request(loginLimitApp)
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'WrongPass3' })
      .expect(429);
    expect(login429.body.code).toBe('RATE_LIMIT_EXCEEDED');

    // Separate app instance for register rate-limit check
    const registerLimitApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 100,
      authRateLimitMax: 2,
    });

    await request(registerLimitApp)
      .post('/api/auth/register')
      .send({ name: 'Rate User One', email: 'rl1@trustvault.local', password: 'ValidPassword123' })
      .expect(201);
    await request(registerLimitApp)
      .post('/api/auth/register')
      .send({ name: 'Rate User Two', email: 'rl2@trustvault.local', password: 'ValidPassword123' })
      .expect(201);
    const register429 = await request(registerLimitApp)
      .post('/api/auth/register')
      .send({ name: 'Rate User Three', email: 'rl3@trustvault.local', password: 'ValidPassword123' })
      .expect(429);
    expect(register429.body.code).toBe('RATE_LIMIT_EXCEEDED');

    // Separate app instance for authenticated change-password rate-limit check
    const changePwLimitApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 100,
      authRateLimitMax: 3,
    });
    const pwAgent = request.agent(changePwLimitApp);
    const pwReg = await pwAgent
      .post('/api/auth/register')
      .send({ name: 'PW Rate User', email: 'pw-rl@trustvault.local', password: 'OldPassword123' })
      .expect(201);
    const pwCsrf = pwReg.body.csrfToken;

    // 1st change-password (legitimate) succeeds and rotates session + CSRF token (uses slot 2 of 3)
    const firstChangeRes = await pwAgent
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', pwCsrf)
      .send({ currentPassword: 'OldPassword123', newPassword: 'NewPassword456' })
      .expect(200);
    const rotatedCsrf = firstChangeRes.body.csrfToken as string;
    expect(rotatedCsrf).toBeTruthy();
    expect(rotatedCsrf).not.toBe(pwCsrf);

    // 2nd change-password (wrong current password) with rotated CSRF hits 400 (uses slot 3 of 3)
    await pwAgent
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', rotatedCsrf)
      .send({ currentPassword: 'WrongPassword999', newPassword: 'AnotherPassword789' })
      .expect(400);

    // 3rd attempt exceeds authRateLimitMax -> 429 RATE_LIMIT_EXCEEDED
    const changePw429 = await pwAgent
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', rotatedCsrf)
      .send({ currentPassword: 'NewPassword456', newPassword: 'AnotherPassword789' })
      .expect(429);
    expect(changePw429.body.code).toBe('RATE_LIMIT_EXCEEDED');
  });

  it('36. API security headers apply consistently to lowercase, uppercase, and mixed-case API paths', async () => {
    const mixedCaseApp = createApiApp({ trustProxy: false });

    for (const apiPath of ['/api/health', '/API/health', '/Api/health', '/aPi/health']) {
      const res = await request(mixedCaseApp).get(apiPath).expect(200);
      expect(res.headers['x-frame-options']).toBe('DENY');
      expect(res.headers['content-security-policy']).toBe(API_CONTENT_SECURITY_POLICY);
    }

    // Bare /API (404 API fallback) also receives strict API framing headers
    const bareApiRes = await request(mixedCaseApp).get('/API').expect(404);
    expect(bareApiRes.headers['x-frame-options']).toBe('DENY');
    expect(bareApiRes.headers['content-security-policy']).toBe(API_CONTENT_SECURITY_POLICY);

    // Preview-framed SPA app still applies strict API headers on /API/* while preserving preview SPA framing on /
    const previewApp = express();
    previewApp.use(
      createSecurityHeaders({
        nodeEnv: 'development',
        frameAncestors: "'self' https://aistudio.google.com",
      })
    );
    previewApp.get('/', (_req, res) => res.type('html').send('<html><body>SPA</body></html>'));
    previewApp.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

    const spaRes = await request(previewApp).get('/').expect(200);
    expect(spaRes.headers['content-security-policy']).toContain(
      "frame-ancestors 'self' https://aistudio.google.com"
    );
    expect(spaRes.headers['x-frame-options']).toBeUndefined();

    for (const apiPath of ['/api/health', '/API/health', '/Api/health']) {
      const apiRes = await request(previewApp).get(apiPath).expect(200);
      expect(apiRes.headers['x-frame-options']).toBe('DENY');
      expect(apiRes.headers['content-security-policy']).toBe(API_CONTENT_SECURITY_POLICY);
    }
  });

  it('37. Forwarded headers are rejected from untrusted direct peers even when IP/CIDR trust proxy is active', async () => {
    // Configure trust proxy to a remote CIDR (198.51.100.0/24) that does NOT include Supertest's loopback peer
    const cidrProxyApp = createApiApp({ trustProxy: '198.51.100.0/24' });

    // 1) Untrusted loopback peer cannot spoof X-Forwarded-Host to bypass Origin validation
    const spoofHostRes = await request(cidrProxyApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Host', 'evil.example')
      .set('X-Forwarded-Proto', 'https')
      .set('Origin', 'https://evil.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);
    expect(spoofHostRes.body.code).toBe('INVALID_ORIGIN');

    // 2) Untrusted loopback peer cannot spoof X-Forwarded-Proto: https to trigger Secure/SameSite=None cookies
    const untrustedProtoLogin = await request(cidrProxyApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const untrustedCookies = ([] as string[]).concat(
      untrustedProtoLogin.headers['set-cookie'] ?? []
    );
    expect(untrustedCookies.some((c) => c.includes('SameSite=Lax'))).toBe(true);
    expect(untrustedCookies.some((c) => c.includes('Secure'))).toBe(false);

    // 3) Conversely, when trust proxy matches the connecting peer ('loopback'), legitimate proxy headers ARE honored
    //    and standalone HTTPS deployments default strictly to Secure; SameSite=Lax (no SameSite=None).
    const loopbackProxyApp = createApiApp({ trustProxy: 'loopback' });
    const trustedProxyLogin = await request(loopbackProxyApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'vault.trusted.example')
      .set('Origin', 'https://vault.trusted.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const trustedCookies = ([] as string[]).concat(trustedProxyLogin.headers['set-cookie'] ?? []);
    expect(
      trustedCookies.some(
        (c) => c.includes('Secure') && c.includes('SameSite=Lax') && !c.includes('SameSite=None')
      )
    ).toBe(true);

    // Even behind a trusted loopback proxy, cross-scheme HTTP Origin against HTTPS X-Forwarded-Proto is rejected
    await request(loopbackProxyApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'vault.trusted.example')
      .set('Origin', 'http://vault.trusted.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(403);
  });

  it('38. Strict configuration validation rejects /0 catch-all CIDRs and non-strict BCRYPT_ROUNDS values', () => {
    // TRUST_PROXY rejects catch-all /0 CIDRs while preserving legitimate specific CIDRs and subnets
    expect(() => parseTrustProxy('0.0.0.0/0')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('::/0')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('10.0.0.0/0')).toThrow(/Invalid TRUST_PROXY/i);
    expect(() => parseTrustProxy('fe80::/0')).toThrow(/Invalid TRUST_PROXY/i);

    expect(parseTrustProxy('10.0.0.0/8')).toBe('10.0.0.0/8');
    expect(parseTrustProxy('192.168.1.10/32')).toBe('192.168.1.10/32');
    expect(parseTrustProxy('fd00::/8')).toBe('fd00::/8');
    expect(parseTrustProxy('loopback')).toBe('loopback');

    // BCRYPT_ROUNDS strict numeric validation
    expect(parseBcryptRounds(undefined, { isTest: false })).toBe(12);
    expect(parseBcryptRounds(undefined, { isTest: true })).toBe(4);
    expect(parseBcryptRounds('10', { isTest: false })).toBe(10);
    expect(parseBcryptRounds('12', { isTest: false })).toBe(12);
    expect(parseBcryptRounds('16', { isTest: false })).toBe(16);
    expect(parseBcryptRounds('12', { isTest: true })).toBe(4);

    for (const invalidRounds of ['', '   ', '12abc', '12.5', '9', '17', '-12', 'abc', '0']) {
      expect(() => parseBcryptRounds(invalidRounds, { isTest: false })).toThrow(
        /Invalid BCRYPT_ROUNDS/i
      );
      expect(() => parseBcryptRounds(invalidRounds, { isTest: true })).toThrow(
        /Invalid BCRYPT_ROUNDS/i
      );
    }
  });

  it('39. Production HSTS is emitted strictly for verified production HTTPS requests and never for HTTP or development', async () => {
    // 1) Production + trusted proxy HTTPS -> emits HSTS
    const prodTrustedProxyApp = express();
    prodTrustedProxyApp.set('trust proxy', 'loopback');
    prodTrustedProxyApp.use(createSecurityHeaders({ nodeEnv: 'production', frameAncestors: "'self'" }));
    prodTrustedProxyApp.get('/', (_req, res) => res.type('html').send('<html>OK</html>'));
    prodTrustedProxyApp.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

    const prodHttpsSpa = await request(prodTrustedProxyApp)
      .get('/')
      .set('X-Forwarded-Proto', 'https')
      .expect(200);
    expect(prodHttpsSpa.headers['strict-transport-security']).toBe(
      'max-age=31536000; includeSubDomains'
    );

    const prodHttpsApi = await request(prodTrustedProxyApp)
      .get('/api/health')
      .set('X-Forwarded-Proto', 'https')
      .expect(200);
    expect(prodHttpsApi.headers['strict-transport-security']).toBe(
      'max-age=31536000; includeSubDomains'
    );

    // 2) Production HTTP (both direct and X-Forwarded-Proto: http) -> NO HSTS
    const prodHttpDirect = await request(prodTrustedProxyApp).get('/').expect(200);
    expect(prodHttpDirect.headers['strict-transport-security']).toBeUndefined();

    const prodHttpForwarded = await request(prodTrustedProxyApp)
      .get('/')
      .set('X-Forwarded-Proto', 'http')
      .expect(200);
    expect(prodHttpForwarded.headers['strict-transport-security']).toBeUndefined();

    // 3) Production with untrusted peer (CIDR mismatch) sending spoofed X-Forwarded-Proto: https -> NO HSTS
    const prodUntrustedProxyApp = express();
    prodUntrustedProxyApp.set('trust proxy', '198.51.100.0/24');
    prodUntrustedProxyApp.use(
      createSecurityHeaders({ nodeEnv: 'production', frameAncestors: "'self'" })
    );
    prodUntrustedProxyApp.get('/', (_req, res) => res.type('html').send('<html>OK</html>'));

    const spoofedHttpsRes = await request(prodUntrustedProxyApp)
      .get('/')
      .set('X-Forwarded-Proto', 'https')
      .expect(200);
    expect(spoofedHttpsRes.headers['strict-transport-security']).toBeUndefined();

    // 4) Development mode -> NO HSTS even on trusted proxy HTTPS
    const devTrustedProxyApp = express();
    devTrustedProxyApp.set('trust proxy', 'loopback');
    devTrustedProxyApp.use(createSecurityHeaders({ nodeEnv: 'development', frameAncestors: "'self'" }));
    devTrustedProxyApp.get('/', (_req, res) => res.type('html').send('<html>OK</html>'));

    const devHttpsRes = await request(devTrustedProxyApp)
      .get('/')
      .set('X-Forwarded-Proto', 'https')
      .expect(200);
    expect(devHttpsRes.headers['strict-transport-security']).toBeUndefined();

    // 5) Direct encrypted TLS socket (socket.encrypted = true) in production -> emits HSTS even when trust proxy is false
    const directTlsHeaders: Record<string, string> = {};
    const prodMiddleware = createSecurityHeaders({ nodeEnv: 'production', frameAncestors: "'self'" });
    let nextCalled = false;
    prodMiddleware(
      {
        path: '/',
        socket: { encrypted: true },
        app: { get: () => false },
        get: () => undefined,
      } as unknown as express.Request,
      {
        setHeader: (name: string, value: string) => {
          directTlsHeaders[name.toLowerCase()] = value;
        },
      } as unknown as express.Response,
      () => {
        nextCalled = true;
      }
    );
    expect(nextCalled).toBe(true);
    expect(directTlsHeaders['strict-transport-security']).toBe(
      'max-age=31536000; includeSubDomains'
    );

    // Final audit chain verification across the entire test suite
    const finalChain = await verifyAuditChain();
    expect(finalChain.valid).toBe(true);
  });

  // --- Phase 3A Mandatory Security Remediation Regression Tests (F1 - F4) ---

  it('40. [F1] DOCUMENT_VIEW, DOCUMENT_DOWNLOAD, and UNAUTHORIZED_ACCESS can never be suppressed by Idempotency-Key while mutation idempotency remains intact', async () => {
    const uploadKey = 'f1-upload-idem-key';
    const upload1 = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', uploadKey)
      .attach('file', Buffer.from('Phase 3A F1 audit completeness payload'), {
        filename: 'f1-audit-target.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    // Retrying legitimate upload mutation with identical Idempotency-Key replays without duplicating doc or audit
    const upload2 = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', uploadKey)
      .attach('file', Buffer.from('Phase 3A F1 audit completeness payload'), {
        filename: 'f1-audit-target.txt',
        contentType: 'text/plain',
      })
      .expect(201);

    expect(upload2.body.document.id).toBe(upload1.body.document.id);
    const docId = upload1.body.document.id;
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, eventType: 'DOCUMENT_UPLOAD' },
      })
    ).toBe(1);

    // Share with Bob (DOWNLOAD) using Idempotency-Key and verify retry does not duplicate
    const shareKey = 'f1-share-idem-key';
    const share1 = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', shareKey)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);
    const share2 = await alice.agent
      .post(`/api/documents/${docId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', shareKey)
      .send({ recipientEmail: bob.user.email, permission: 'DOWNLOAD' })
      .expect(201);
    expect(share2.body.permission.id).toBe(share1.body.permission.id);
    const permissionId = share1.body.permission.id;
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, eventType: 'DOCUMENT_SHARE' },
      })
    ).toBe(1);

    // Repeated DOCUMENT_VIEW with identical Idempotency-Key MUST create 3 distinct audit rows
    const staticViewKey = 'f1-suppress-view-attempt';
    for (let i = 0; i < 3; i++) {
      const viewRes = await bob.agent
        .get(`/api/documents/${docId}/view`)
        .set('Idempotency-Key', staticViewKey)
        .expect(200);
      expect(viewRes.text).toContain('Phase 3A F1 audit completeness payload');
    }
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, actorId: bob.user.id, eventType: 'DOCUMENT_VIEW' },
      })
    ).toBe(3);

    // Repeated DOCUMENT_DOWNLOAD with identical Idempotency-Key MUST create 3 distinct audit rows
    const staticDownloadKey = 'f1-suppress-download-attempt';
    for (let i = 0; i < 3; i++) {
      const dlRes = await bob.agent
        .get(`/api/documents/${docId}/download`)
        .set('Idempotency-Key', staticDownloadKey)
        .expect(200);
      expect(dlRes.text).toContain('Phase 3A F1 audit completeness payload');
    }
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, actorId: bob.user.id, eventType: 'DOCUMENT_DOWNLOAD' },
      })
    ).toBe(3);

    // Repeated UNAUTHORIZED_ACCESS attempts with identical Idempotency-Key MUST all be logged
    const staticUnauthKey = 'f1-suppress-unauth-attempt';
    for (let i = 0; i < 2; i++) {
      await charlie.agent
        .get(`/api/documents/${docId}/view`)
        .set('Idempotency-Key', staticUnauthKey)
        .expect(404);
      await charlie.agent
        .post(`/api/documents/${docId}/share`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', staticUnauthKey)
        .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
        .expect(404);
      await charlie.agent
        .patch(`/api/permissions/${permissionId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', staticUnauthKey)
        .send({ permission: 'VIEW' })
        .expect(404);
      await charlie.agent
        .delete(`/api/permissions/${permissionId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', staticUnauthKey)
        .expect(404);
      await charlie.agent
        .delete(`/api/documents/${docId}`)
        .set('X-CSRF-Token', charlie.csrfToken)
        .set('Idempotency-Key', staticUnauthKey)
        .expect(404);
    }

    const charlieUnauthCount = await prisma.auditLog.count({
      where: { documentId: docId, actorId: charlie.user.id, eventType: 'UNAUTHORIZED_ACCESS' },
    });
    expect(charlieUnauthCount).toBe(10);

    // Legitimate permission update, revoke, and document delete retries remain idempotent via IdempotencyRecord
    const updateKey = 'f1-update-perm-idem';
    await alice.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', updateKey)
      .send({ permission: 'VIEW' })
      .expect(200);
    await alice.agent
      .patch(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', updateKey)
      .send({ permission: 'VIEW' })
      .expect(200);
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, eventType: 'PERMISSION_UPDATE' },
      })
    ).toBe(1);

    const revokeKey = 'f1-revoke-perm-idem';
    await alice.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', revokeKey)
      .expect(200);
    await alice.agent
      .delete(`/api/permissions/${permissionId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', revokeKey)
      .expect(200);
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, eventType: 'ACCESS_REVOKE' },
      })
    ).toBe(1);

    const deleteKey = 'f1-delete-doc-idem';
    const del1 = await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', deleteKey)
      .expect(200);
    const del2 = await alice.agent
      .delete(`/api/documents/${docId}`)
      .set('X-CSRF-Token', alice.csrfToken)
      .set('Idempotency-Key', deleteKey)
      .expect(200);
    expect(del2.body).toEqual(del1.body);
    expect(
      await prisma.auditLog.count({
        where: { documentId: docId, eventType: 'DOCUMENT_DELETE' },
      })
    ).toBe(1);

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('41. [F2] Authenticated non-owner cannot distinguish existing vs nonexistent cross-tenant documents or permissions via HTTP responses or their own audit logs', async () => {
    const prober = await registerTestUser('Oracle Prober', 'f2-prober@trustvault.local', 'ProberPass123');
    const secretFilename = 'f2-confidential-roadmap.txt';

    const uploadRes = await alice.agent
      .post('/api/documents')
      .set('X-CSRF-Token', alice.csrfToken)
      .attach('file', Buffer.from('Cross-tenant oracle protection target'), {
        filename: secretFilename,
        contentType: 'text/plain',
      })
      .expect(201);
    const realDocId = uploadRes.body.document.id as string;
    const fakeDocId = '00000000-0000-4000-8000-00000000f201';

    const shareRes = await alice.agent
      .post(`/api/documents/${realDocId}/share`)
      .set('X-CSRF-Token', alice.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(201);
    const realPermId = shareRes.body.permission.id as string;
    const fakePermId = '00000000-0000-4000-8000-00000000f202';

    // Run identical pairs of mutation & read probes against existing vs nonexistent resources
    const docDeleteReal = await prober.agent
      .delete(`/api/documents/${realDocId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .expect(404);
    const docDeleteFake = await prober.agent
      .delete(`/api/documents/${fakeDocId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .expect(404);
    expect(docDeleteReal.body).toEqual(docDeleteFake.body);

    const docShareReal = await prober.agent
      .post(`/api/documents/${realDocId}/share`)
      .set('X-CSRF-Token', prober.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(404);
    const docShareFake = await prober.agent
      .post(`/api/documents/${fakeDocId}/share`)
      .set('X-CSRF-Token', prober.csrfToken)
      .send({ recipientEmail: bob.user.email, permission: 'VIEW' })
      .expect(404);
    expect(docShareReal.body).toEqual(docShareFake.body);

    const permPatchReal = await prober.agent
      .patch(`/api/permissions/${realPermId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);
    const permPatchFake = await prober.agent
      .patch(`/api/permissions/${fakePermId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .send({ permission: 'DOWNLOAD' })
      .expect(404);
    expect(permPatchReal.body).toEqual(permPatchFake.body);

    const permRevokeReal = await prober.agent
      .delete(`/api/permissions/${realPermId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .expect(404);
    const permRevokeFake = await prober.agent
      .delete(`/api/permissions/${fakePermId}`)
      .set('X-CSRF-Token', prober.csrfToken)
      .expect(404);
    expect(permRevokeReal.body).toEqual(permRevokeFake.body);

    // Inspect prober's own audit-log feed: existing and nonexistent probes MUST be indistinguishable
    const proberLogsRes = await prober.agent
      .get('/api/audit-logs?eventType=UNAUTHORIZED_ACCESS')
      .expect(200);
    expect(JSON.stringify(proberLogsRes.body)).not.toContain(secretFilename);
    expect(JSON.stringify(proberLogsRes.body)).not.toContain(bob.user.email);

    type AuditFeedEntry = {
      eventType: string;
      documentId: string | null;
      documentName: string | null;
      recipientId: string | null;
      recipient: unknown;
      metadata: Record<string, unknown>;
    };

    const proberLogs = proberLogsRes.body.logs as AuditFeedEntry[];
    expect(proberLogs).toHaveLength(8);

    const normalizeForOracleComparison = (entry: AuditFeedEntry) => ({
      eventType: entry.eventType,
      documentId: entry.documentId,
      documentName: entry.documentName,
      recipientId: entry.recipientId,
      recipient: entry.recipient,
      metadataKeys: Object.keys(entry.metadata).sort(),
      action: entry.metadata.action,
      reason: entry.metadata.reason,
      originalName: entry.metadata.originalName,
      permissionId: entry.metadata.permissionId,
    });

    const pairs: Array<[string, string, string]> = [
      ['DELETE_DOCUMENT', realDocId, fakeDocId],
      ['SHARE_DOCUMENT', realDocId, fakeDocId],
      ['UPDATE_PERMISSION', realPermId, fakePermId],
      ['REVOKE_PERMISSION', realPermId, fakePermId],
    ];

    for (const [action, realTarget, fakeTarget] of pairs) {
      const realEntry = proberLogs.find(
        (e) => e.metadata.action === action && e.metadata.requestedId === realTarget
      );
      const fakeEntry = proberLogs.find(
        (e) => e.metadata.action === action && e.metadata.requestedId === fakeTarget
      );
      expect(realEntry).toBeDefined();
      expect(fakeEntry).toBeDefined();
      expect(normalizeForOracleComparison(realEntry!)).toEqual(
        normalizeForOracleComparison(fakeEntry!)
      );
      expect(realEntry!.documentId).toBeNull();
      expect(realEntry!.documentName).toBeNull();
      expect(realEntry!.recipientId).toBeNull();
      expect(realEntry!.recipient).toBeNull();
      expect(realEntry!.metadata.reason).toBeUndefined();
      expect(realEntry!.metadata.originalName).toBeUndefined();
      expect(realEntry!.metadata.permissionId).toBeUndefined();
    }

    // Filtered audit query by documentId also reveals nothing to prober for either real or fake ID
    const proberFilteredReal = await prober.agent
      .get(`/api/audit-logs?documentId=${realDocId}`)
      .expect(200);
    const proberFilteredFake = await prober.agent
      .get(`/api/audit-logs?documentId=${fakeDocId}`)
      .expect(200);
    expect(proberFilteredReal.body.logs).toEqual([]);
    expect(proberFilteredFake.body.logs).toEqual([]);

    // Document owner (Alice) STILL retains full forensic visibility for probes against her real document & permission
    const aliceLogsRes = await alice.agent
      .get(`/api/audit-logs?documentId=${realDocId}&eventType=UNAUTHORIZED_ACCESS`)
      .expect(200);
    const aliceUnauth = (aliceLogsRes.body.logs as AuditFeedEntry[]).filter(
      (entry) => (entry as unknown as { actorId: string }).actorId === prober.user.id
    );
    expect(aliceUnauth).toHaveLength(4);
    for (const entry of aliceUnauth) {
      expect(entry.documentId).toBe(realDocId);
      expect(entry.documentName).toBe(secretFilename);
      expect(entry.metadata.originalName).toBe(secretFilename);
      expect(typeof entry.metadata.reason).toBe('string');
    }

    const chainResult = await verifyAuditChain();
    expect(chainResult.valid).toBe(true);
  });

  it('42. [F3] Startup environment validation rejects malformed numeric and cookie settings while preserving valid defaults and explicit configs', () => {
    // Valid defaults
    expect(parsePort(undefined, 3000, 'PORT')).toBe(3000);
    expect(parsePort(undefined, 4000, 'BACKEND_PORT')).toBe(4000);
    expect(parseSessionTtlHours(undefined)).toBe(24);
    expect(parseMaxFileSizeBytes(undefined)).toBe(10 * 1024 * 1024);
    expect(parseSessionCookieName(undefined)).toBe('tv_session');

    // Valid explicitly configured values (including boundary values)
    expect(parsePort('1', 3000, 'PORT')).toBe(1);
    expect(parsePort('8080', 3000, 'PORT')).toBe(8080);
    expect(parsePort('65535', 3000, 'PORT')).toBe(65535);
    expect(parsePort('4001', 4000, 'BACKEND_PORT')).toBe(4001);
    expect(parseSessionTtlHours('1')).toBe(1);
    expect(parseSessionTtlHours('168')).toBe(168);
    expect(parseSessionTtlHours('720')).toBe(720);
    expect(parseMaxFileSizeBytes('1024')).toBe(1024);
    expect(parseMaxFileSizeBytes('20971520')).toBe(20971520);
    expect(parseMaxFileSizeBytes('104857600')).toBe(104857600);
    expect(parseSessionCookieName('tv_session')).toBe('tv_session');
    expect(parseSessionCookieName('TrustVault.Session-v2_prod')).toBe('TrustVault.Session-v2_prod');
    expect(parseSessionCookieName('a'.repeat(64))).toBe('a'.repeat(64));

    // Invalid PORT and BACKEND_PORT
    const invalidPorts = [
      '',
      '   ',
      '0',
      '-1',
      '-3000',
      '65536',
      '999999',
      '3000.5',
      'NaN',
      'Infinity',
      '-Infinity',
      '3000abc',
      '1e3',
      '0x10',
    ];
    for (const badPort of invalidPorts) {
      expect(() => parsePort(badPort, 3000, 'PORT')).toThrow(/Invalid PORT configuration/i);
      expect(() => parsePort(badPort, 4000, 'BACKEND_PORT')).toThrow(
        /Invalid BACKEND_PORT configuration/i
      );
    }

    // Invalid SESSION_TTL_HOURS
    for (const badTtl of ['', ' ', '0', '-24', '721', '24.5', 'NaN', 'Infinity', '-Infinity', '24h']) {
      expect(() => parseSessionTtlHours(badTtl)).toThrow(/Invalid SESSION_TTL_HOURS configuration/i);
    }

    // Invalid MAX_FILE_SIZE_BYTES
    for (const badSize of [
      '',
      ' ',
      '0',
      '-1024',
      '512',
      '104857601',
      '10485760.5',
      'NaN',
      'Infinity',
      '-Infinity',
      '10MB',
    ]) {
      expect(() => parseMaxFileSizeBytes(badSize)).toThrow(
        /Invalid MAX_FILE_SIZE_BYTES configuration/i
      );
    }

    // Invalid SESSION_COOKIE_NAME
    for (const badCookie of [
      '',
      ' ',
      'tv session',
      ' tv_session',
      'tv_session ',
      'tv_session;HttpOnly',
      'tv=session',
      'tv_session\r\nSet-Cookie:evil=1',
      'cookie$name',
      'a'.repeat(65),
    ]) {
      expect(() => parseSessionCookieName(badCookie)).toThrow(
        /Invalid SESSION_COOKIE_NAME configuration/i
      );
    }
  });

  it('43. [F4] Password change bounds currentPassword, enforces bcrypt 72-byte new-password limit, and transactionally rotates active session & CSRF token', async () => {
    const email = 'f4-rotation@trustvault.local';
    const initialPassword = 'InitialPassword123';
    const nextPassword = 'RotatedPassword456';

    // Registration rejects passwords exceeding bcrypt's 72-UTF-8-byte boundary (both ASCII and multi-byte UTF-8)
    await request(app)
      .post('/api/auth/register')
      .send({
        name: 'Too Long ASCII',
        email: 'f4-long-ascii@trustvault.local',
        password: `${'A'.repeat(72)}1`,
      })
      .expect(400);

    await request(app)
      .post('/api/auth/register')
      .send({
        name: 'Too Long UTF8',
        email: 'f4-long-utf8@trustvault.local',
        password: `${'€'.repeat(24)}a1`, // 72 + 2 = 74 UTF-8 bytes
      })
      .expect(400);

    // Create user via Device A
    const deviceA = request.agent(app);
    const regRes = await deviceA
      .post('/api/auth/register')
      .send({ name: 'Rotation User', email, password: initialPassword })
      .expect(201);
    const oldCsrfA = regRes.body.csrfToken as string;
    const oldCookieHeaderA = (([] as string[]).concat(regRes.headers['set-cookie'] ?? [])[0] || '')
      .split(';')[0];
    expect(oldCookieHeaderA).toContain(`${env.sessionCookieName}=`);
    const oldRawTokenA = oldCookieHeaderA.split('=')[1];

    // Sign in from Device B (separate active session)
    const deviceB = request.agent(app);
    const loginB = await deviceB
      .post('/api/auth/login')
      .send({ email, password: initialPassword })
      .expect(200);
    const csrfB = loginB.body.csrfToken as string;
    await deviceB.get('/api/auth/me').expect(200);

    // Oversized currentPassword (> 128 chars) is rejected with 400 VALIDATION_ERROR without rotating session
    const oversizeCurrentRes = await deviceA
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', oldCsrfA)
      .send({
        currentPassword: 'X'.repeat(129),
        newPassword: nextPassword,
      })
      .expect(400);
    expect(oversizeCurrentRes.body.code).toBe('VALIDATION_ERROR');

    // New password exceeding 72 UTF-8 bytes is rejected with 400 VALIDATION_ERROR without rotating session
    const oversizeNewRes = await deviceA
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', oldCsrfA)
      .send({
        currentPassword: initialPassword,
        newPassword: `${'B'.repeat(72)}9`,
      })
      .expect(400);
    expect(oversizeNewRes.body.code).toBe('VALIDATION_ERROR');

    // Failed password change (wrong currentPassword) must NOT rotate or revoke sessions
    const wrongCurrentRes = await deviceA
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', oldCsrfA)
      .send({
        currentPassword: 'WrongCurrentPassword1',
        newPassword: nextPassword,
      })
      .expect(400);
    expect(wrongCurrentRes.body.code).toBe('INVALID_CURRENT_PASSWORD');
    expect(wrongCurrentRes.headers['set-cookie']).toBeUndefined();

    // Both Device A (with old cookie & CSRF) and Device B still work after failed attempt
    await request(app).get('/api/auth/me').set('Cookie', oldCookieHeaderA).expect(200);
    await deviceB.get('/api/auth/me').expect(200);
    await deviceA
      .patch('/api/auth/profile')
      .set('X-CSRF-Token', oldCsrfA)
      .send({ name: 'Rotation User Pre' })
      .expect(200);

    // Successful password change on Device A -> revokes ALL prior sessions and issues fresh session + CSRF
    const changeRes = await deviceA
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', oldCsrfA)
      .send({
        currentPassword: initialPassword,
        newPassword: nextPassword,
      })
      .expect(200);

    expect(changeRes.body.updated).toBe(true);
    const newCsrfA = changeRes.body.csrfToken as string;
    expect(typeof newCsrfA).toBe('string');
    expect(newCsrfA.length).toBeGreaterThanOrEqual(32);
    expect(newCsrfA).not.toBe(oldCsrfA);
    expect(changeRes.headers['cache-control']).toBe('no-store');

    const newSetCookies = ([] as string[]).concat(changeRes.headers['set-cookie'] ?? []);
    expect(newSetCookies.length).toBeGreaterThanOrEqual(1);
    expect(newSetCookies[0]).toContain('HttpOnly');
    const newCookieHeaderA = newSetCookies[0].split(';')[0];
    const newRawTokenA = newCookieHeaderA.split('=')[1];
    expect(newRawTokenA).toBeTruthy();
    expect(newRawTokenA).not.toBe(oldRawTokenA);

    // Raw replacement session token is NEVER stored in plaintext in the database
    const userSessions = await prisma.session.findMany({
      where: { userId: regRes.body.user.id },
    });
    expect(userSessions.filter((s) => s.revokedAt === null)).toHaveLength(1);
    expect(userSessions.filter((s) => s.revokedAt !== null)).toHaveLength(2);
    expect(userSessions.some((s) => s.tokenHash === newRawTokenA)).toBe(false);
    expect(userSessions.some((s) => s.tokenHash === oldRawTokenA)).toBe(false);

    // Previous Device A session cookie is revoked and rejected with 401
    await request(app).get('/api/auth/me').set('Cookie', oldCookieHeaderA).expect(401);

    // Previous Device B session is also revoked and rejected with 401
    await deviceB.get('/api/auth/me').expect(401);
    await deviceB
      .patch('/api/auth/profile')
      .set('X-CSRF-Token', csrfB)
      .send({ name: 'Should Fail' })
      .expect(401);

    // Previous CSRF token fails against the new rotated session with 403 INVALID_CSRF_TOKEN
    const staleCsrfRes = await request(app)
      .patch('/api/auth/profile')
      .set('Cookie', newCookieHeaderA)
      .set('X-CSRF-Token', oldCsrfA)
      .send({ name: 'Stale Csrf' })
      .expect(403);
    expect(staleCsrfRes.body.code).toBe('INVALID_CSRF_TOKEN');

    // New session cookie authenticates GET /api/auth/me and returns the matching rotated CSRF token
    const meRes = await request(app).get('/api/auth/me').set('Cookie', newCookieHeaderA).expect(200);
    expect(meRes.body.csrfToken).toBe(newCsrfA);

    // New session cookie + new CSRF token succeed on authenticated mutations
    const profileRes = await request(app)
      .patch('/api/auth/profile')
      .set('Cookie', newCookieHeaderA)
      .set('X-CSRF-Token', newCsrfA)
      .send({ name: 'Rotation User Verified' })
      .expect(200);
    expect(profileRes.body.user.name).toBe('Rotation User Verified');

    // Old password rejected, new password succeeds on fresh login
    await request(app)
      .post('/api/auth/login')
      .send({ email, password: initialPassword })
      .expect(401);
    await request(app)
      .post('/api/auth/login')
      .send({ email, password: nextPassword })
      .expect(200);

    // Audit chain integrity remains valid across the entire suite
    const finalChain = await verifyAuditChain();
    expect(finalChain.valid).toBe(true);
  });

  // --- Phase 3B Security Remediation Regression Tests (F5 - F10 + UI Sync) ---

  it('44. [F5] Cookie SameSite policy defaults standalone HTTPS to SameSite=Lax; Secure and emits SameSite=None; Partitioned only when cross-site embedding is explicitly permitted', async () => {
    expect(permitsCrossSiteEmbedding("'self'")).toBe(false);
    expect(permitsCrossSiteEmbedding("'none'")).toBe(false);
    expect(permitsCrossSiteEmbedding("'self' https://aistudio.google.com")).toBe(true);
    expect(permitsCrossSiteEmbedding("'self' https://embed.partner.example")).toBe(true);

    // 1) Standalone HTTPS production ('self') -> Secure; SameSite=Lax on login AND logout
    const standaloneHttpsApp = createApiApp({ trustProxy: 'loopback', frameAncestors: "'self'" });
    const standaloneLogin = await request(standaloneHttpsApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'vault.example')
      .set('Origin', 'https://vault.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const standaloneSetCookie = ([] as string[]).concat(standaloneLogin.headers['set-cookie'] ?? [])[0];
    expect(standaloneSetCookie).toContain('HttpOnly');
    expect(standaloneSetCookie).toContain('Secure');
    expect(standaloneSetCookie).toContain('SameSite=Lax');
    expect(standaloneSetCookie).not.toContain('SameSite=None');
    expect(standaloneSetCookie).not.toContain('Partitioned');

    const standaloneLogout = await request(standaloneHttpsApp)
      .post('/api/auth/logout')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'vault.example')
      .set('Origin', 'https://vault.example')
      .set('Cookie', standaloneSetCookie.split(';')[0])
      .set('X-CSRF-Token', standaloneLogin.body.csrfToken)
      .expect(200);
    const standaloneClearCookie = ([] as string[]).concat(standaloneLogout.headers['set-cookie'] ?? [])[0];
    expect(standaloneClearCookie).toContain('Max-Age=0');
    expect(standaloneClearCookie).toContain('Secure');
    expect(standaloneClearCookie).toContain('SameSite=Lax');
    expect(standaloneClearCookie).not.toContain('SameSite=None');

    // 2) AI Studio preview HTTPS ('self' https://aistudio.google.com) -> Secure; SameSite=None; Partitioned on login & logout
    const previewApp = createApiApp({
      trustProxy: 'loopback',
      frameAncestors: "'self' https://aistudio.google.com",
    });
    const previewLogin = await request(previewApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'ais-dev-demo.asia-east1.run.app')
      .set('Origin', 'https://ais-dev-demo.asia-east1.run.app')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const previewSetCookie = ([] as string[]).concat(previewLogin.headers['set-cookie'] ?? [])[0];
    expect(previewSetCookie).toContain('HttpOnly');
    expect(previewSetCookie).toContain('Secure');
    expect(previewSetCookie).toContain('SameSite=None');
    expect(previewSetCookie).toContain('Partitioned');

    const previewLogout = await request(previewApp)
      .post('/api/auth/logout')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'ais-dev-demo.asia-east1.run.app')
      .set('Origin', 'https://ais-dev-demo.asia-east1.run.app')
      .set('Cookie', previewSetCookie.split(';')[0])
      .set('X-CSRF-Token', previewLogin.body.csrfToken)
      .expect(200);
    const previewClearCookie = ([] as string[]).concat(previewLogout.headers['set-cookie'] ?? [])[0];
    expect(previewClearCookie).toContain('Max-Age=0');
    expect(previewClearCookie).toContain('Secure');
    expect(previewClearCookie).toContain('SameSite=None');
    expect(previewClearCookie).toContain('Partitioned');

    // 3) Explicit cross-site CSP_FRAME_ANCESTORS HTTPS -> Secure; SameSite=None; Partitioned
    const explicitEmbedApp = createApiApp({
      trustProxy: 'loopback',
      frameAncestors: "'self' https://portal.partner.example",
    });
    const embedLogin = await request(explicitEmbedApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .set('X-Forwarded-Host', 'vault.partner.example')
      .set('Origin', 'https://vault.partner.example')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const embedSetCookie = ([] as string[]).concat(embedLogin.headers['set-cookie'] ?? [])[0];
    expect(embedSetCookie).toContain('Secure');
    expect(embedSetCookie).toContain('SameSite=None');
    expect(embedSetCookie).toContain('Partitioned');

    // 4) HTTP development -> SameSite=Lax without Secure or Partitioned (even if cross-site frame-ancestors is set)
    const httpDevLogin = await request(previewApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'http')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const httpDevCookie = ([] as string[]).concat(httpDevLogin.headers['set-cookie'] ?? [])[0];
    expect(httpDevCookie).toContain('SameSite=Lax');
    expect(httpDevCookie).not.toContain('Secure');
    expect(httpDevCookie).not.toContain('SameSite=None');
    expect(httpDevCookie).not.toContain('Partitioned');
  });

  it('45. [F6] Dedicated upload & audit-verify rate limiters enforce strict caps and batched audit verification catches tampering across batch boundaries', async () => {
    // 1) Dedicated upload rate limiter (max 2) blocks 3rd upload without blocking normal GET /api/documents
    const uploadLimitApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 100,
      authRateLimitMax: 100,
      uploadRateLimitMax: 2,
      auditVerifyRateLimitMax: 100,
    });
    const uploaderAgent = request.agent(uploadLimitApp);
    const uploaderLogin = await uploaderAgent
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);
    const uploaderCsrf = uploaderLogin.body.csrfToken as string;

    for (let i = 1; i <= 2; i++) {
      await uploaderAgent
        .post('/api/documents')
        .set('X-CSRF-Token', uploaderCsrf)
        .attach('file', Buffer.from(`Rate limit upload ${i}`), {
          filename: `rl-upload-${i}.txt`,
          contentType: 'text/plain',
        })
        .expect(201);
    }

    const upload429 = await uploaderAgent
      .post('/api/documents')
      .set('X-CSRF-Token', uploaderCsrf)
      .attach('file', Buffer.from('Rate limit upload 3'), {
        filename: 'rl-upload-3.txt',
        contentType: 'text/plain',
      })
      .expect(429);
    expect(upload429.body.code).toBe('RATE_LIMIT_EXCEEDED');

    // Legitimate non-upload API calls remain unaffected
    await uploaderAgent.get('/api/documents').expect(200);

    // 2) Dedicated audit-verify rate limiter (max 2) blocks 3rd /verify without blocking GET /api/audit-logs
    const verifyLimitApp = createApiApp({
      trustProxy: false,
      enableRateLimitInTest: true,
      apiRateLimitMax: 100,
      authRateLimitMax: 100,
      uploadRateLimitMax: 100,
      auditVerifyRateLimitMax: 2,
    });
    const verifyAgent = request.agent(verifyLimitApp);
    await verifyAgent
      .post('/api/auth/login')
      .send({ email: alice.user.email, password: 'SecurePass123' })
      .expect(200);

    await verifyAgent.get('/api/audit-logs/verify').expect(200);
    await verifyAgent.get('/api/audit-logs/verify').expect(200);
    const verify429 = await verifyAgent.get('/api/audit-logs/verify').expect(429);
    expect(verify429.body.code).toBe('RATE_LIMIT_EXCEEDED');
    await verifyAgent.get('/api/audit-logs').expect(200);

    // 3) Batched audit-chain verification matches full verification across small batch boundaries
    const fullCheck = await verifyAuditChain();
    const batch2Check = await verifyAuditChain({ batchSize: 2 });
    const batch3Check = await verifyAuditChain({ batchSize: 3 });
    expect(fullCheck.valid).toBe(true);
    expect(batch2Check.valid).toBe(true);
    expect(batch3Check.valid).toBe(true);
    expect(batch2Check.totalEvents).toBe(fullCheck.totalEvents);
    expect(batch2Check.latestHash).toBe(fullCheck.latestHash);
    expect(batch3Check.totalEvents).toBe(fullCheck.totalEvents);
    expect(batch3Check.latestHash).toBe(fullCheck.latestHash);

    // 4) Detect tampering, broken previousHash, and sequence gap across batch boundaries (batchSize = 2)
    const seq4 = await prisma.auditLog.findFirst({ where: { sequence: 4 } });
    const seq5 = await prisma.auditLog.findFirst({ where: { sequence: 5 } });
    expect(seq4).not.toBeNull();
    expect(seq5).not.toBeNull();

    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "AuditLog_prevent_update";`);
    try {
      // 4a) Broken previousHash at sequence 5 (start of batch 3 when batchSize=2)
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET previousHash = '0000000000000000000000000000000000000000000000000000000000000000' WHERE id = ?`,
        seq5!.id
      );
      const brokenLinkResult = await verifyAuditChain({ batchSize: 2 });
      expect(brokenLinkResult.valid).toBe(false);
      expect(brokenLinkResult.firstInvalidSequence).toBe(5);
      expect(brokenLinkResult.reason).toContain('Broken hash link');

      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET previousHash = ? WHERE id = ?`,
        seq5!.previousHash,
        seq5!.id
      );

      // 4b) Tampered payload at sequence 4 (end of batch 2 when batchSize=2)
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = '{"tamperedBatch":true}' WHERE id = ?`,
        seq4!.id
      );
      const tamperedPayloadResult = await verifyAuditChain({ batchSize: 2 });
      expect(tamperedPayloadResult.valid).toBe(false);
      expect(tamperedPayloadResult.firstInvalidSequence).toBe(4);
      expect(tamperedPayloadResult.reason).toContain('Tampered payload');

      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = ? WHERE id = ?`,
        seq4!.metadata,
        seq4!.id
      );

      // 4c) Sequence gap across batch boundary (shift last row sequence forward by 100)
      const lastRow = await prisma.auditLog.findFirst({ orderBy: { sequence: 'desc' } });
      expect(lastRow).not.toBeNull();
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET sequence = ? WHERE id = ?`,
        lastRow!.sequence + 100,
        lastRow!.id
      );
      const seqGapResult = await verifyAuditChain({ batchSize: 2 });
      expect(seqGapResult.valid).toBe(false);
      expect(seqGapResult.firstInvalidSequence).toBe(lastRow!.sequence + 100);
      expect(seqGapResult.reason).toContain('Sequence gap');

      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET sequence = ? WHERE id = ?`,
        lastRow!.sequence,
        lastRow!.id
      );
    } finally {
      for (const triggerSql of AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS) {
        await prisma.$executeRawUnsafe(triggerSql);
      }
    }

    const restoredBatchCheck = await verifyAuditChain({ batchSize: 2 });
    expect(restoredBatchCheck.valid).toBe(true);
  });

  it('46. [F7] Concurrent duplicate registrations handle Prisma P2002 safely with sanitized 409 responses instead of 500', async () => {
    const raceEmail = 'f7-concurrent-race@trustvault.local';

    const results = await Promise.all(
      Array.from({ length: 4 }, (_, idx) =>
        request(app)
          .post('/api/auth/register')
          .send({
            name: `Race User ${idx + 1}`,
            email: raceEmail,
            password: 'ConcurrentPass123',
          })
      )
    );

    const statuses = results.map((r) => r.status).sort((a, b) => a - b);
    expect(statuses).toEqual([201, 409, 409, 409]);

    for (const conflictRes of results.filter((r) => r.status === 409)) {
      expect(conflictRes.body.code).toBe('REGISTRATION_UNAVAILABLE');
      expect(conflictRes.body.error).toContain('Unable to complete registration');
      expect(JSON.stringify(conflictRes.body)).not.toContain('P2002');
      expect(JSON.stringify(conflictRes.body)).not.toContain('Unique constraint');
    }

    // Sequential duplicate registration returns the exact same sanitized 409 payload
    const sequentialDup = await request(app)
      .post('/api/auth/register')
      .send({
        name: 'Race User Sequential',
        email: raceEmail,
        password: 'ConcurrentPass123',
      })
      .expect(409);
    expect(sequentialDup.body.code).toBe('REGISTRATION_UNAVAILABLE');

    // Exactly 1 user row exists and can log in cleanly
    const count = await prisma.user.count({ where: { email: raceEmail } });
    expect(count).toBe(1);
    await request(app)
      .post('/api/auth/login')
      .send({ email: raceEmail, password: 'ConcurrentPass123' })
      .expect(200);
  });

  it('47. [F8] GET /api/audit-logs/verify returns meaningful status without exposing global counts, latest hashes, or cross-tenant failure IDs', async () => {
    await request(app).get('/api/audit-logs/verify').expect(401);

    const verifiedRes = await charlie.agent.get('/api/audit-logs/verify').expect(200);
    expect(Object.keys(verifiedRes.body.verification).sort()).toEqual([
      'checkedAt',
      'message',
      'status',
      'valid',
    ]);
    expect(verifiedRes.body.verification.valid).toBe(true);
    expect(verifiedRes.body.verification.status).toBe('VERIFIED');
    expect(verifiedRes.body.verification.totalEvents).toBeUndefined();
    expect(verifiedRes.body.verification.latestHash).toBeUndefined();
    expect(verifiedRes.body.verification.firstInvalidSequence).toBeUndefined();
    expect(verifiedRes.body.verification.firstInvalidId).toBeUndefined();
    expect(verifiedRes.body.verification.reason).toBeUndefined();

    // Even when tampering is detected, cross-tenant IDs, sequence numbers, counts, and hashes are redacted
    const entryToTamper = await prisma.auditLog.findFirst({ where: { sequence: 1 } });
    expect(entryToTamper).not.toBeNull();

    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS "AuditLog_prevent_update";`);
    try {
      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = '{"f8Tamper":true}' WHERE id = ?`,
        entryToTamper!.id
      );

      const tamperedRes = await charlie.agent.get('/api/audit-logs/verify').expect(200);
      expect(Object.keys(tamperedRes.body.verification).sort()).toEqual([
        'checkedAt',
        'message',
        'status',
        'valid',
      ]);
      expect(tamperedRes.body.verification.valid).toBe(false);
      expect(tamperedRes.body.verification.status).toBe('TAMPERING_DETECTED');
      expect(JSON.stringify(tamperedRes.body)).not.toContain(entryToTamper!.id);
      expect(tamperedRes.body.verification.firstInvalidSequence).toBeUndefined();
      expect(tamperedRes.body.verification.firstInvalidId).toBeUndefined();
      expect(tamperedRes.body.verification.totalEvents).toBeUndefined();
      expect(tamperedRes.body.verification.latestHash).toBeUndefined();

      await prisma.$executeRawUnsafe(
        `UPDATE AuditLog SET metadata = ? WHERE id = ?`,
        entryToTamper!.metadata,
        entryToTamper!.id
      );
    } finally {
      for (const triggerSql of AUDIT_IMMUTABILITY_TRIGGER_STATEMENTS) {
        await prisma.$executeRawUnsafe(triggerSql);
      }
    }

    const restored = await verifyAuditChain();
    expect(restored.valid).toBe(true);
  });

  it('48. [F9] Filesystem hardening enforces 0700 on storage directory and 0600 on stored files and SQLite DB/WAL/journal files without touching unrelated files', () => {
    if (process.platform === 'win32') {
      return;
    }

    const permRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'trustvault-f9-'));
    try {
      const storageDir = path.join(permRoot, 'storage');
      fs.mkdirSync(storageDir, { mode: 0o755 });
      fs.chmodSync(storageDir, 0o755);

      const storedDocPath = path.join(
        storageDir,
        '11111111-2222-4333-8444-555555555555.pdf'
      );
      const unrelatedFilePath = path.join(storageDir, 'unrelated-note.txt');
      fs.writeFileSync(storedDocPath, 'stored document', { mode: 0o644 });
      fs.chmodSync(storedDocPath, 0o644);
      fs.writeFileSync(unrelatedFilePath, 'unrelated', { mode: 0o644 });
      fs.chmodSync(unrelatedFilePath, 0o644);

      const dbFile = path.join(permRoot, 'vault.db');
      const walFile = `${dbFile}-wal`;
      const journalFile = `${dbFile}-journal`;
      for (const f of [dbFile, walFile, journalFile]) {
        fs.writeFileSync(f, 'sqlite-bytes', { mode: 0o644 });
        fs.chmodSync(f, 0o644);
      }

      hardenStoragePermissions(storageDir);
      hardenDatabaseFilePermissions(`file:${dbFile}`);

      expect(fs.statSync(storageDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(storedDocPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(unrelatedFilePath).mode & 0o777).toBe(0o644);
      expect(fs.statSync(dbFile).mode & 0o777).toBe(0o600);
      expect(fs.statSync(walFile).mode & 0o777).toBe(0o600);
      expect(fs.statSync(journalFile).mode & 0o777).toBe(0o600);
    } finally {
      fs.rmSync(permRoot, { recursive: true, force: true });
    }
  });

  it('49. [F10 + UI Sync] Package dependencies remain hygienic and password change returns synchronized sessionExpiresAt matching /api/auth/me', async () => {
    const pkgJson = JSON.parse(
      fs.readFileSync(path.resolve(process.cwd(), 'package.json'), 'utf8')
    ) as {
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
    };

    // Unused packages removed
    expect(pkgJson.dependencies['@designcodeio/threeui']).toBeUndefined();
    expect(pkgJson.dependencies['@google/genai']).toBeUndefined();
    expect(pkgJson.devDependencies['@designcodeio/threeui']).toBeUndefined();
    expect(pkgJson.devDependencies['@google/genai']).toBeUndefined();

    // Dev/test/CLI/type packages live in devDependencies, not runtime dependencies
    for (const devPkg of ['prisma', 'vitest', 'supertest', 'vite', '@types/three', '@types/bcryptjs']) {
      expect(pkgJson.dependencies[devPkg]).toBeUndefined();
      expect(pkgJson.devDependencies[devPkg]).toBeDefined();
    }

    // Prisma client and CLI stay version-aligned
    expect(pkgJson.dependencies['@prisma/client']).toBe(pkgJson.devDependencies['prisma']);

    // Password-change response returns exact rotated sessionExpiresAt matching GET /api/auth/me
    const syncUser = await registerTestUser(
      'Expiry Sync User',
      'f10-sync@trustvault.local',
      'SyncPass123'
    );
    const beforeMe = await syncUser.agent.get('/api/auth/me').expect(200);
    const beforeExpiresMs = new Date(beforeMe.body.sessionExpiresAt as string).getTime();

    await new Promise((resolve) => setTimeout(resolve, 25));

    const changeRes = await syncUser.agent
      .post('/api/auth/change-password')
      .set('X-CSRF-Token', syncUser.csrfToken)
      .send({ currentPassword: 'SyncPass123', newPassword: 'SyncPass456' })
      .expect(200);

    expect(typeof changeRes.body.sessionExpiresAt).toBe('string');
    const rotatedExpiresMs = new Date(changeRes.body.sessionExpiresAt as string).getTime();
    expect(Number.isFinite(rotatedExpiresMs)).toBe(true);
    expect(rotatedExpiresMs).toBeGreaterThanOrEqual(beforeExpiresMs);

    const afterMe = await syncUser.agent.get('/api/auth/me').expect(200);
    expect(afterMe.body.sessionExpiresAt).toBe(changeRes.body.sessionExpiresAt);
    expect(afterMe.body.csrfToken).toBe(changeRes.body.csrfToken);

    const finalChain = await verifyAuditChain();
    expect(finalChain.valid).toBe(true);
  });

  it('50. Verified AI Studio preview emits Secure; SameSite=None; Partitioned with TRUST_PROXY=false while standalone production and local HTTP remain unaffected', async () => {
    const previewApp = createApiApp({
      trustProxy: false,
      frameAncestors: "'self' https://aistudio.google.com",
    });
    previewApp.set('trustvault:previewContext', {
      nodeEnv: 'development',
      appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
      appUrl: 'https://ais-dev-demo-12345.asia-east1.run.app',
    });

    // 1) Registration & login behind plain local HTTP hop with TRUST_PROXY=false emit Secure; SameSite=None; Partitioned
    const regRes = await request(previewApp)
      .post('/api/auth/register')
      .send({
        name: 'Preview Cookie User',
        email: 'preview-cookie@trustvault.local',
        password: 'PreviewPass123',
      })
      .expect(201);

    const regCookie = String(regRes.headers['set-cookie']);
    expect(regCookie).toContain('HttpOnly');
    expect(regCookie).toContain('Path=/');
    expect(regCookie).toContain('Secure');
    expect(regCookie).toContain('SameSite=None');
    expect(regCookie).toContain('Partitioned');
    const initialTokenPair = regCookie.split(';')[0];

    // 2) Password change rotates session and emits identical Secure; SameSite=None; Partitioned attributes
    const rotateRes = await request(previewApp)
      .post('/api/auth/change-password')
      .set('Cookie', initialTokenPair)
      .set('X-CSRF-Token', regRes.body.csrfToken)
      .send({
        currentPassword: 'PreviewPass123',
        newPassword: 'PreviewPass456',
      })
      .expect(200);

    const rotatedCookie = String(rotateRes.headers['set-cookie']);
    expect(rotatedCookie).toContain('HttpOnly');
    expect(rotatedCookie).toContain('Path=/');
    expect(rotatedCookie).toContain('Secure');
    expect(rotatedCookie).toContain('SameSite=None');
    expect(rotatedCookie).toContain('Partitioned');
    const rotatedTokenPair = rotatedCookie.split(';')[0];
    expect(rotatedTokenPair).not.toBe(initialTokenPair);

    // 3) Old revoked cookie is rejected with 401 SESSION_EXPIRED AND clearSessionCookie uses identical attributes
    const oldSessionRes = await request(previewApp)
      .get('/api/auth/me')
      .set('Cookie', initialTokenPair)
      .expect(401);
    expect(oldSessionRes.body.code).toBe('SESSION_EXPIRED');
    const clearOnExpiredCookie = String(oldSessionRes.headers['set-cookie']);
    expect(clearOnExpiredCookie).toContain('Max-Age=0');
    expect(clearOnExpiredCookie).toContain('Secure');
    expect(clearOnExpiredCookie).toContain('SameSite=None');
    expect(clearOnExpiredCookie).toContain('Partitioned');

    // 4) New rotated cookie remains valid, and logout clears with identical attributes
    const validMeRes = await request(previewApp)
      .get('/api/auth/me')
      .set('Cookie', rotatedTokenPair)
      .expect(200);
    expect(validMeRes.body.csrfToken).toBe(rotateRes.body.csrfToken);

    const logoutRes = await request(previewApp)
      .post('/api/auth/logout')
      .set('Cookie', rotatedTokenPair)
      .set('X-CSRF-Token', rotateRes.body.csrfToken)
      .expect(200);
    const clearOnLogoutCookie = String(logoutRes.headers['set-cookie']);
    expect(clearOnLogoutCookie).toContain('Max-Age=0');
    expect(clearOnLogoutCookie).toContain('Secure');
    expect(clearOnLogoutCookie).toContain('SameSite=None');
    expect(clearOnLogoutCookie).toContain('Partitioned');

    // 5) Cross-site embedding permission is REQUIRED even inside AI Studio preview
    const restrictedPreviewApp = createApiApp({
      trustProxy: false,
      frameAncestors: "'self'",
    });
    restrictedPreviewApp.set('trustvault:previewContext', {
      nodeEnv: 'development',
      appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
      appUrl: 'https://ais-dev-demo-12345.asia-east1.run.app',
    });
    const restrictedLoginRes = await request(restrictedPreviewApp)
      .post('/api/auth/login')
      .send({ email: 'preview-cookie@trustvault.local', password: 'PreviewPass456' })
      .expect(200);
    const restrictedCookie = String(restrictedLoginRes.headers['set-cookie']);
    expect(restrictedCookie).toContain('SameSite=Lax');
    expect(restrictedCookie).not.toContain('SameSite=None');
    expect(restrictedCookie).not.toContain('Partitioned');

    // 6) Standalone production NEVER activates preview cookie behavior and NEVER trusts spoofed X-Forwarded-Proto
    const prodDirectApp = createApiApp({
      trustProxy: false,
      frameAncestors: "'self' https://aistudio.google.com",
    });
    prodDirectApp.set('trustvault:previewContext', {
      nodeEnv: 'production',
      appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
      appUrl: 'https://ais-dev-demo-12345.asia-east1.run.app',
    });
    const prodSpoofRes = await request(prodDirectApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: 'preview-cookie@trustvault.local', password: 'PreviewPass456' })
      .expect(200);
    const prodSpoofCookie = String(prodSpoofRes.headers['set-cookie']);
    expect(prodSpoofCookie).toContain('SameSite=Lax');
    expect(prodSpoofCookie).not.toContain('Secure');
    expect(prodSpoofCookie).not.toContain('SameSite=None');
    expect(prodSpoofCookie).not.toContain('Partitioned');

    const prodHttpsApp = createApiApp({
      trustProxy: 1,
      frameAncestors: "'self'",
    });
    prodHttpsApp.set('trustvault:previewContext', {
      nodeEnv: 'production',
      appletId: 'feda803e-3c35-4484-98a5-3e72b2092d17',
      appUrl: 'https://ais-dev-demo-12345.asia-east1.run.app',
    });
    const prodHttpsRes = await request(prodHttpsApp)
      .post('/api/auth/login')
      .set('X-Forwarded-Proto', 'https')
      .send({ email: 'preview-cookie@trustvault.local', password: 'PreviewPass456' })
      .expect(200);
    const prodHttpsCookie = String(prodHttpsRes.headers['set-cookie']);
    expect(prodHttpsCookie).toContain('Secure');
    expect(prodHttpsCookie).toContain('SameSite=Lax');
    expect(prodHttpsCookie).not.toContain('SameSite=None');
    expect(prodHttpsCookie).not.toContain('Partitioned');

    // 7) Local HTTP development remains SameSite=Lax without Secure/SameSite=None/Partitioned
    const localHttpApp = createApiApp({
      trustProxy: false,
      frameAncestors: "'self'",
    });
    localHttpApp.set('trustvault:previewContext', {
      nodeEnv: 'development',
      appletId: undefined,
      appUrl: 'http://localhost:3000',
    });
    const localLoginRes = await request(localHttpApp)
      .post('/api/auth/login')
      .send({ email: 'preview-cookie@trustvault.local', password: 'PreviewPass456' })
      .expect(200);
    const localCookie = String(localLoginRes.headers['set-cookie']);
    expect(localCookie).toContain('SameSite=Lax');
    expect(localCookie).not.toContain('Secure');
    expect(localCookie).not.toContain('SameSite=None');
    expect(localCookie).not.toContain('Partitioned');
  });

  it('51. Frontend auth verifies session via apiGetMe() before authenticating state and clears stale state only on 401 SESSION_EXPIRED/UNAUTHENTICATED', async () => {
    const {
      apiClient,
      getCsrfToken,
      isSessionInvalidationResponse,
      registerSessionExpiredHandler,
      setCsrfToken,
    } = await import('../../src/services/api.js');
    const { authenticateAndVerifySession } = await import('../../src/hooks/useAuth.js');

    // 1) Login/registration MUST NOT set user before apiGetMe() succeeds, and MUST clear state on failure
    const events: string[] = [];
    let currentUser: { id: string; email: string; name: string; createdAt: string; updatedAt: string } | null = null;
    let currentExpiry: string | null = '2099-01-01T00:00:00.000Z';
    setCsrfToken('temp-csrf-from-login');

    await expect(
      authenticateAndVerifySession(
        async () => {
          events.push('authenticate');
          setCsrfToken('csrf-before-verify');
        },
        async () => {
          events.push('verifySession');
          // User must still be null while apiGetMe() is running
          expect(currentUser).toBeNull();
          throw new Error('SESSION_EXPIRED');
        },
        {
          setUser: (u) => {
            currentUser = u;
            events.push(`setUser:${u ? u.email : 'null'}`);
          },
          setSessionExpiresAt: (exp) => {
            currentExpiry = exp;
          },
          clearCsrfToken: () => {
            setCsrfToken(null);
            events.push('clearCsrf');
          },
        }
      )
    ).rejects.toThrow('SESSION_EXPIRED');

    expect(currentUser).toBeNull();
    expect(currentExpiry).toBeNull();
    expect(getCsrfToken()).toBeNull();
    expect(events).toEqual(['authenticate', 'verifySession', 'setUser:null', 'clearCsrf']);

    // 2) Successful login/register sets user ONLY AFTER apiGetMe() resolves
    const successEvents: string[] = [];
    const sampleUser = {
      id: 'u-1',
      email: 'verified@trustvault.local',
      name: 'Verified User',
      createdAt: '2026-01-01T00:00:00.000Z',
      updatedAt: '2026-01-01T00:00:00.000Z',
    };
    await authenticateAndVerifySession(
      async () => {
        successEvents.push('authenticate');
      },
      async () => {
        successEvents.push('verifySession');
        expect(currentUser).toBeNull();
        return { user: sampleUser, sessionExpiresAt: '2026-12-09T00:00:00.000Z' };
      },
      {
        setUser: (u) => {
          currentUser = u;
          successEvents.push(`setUser:${u ? u.email : 'null'}`);
        },
        setSessionExpiresAt: (exp) => {
          currentExpiry = exp;
        },
        clearCsrfToken: () => {
          setCsrfToken(null);
        },
      }
    );

    expect(currentUser).toEqual(sampleUser);
    expect(currentExpiry).toBe('2026-12-09T00:00:00.000Z');
    expect(successEvents).toEqual([
      'authenticate',
      'verifySession',
      'setUser:verified@trustvault.local',
    ]);

    // 3) Response classification excludes login/register and non-session errors
    expect(isSessionInvalidationResponse(401, 'SESSION_EXPIRED', '/auth/dashboard')).toBe(true);
    expect(isSessionInvalidationResponse(401, 'UNAUTHENTICATED', '/documents')).toBe(true);
    expect(isSessionInvalidationResponse(401, 'INVALID_CREDENTIALS', '/auth/login')).toBe(false);
    expect(isSessionInvalidationResponse(401, 'SESSION_EXPIRED', '/auth/login')).toBe(false);
    expect(isSessionInvalidationResponse(401, 'UNAUTHENTICATED', '/auth/register')).toBe(false);
    expect(isSessionInvalidationResponse(403, 'INVALID_CSRF_TOKEN', '/documents')).toBe(false);
    expect(isSessionInvalidationResponse(500, 'SESSION_EXPIRED', '/documents')).toBe(false);

    // 4) Real Axios response interceptor clears CSRF + invokes callback on 401 SESSION_EXPIRED & UNAUTHENTICATED,
    //    ignores login/register failures, preserves error rejection, and unregisters cleanly without leaks
    const triggered: Array<{ code: string; url?: string }> = [];
    const unregister = registerSessionExpiredHandler((info) => {
      triggered.push(info);
    });

    const originalAdapter = apiClient.defaults.adapter;
    try {
      const makeMockErrorAdapter =
        (status: number, data: { error: string; code: string }) =>
        async (config: import('axios').InternalAxiosRequestConfig) => {
          const { AxiosError } = await import('axios');
          throw new AxiosError(
            `Request failed with status code ${status}`,
            AxiosError.ERR_BAD_REQUEST,
            config,
            undefined,
            {
              status,
              statusText: status === 401 ? 'Unauthorized' : 'Forbidden',
              headers: {},
              config,
              data,
            }
          );
        };

      // 4a) Protected endpoint returning 401 SESSION_EXPIRED clears CSRF and triggers callback
      setCsrfToken('active-csrf-token-1');
      await expect(
        apiClient.get('/auth/dashboard', {
          adapter: makeMockErrorAdapter(401, {
            error: 'Session is invalid or has expired. Please sign in again.',
            code: 'SESSION_EXPIRED',
          }) as never,
        })
      ).rejects.toThrow();
      expect(getCsrfToken()).toBeNull();
      expect(triggered).toEqual([{ code: 'SESSION_EXPIRED', url: '/auth/dashboard' }]);

      // 4b) Protected endpoint returning 401 UNAUTHENTICATED clears CSRF and triggers callback
      setCsrfToken('active-csrf-token-2');
      await expect(
        apiClient.get('/documents', {
          adapter: makeMockErrorAdapter(401, {
            error: 'Authentication required.',
            code: 'UNAUTHENTICATED',
          }) as never,
        })
      ).rejects.toThrow();
      expect(getCsrfToken()).toBeNull();
      expect(triggered).toHaveLength(2);
      expect(triggered[1]).toEqual({ code: 'UNAUTHENTICATED', url: '/documents' });

      // 4c) Login & register failures MUST NOT trigger global session-expired callback
      setCsrfToken('preserve-during-login-fail');
      await expect(
        apiClient.post(
          '/auth/login',
          { email: 'a@b.com', password: 'wrong' },
          {
            adapter: makeMockErrorAdapter(401, {
              error: 'Invalid email or password.',
              code: 'INVALID_CREDENTIALS',
            }) as never,
          }
        )
      ).rejects.toThrow();
      await expect(
        apiClient.post(
          '/auth/register',
          { name: 'Test', email: 'a@b.com', password: 'wrong' },
          {
            adapter: makeMockErrorAdapter(401, {
              error: 'Authentication required.',
              code: 'UNAUTHENTICATED',
            }) as never,
          }
        )
      ).rejects.toThrow();
      expect(getCsrfToken()).toBe('preserve-during-login-fail');
      expect(triggered).toHaveLength(2);

      // 4d) Unregistering stops notifications cleanly (no memory leaks)
      unregister();
      await expect(
        apiClient.get('/audit-logs', {
          adapter: makeMockErrorAdapter(401, {
            error: 'Session is invalid or has expired. Please sign in again.',
            code: 'SESSION_EXPIRED',
          }) as never,
        })
      ).rejects.toThrow();
      expect(triggered).toHaveLength(2);
    } finally {
      apiClient.defaults.adapter = originalAdapter;
      unregister();
      setCsrfToken(null);
    }
  });
});
