import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/errors.js';
import {
  AuditEventType,
  appendAuditLog,
  appendAuditLogTx,
  buildScopedIdempotencyKey,
  withAuditWriteLock,
} from './audit.service.js';

export type PermissionLevel = 'VIEW' | 'DOWNLOAD';

function toPermissionDto(record: {
  id: string;
  documentId: string;
  permission: string;
  grantedAt: Date;
  updatedAt: Date;
  revokedAt: Date | null;
  document: {
    id: string;
    originalName: string;
    mimeType: string;
    extension: string;
    sizeBytes: number;
    createdAt: Date;
  };
  owner: { id: string; name: string; email: string };
  recipient: { id: string; name: string; email: string };
}) {
  return {
    id: record.id,
    documentId: record.documentId,
    permission: record.permission as PermissionLevel,
    status: record.revokedAt ? ('REVOKED' as const) : ('ACTIVE' as const),
    grantedAt: record.grantedAt.toISOString(),
    updatedAt: record.updatedAt.toISOString(),
    revokedAt: record.revokedAt ? record.revokedAt.toISOString() : null,
    document: {
      id: record.document.id,
      originalName: record.document.originalName,
      mimeType: record.document.mimeType,
      extension: record.document.extension,
      sizeBytes: record.document.sizeBytes,
      createdAt: record.document.createdAt.toISOString(),
    },
    owner: record.owner,
    recipient: record.recipient,
  };
}

export async function shareDocument(input: {
  documentId: string;
  ownerId: string;
  recipientEmail: string;
  permission: PermissionLevel;
  idempotencyKey?: string;
}) {
  const normalizedEmail = input.recipientEmail.trim().toLowerCase();
  const scopedKey = buildScopedIdempotencyKey(
    input.ownerId,
    `DOCUMENT_SHARE:${input.documentId}:${normalizedEmail}`,
    input.idempotencyKey
  );
  const unauthorizedScopedKey = buildScopedIdempotencyKey(
    input.ownerId,
    `UNAUTHORIZED_SHARE:${input.documentId}:${normalizedEmail}`,
    input.idempotencyKey
  );

  type ShareOutcome =
    | { kind: 'ok'; statusCode: number; body: { permission: ReturnType<typeof toPermissionDto> } }
    | { kind: 'error'; error: AppError };

  const outcome = await withAuditWriteLock(() =>
    prisma.$transaction<ShareOutcome>(async (tx) => {
      if (scopedKey) {
        const replay = await tx.idempotencyRecord.findUnique({
          where: { key: scopedKey },
        });
        if (replay) {
          return {
            kind: 'ok',
            statusCode: replay.statusCode,
            body: JSON.parse(replay.responseBody),
          };
        }
      }

      const document = await tx.document.findUnique({
        where: { id: input.documentId },
      });

      if (!document) {
        return {
          kind: 'error',
          error: new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.'),
        };
      }

      if (document.ownerId !== input.ownerId) {
        await appendAuditLogTx(tx, {
          actorId: input.ownerId,
          eventType: AuditEventType.UNAUTHORIZED_ACCESS,
          documentId: document.id,
          documentOwnerId: document.ownerId,
          idempotencyKey: unauthorizedScopedKey,
          metadata: {
            action: 'SHARE_DOCUMENT',
            originalName: document.originalName,
            reason: 'NON_OWNER_SHARE_BLOCKED',
          },
        });
        return {
          kind: 'error',
          error: new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.'),
        };
      }

      const recipient = await tx.user.findUnique({
        where: { email: normalizedEmail },
        select: { id: true, name: true, email: true },
      });

      if (!recipient) {
        return {
          kind: 'error',
          error: new AppError(
            404,
            'RECIPIENT_NOT_FOUND',
            'No registered TrustVault user was found with that email address.'
          ),
        };
      }

      if (recipient.id === input.ownerId) {
        return {
          kind: 'error',
          error: new AppError(
            400,
            'CANNOT_SHARE_WITH_SELF',
            'You already own this document and cannot share it with yourself.'
          ),
        };
      }

      const permissionRecord = await tx.documentPermission.upsert({
        where: {
          documentId_recipientId: {
            documentId: document.id,
            recipientId: recipient.id,
          },
        },
        create: {
          documentId: document.id,
          ownerId: input.ownerId,
          recipientId: recipient.id,
          permission: input.permission,
          revokedAt: null,
        },
        update: {
          permission: input.permission,
          revokedAt: null,
          grantedAt: new Date(),
        },
        include: {
          document: {
            select: {
              id: true,
              originalName: true,
              mimeType: true,
              extension: true,
              sizeBytes: true,
              createdAt: true,
            },
          },
          owner: { select: { id: true, name: true, email: true } },
          recipient: { select: { id: true, name: true, email: true } },
        },
      });

      await appendAuditLogTx(tx, {
        actorId: input.ownerId,
        eventType: AuditEventType.DOCUMENT_SHARE,
        documentId: document.id,
        documentOwnerId: document.ownerId,
        recipientId: recipient.id,
        idempotencyKey: scopedKey,
        metadata: {
          originalName: document.originalName,
          recipientEmail: recipient.email,
          permission: input.permission,
          permissionId: permissionRecord.id,
        },
      });

      const responseBody = {
        permission: toPermissionDto(permissionRecord),
      };

      if (scopedKey) {
        await tx.idempotencyRecord.create({
          data: {
            key: scopedKey,
            actorId: input.ownerId,
            operation: `DOCUMENT_SHARE:${input.documentId}:${normalizedEmail}`,
            statusCode: 201,
            responseBody: JSON.stringify(responseBody),
          },
        });
      }

      return { kind: 'ok', statusCode: 201, body: responseBody };
    })
  );

  if (outcome.kind === 'error') {
    throw outcome.error;
  }

  return { statusCode: outcome.statusCode, body: outcome.body };
}

export async function updatePermission(input: {
  permissionId: string;
  requesterId: string;
  permission: PermissionLevel;
  idempotencyKey?: string;
}) {
  const scopedKey = buildScopedIdempotencyKey(
    input.requesterId,
    `PERMISSION_UPDATE:${input.permissionId}`,
    input.idempotencyKey
  );
  const unauthorizedScopedKey = buildScopedIdempotencyKey(
    input.requesterId,
    `UNAUTHORIZED_PERMISSION_UPDATE:${input.permissionId}`,
    input.idempotencyKey
  );

  type UpdateOutcome =
    | { kind: 'ok'; statusCode: number; body: { permission: ReturnType<typeof toPermissionDto> } }
    | { kind: 'error'; error: AppError };

  const outcome = await withAuditWriteLock(() =>
    prisma.$transaction<UpdateOutcome>(async (tx) => {
      if (scopedKey) {
        const replay = await tx.idempotencyRecord.findUnique({
          where: { key: scopedKey },
        });
        if (replay) {
          return {
            kind: 'ok',
            statusCode: replay.statusCode,
            body: JSON.parse(replay.responseBody),
          };
        }
      }

      const existing = await tx.documentPermission.findUnique({
        where: { id: input.permissionId },
        include: {
          document: {
            select: {
              id: true,
              ownerId: true,
              originalName: true,
              mimeType: true,
              extension: true,
              sizeBytes: true,
              createdAt: true,
            },
          },
          owner: { select: { id: true, name: true, email: true } },
          recipient: { select: { id: true, name: true, email: true } },
        },
      });

      if (!existing) {
        return {
          kind: 'error',
          error: new AppError(
            404,
            'PERMISSION_NOT_FOUND',
            'Permission record not found or access denied.'
          ),
        };
      }

      if (
        existing.ownerId !== input.requesterId ||
        existing.document.ownerId !== input.requesterId
      ) {
        await appendAuditLogTx(tx, {
          actorId: input.requesterId,
          eventType: AuditEventType.UNAUTHORIZED_ACCESS,
          documentId: existing.documentId,
          documentOwnerId: existing.document.ownerId,
          recipientId: existing.recipientId,
          idempotencyKey: unauthorizedScopedKey,
          metadata: {
            action: 'UPDATE_PERMISSION',
            originalName: existing.document.originalName,
            permissionId: existing.id,
            reason: 'NON_OWNER_PERMISSION_MODIFY_BLOCKED',
          },
        });
        return {
          kind: 'error',
          error: new AppError(
            404,
            'PERMISSION_NOT_FOUND',
            'Permission record not found or access denied.'
          ),
        };
      }

      if (existing.revokedAt !== null) {
        return {
          kind: 'error',
          error: new AppError(
            400,
            'PERMISSION_REVOKED',
            'Cannot modify a revoked permission. Share the document again to restore access.'
          ),
        };
      }

      const previousPermission = existing.permission;
      const updated = await tx.documentPermission.update({
        where: { id: existing.id },
        data: { permission: input.permission },
        include: {
          document: {
            select: {
              id: true,
              originalName: true,
              mimeType: true,
              extension: true,
              sizeBytes: true,
              createdAt: true,
            },
          },
          owner: { select: { id: true, name: true, email: true } },
          recipient: { select: { id: true, name: true, email: true } },
        },
      });

      await appendAuditLogTx(tx, {
        actorId: input.requesterId,
        eventType: AuditEventType.PERMISSION_UPDATE,
        documentId: existing.documentId,
        documentOwnerId: existing.document.ownerId,
        recipientId: existing.recipientId,
        idempotencyKey: scopedKey,
        metadata: {
          originalName: existing.document.originalName,
          permissionId: existing.id,
          previousPermission,
          newPermission: input.permission,
        },
      });

      const responseBody = {
        permission: toPermissionDto(updated),
      };

      if (scopedKey) {
        await tx.idempotencyRecord.create({
          data: {
            key: scopedKey,
            actorId: input.requesterId,
            operation: `PERMISSION_UPDATE:${input.permissionId}`,
            statusCode: 200,
            responseBody: JSON.stringify(responseBody),
          },
        });
      }

      return { kind: 'ok', statusCode: 200, body: responseBody };
    })
  );

  if (outcome.kind === 'error') {
    throw outcome.error;
  }

  return { statusCode: outcome.statusCode, body: outcome.body };
}

export async function revokePermission(input: {
  permissionId: string;
  requesterId: string;
  idempotencyKey?: string;
}) {
  const scopedKey = buildScopedIdempotencyKey(
    input.requesterId,
    `ACCESS_REVOKE:${input.permissionId}`,
    input.idempotencyKey
  );
  const unauthorizedScopedKey = buildScopedIdempotencyKey(
    input.requesterId,
    `UNAUTHORIZED_ACCESS_REVOKE:${input.permissionId}`,
    input.idempotencyKey
  );

  type RevokeOutcome =
    | {
        kind: 'ok';
        statusCode: number;
        body: { revoked: boolean; permission: ReturnType<typeof toPermissionDto> };
      }
    | { kind: 'error'; error: AppError };

  const outcome = await withAuditWriteLock(() =>
    prisma.$transaction<RevokeOutcome>(async (tx) => {
      if (scopedKey) {
        const replay = await tx.idempotencyRecord.findUnique({
          where: { key: scopedKey },
        });
        if (replay) {
          return {
            kind: 'ok',
            statusCode: replay.statusCode,
            body: JSON.parse(replay.responseBody),
          };
        }
      }

      const existing = await tx.documentPermission.findUnique({
        where: { id: input.permissionId },
        include: {
          document: {
            select: {
              id: true,
              ownerId: true,
              originalName: true,
              mimeType: true,
              extension: true,
              sizeBytes: true,
              createdAt: true,
            },
          },
          owner: { select: { id: true, name: true, email: true } },
          recipient: { select: { id: true, name: true, email: true } },
        },
      });

      if (!existing) {
        return {
          kind: 'error',
          error: new AppError(
            404,
            'PERMISSION_NOT_FOUND',
            'Permission record not found or access denied.'
          ),
        };
      }

      if (
        existing.ownerId !== input.requesterId ||
        existing.document.ownerId !== input.requesterId
      ) {
        await appendAuditLogTx(tx, {
          actorId: input.requesterId,
          eventType: AuditEventType.UNAUTHORIZED_ACCESS,
          documentId: existing.documentId,
          documentOwnerId: existing.document.ownerId,
          recipientId: existing.recipientId,
          idempotencyKey: unauthorizedScopedKey,
          metadata: {
            action: 'REVOKE_PERMISSION',
            originalName: existing.document.originalName,
            permissionId: existing.id,
            reason: 'NON_OWNER_REVOKE_BLOCKED',
          },
        });
        return {
          kind: 'error',
          error: new AppError(
            404,
            'PERMISSION_NOT_FOUND',
            'Permission record not found or access denied.'
          ),
        };
      }

      const revokedAt = existing.revokedAt ?? new Date();
      const updated = existing.revokedAt
        ? existing
        : await tx.documentPermission.update({
            where: { id: existing.id },
            data: { revokedAt },
            include: {
              document: {
                select: {
                  id: true,
                  originalName: true,
                  mimeType: true,
                  extension: true,
                  sizeBytes: true,
                  createdAt: true,
                },
              },
              owner: { select: { id: true, name: true, email: true } },
              recipient: { select: { id: true, name: true, email: true } },
            },
          });

      if (!existing.revokedAt) {
        await appendAuditLogTx(tx, {
          actorId: input.requesterId,
          eventType: AuditEventType.ACCESS_REVOKE,
          documentId: existing.documentId,
          documentOwnerId: existing.document.ownerId,
          recipientId: existing.recipientId,
          idempotencyKey: scopedKey,
          metadata: {
            originalName: existing.document.originalName,
            permissionId: existing.id,
            recipientEmail: existing.recipient.email,
            previousPermission: existing.permission,
          },
        });
      }

      const responseBody = {
        revoked: true,
        permission: toPermissionDto(updated),
      };

      if (scopedKey) {
        await tx.idempotencyRecord.create({
          data: {
            key: scopedKey,
            actorId: input.requesterId,
            operation: `ACCESS_REVOKE:${input.permissionId}`,
            statusCode: 200,
            responseBody: JSON.stringify(responseBody),
          },
        });
      }

      return { kind: 'ok', statusCode: 200, body: responseBody };
    })
  );

  if (outcome.kind === 'error') {
    throw outcome.error;
  }

  return { statusCode: outcome.statusCode, body: outcome.body };
}

export async function listSharedWithMe(userId: string) {
  const records = await prisma.documentPermission.findMany({
    where: {
      recipientId: userId,
      revokedAt: null,
    },
    orderBy: { grantedAt: 'desc' },
    include: {
      document: {
        select: {
          id: true,
          originalName: true,
          mimeType: true,
          extension: true,
          sizeBytes: true,
          createdAt: true,
        },
      },
      owner: { select: { id: true, name: true, email: true } },
      recipient: { select: { id: true, name: true, email: true } },
    },
  });

  return records.map(toPermissionDto);
}

export async function listSharedByMe(userId: string) {
  const records = await prisma.documentPermission.findMany({
    where: {
      ownerId: userId,
    },
    orderBy: [{ revokedAt: 'asc' }, { updatedAt: 'desc' }],
    include: {
      document: {
        select: {
          id: true,
          originalName: true,
          mimeType: true,
          extension: true,
          sizeBytes: true,
          createdAt: true,
        },
      },
      owner: { select: { id: true, name: true, email: true } },
      recipient: { select: { id: true, name: true, email: true } },
    },
  });

  return records.map(toPermissionDto);
}

export async function listPermissionsForDocument(documentId: string, requesterId: string) {
  const doc = await prisma.document.findUnique({
    where: { id: documentId },
    select: { id: true, ownerId: true, originalName: true },
  });

  if (!doc || doc.ownerId !== requesterId) {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.UNAUTHORIZED_ACCESS,
      documentId: doc?.id ?? null,
      documentOwnerId: doc?.ownerId ?? null,
      metadata: {
        action: 'LIST_DOCUMENT_PERMISSIONS',
        requestedId: documentId,
        ...(doc ? { originalName: doc.originalName } : {}),
      },
    });
    throw new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.');
  }

  const records = await prisma.documentPermission.findMany({
    where: { documentId },
    orderBy: [{ revokedAt: 'asc' }, { updatedAt: 'desc' }],
    include: {
      document: {
        select: {
          id: true,
          originalName: true,
          mimeType: true,
          extension: true,
          sizeBytes: true,
          createdAt: true,
        },
      },
      owner: { select: { id: true, name: true, email: true } },
      recipient: { select: { id: true, name: true, email: true } },
    },
  });

  return records.map(toPermissionDto);
}
