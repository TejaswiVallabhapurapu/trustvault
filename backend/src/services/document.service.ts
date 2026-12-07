import { env } from '../config/env.js';
import { prisma } from '../config/prisma.js';
import {
  deletePrivateFile,
  readAndVerifyPrivateFile,
  writePrivateFile,
} from '../config/storage.js';
import { AppError } from '../utils/errors.js';
import { validateUploadedFile } from '../utils/fileValidation.js';
import {
  AuditEventType,
  appendAuditLog,
  appendAuditLogTx,
  buildScopedIdempotencyKey,
  withAuditWriteLock,
} from './audit.service.js';

export interface SafeDocumentDto {
  id: string;
  originalName: string;
  mimeType: string;
  extension: string;
  sizeBytes: number;
  sha256Checksum: string;
  description: string | null;
  createdAt: string;
  updatedAt: string;
  owner: {
    id: string;
    name: string;
    email: string;
  };
  accessRole: 'OWNER' | 'VIEW' | 'DOWNLOAD';
  activeShareCount?: number;
}

function toSafeDocumentDto(
  doc: {
    id: string;
    originalName: string;
    mimeType: string;
    extension: string;
    sizeBytes: number;
    sha256Checksum: string;
    description: string | null;
    createdAt: Date;
    updatedAt: Date;
    owner: { id: string; name: string; email: string };
  },
  accessRole: 'OWNER' | 'VIEW' | 'DOWNLOAD',
  activeShareCount?: number
): SafeDocumentDto {
  return {
    id: doc.id,
    originalName: doc.originalName,
    mimeType: doc.mimeType,
    extension: doc.extension,
    sizeBytes: doc.sizeBytes,
    sha256Checksum: doc.sha256Checksum,
    description: doc.description,
    createdAt: doc.createdAt.toISOString(),
    updatedAt: doc.updatedAt.toISOString(),
    owner: {
      id: doc.owner.id,
      name: doc.owner.name,
      email: doc.owner.email,
    },
    accessRole,
    ...(activeShareCount !== undefined ? { activeShareCount } : {}),
  };
}

export async function uploadDocument(input: {
  ownerId: string;
  originalName: string;
  mimeType: string;
  buffer: Buffer;
  description?: string;
  idempotencyKey?: string;
}) {
  const validated = validateUploadedFile(
    input.originalName,
    input.mimeType,
    input.buffer,
    env.maxFileSizeBytes
  );

  const scopedKey = buildScopedIdempotencyKey(
    input.ownerId,
    'DOCUMENT_UPLOAD',
    input.idempotencyKey
  );

  // Check idempotency before writing a physical file to disk
  if (scopedKey) {
    const existingRecord = await prisma.idempotencyRecord.findUnique({
      where: { key: scopedKey },
    });
    if (existingRecord) {
      return {
        statusCode: existingRecord.statusCode,
        body: JSON.parse(existingRecord.responseBody),
        replayed: true,
      };
    }
  }

  const stored = await writePrivateFile(input.buffer, validated.extension);

  try {
    const result = await withAuditWriteLock(() =>
      prisma.$transaction(async (tx) => {
        if (scopedKey) {
          const replay = await tx.idempotencyRecord.findUnique({
            where: { key: scopedKey },
          });
          if (replay) {
            return {
              statusCode: replay.statusCode,
              body: JSON.parse(replay.responseBody),
              replayed: true,
            };
          }
        }

        const doc = await tx.document.create({
          data: {
            ownerId: input.ownerId,
            originalName: validated.safeOriginalName,
            storageName: stored.storageName,
            mimeType: validated.canonicalMime,
            extension: validated.extension,
            sizeBytes: input.buffer.length,
            sha256Checksum: stored.sha256Checksum,
            description: input.description?.trim() || null,
          },
          include: {
            owner: { select: { id: true, name: true, email: true } },
          },
        });

        await appendAuditLogTx(tx, {
          actorId: input.ownerId,
          eventType: AuditEventType.DOCUMENT_UPLOAD,
          documentId: doc.id,
          documentOwnerId: doc.ownerId,
          idempotencyKey: scopedKey,
          metadata: {
            originalName: doc.originalName,
            mimeType: doc.mimeType,
            sizeBytes: doc.sizeBytes,
          },
        });

        const dto = toSafeDocumentDto(doc, 'OWNER', 0);
        const responseBody = { document: dto };

        if (scopedKey) {
          await tx.idempotencyRecord.create({
            data: {
              key: scopedKey,
              actorId: input.ownerId,
              operation: 'DOCUMENT_UPLOAD',
              statusCode: 201,
              responseBody: JSON.stringify(responseBody),
            },
          });
        }

        return { statusCode: 201, body: responseBody, replayed: false };
      })
    );

    if (result.replayed) {
      // Remove duplicate physical file if race hit idempotency replay
      await deletePrivateFile(stored.storageName);
    }

    return result;
  } catch (err) {
    await deletePrivateFile(stored.storageName);
    throw err;
  }
}

export async function listOwnedDocuments(ownerId: string) {
  const docs = await prisma.document.findMany({
    where: { ownerId },
    orderBy: { createdAt: 'desc' },
    include: {
      owner: { select: { id: true, name: true, email: true } },
      permissions: {
        where: { revokedAt: null },
        select: { id: true },
      },
    },
  });

  return docs.map((doc) => toSafeDocumentDto(doc, 'OWNER', doc.permissions.length));
}

async function resolveLiveDocumentAccess(documentId: string, requesterId: string) {
  const doc = await prisma.document.findUnique({
    where: { id: documentId },
    include: {
      owner: { select: { id: true, name: true, email: true } },
      permissions: {
        where: { revokedAt: null },
        include: {
          recipient: { select: { id: true, name: true, email: true } },
        },
      },
    },
  });

  if (!doc) {
    return { doc: null, role: null as 'OWNER' | 'VIEW' | 'DOWNLOAD' | null };
  }

  if (doc.ownerId === requesterId) {
    return { doc, role: 'OWNER' as const };
  }

  const activePermission = doc.permissions.find(
    (p) => p.recipientId === requesterId && p.revokedAt === null
  );

  if (!activePermission) {
    return { doc, role: null };
  }

  const role: 'VIEW' | 'DOWNLOAD' =
    activePermission.permission === 'DOWNLOAD' ? 'DOWNLOAD' : 'VIEW';
  return { doc, role };
}

export async function getDocumentDetails(documentId: string, requesterId: string) {
  const { doc, role } = await resolveLiveDocumentAccess(documentId, requesterId);

  if (!doc || !role) {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.UNAUTHORIZED_ACCESS,
      documentId: doc?.id ?? null,
      documentOwnerId: doc?.ownerId ?? null,
      metadata: {
        action: 'GET_DOCUMENT_DETAILS',
        requestedId: documentId,
        ...(doc ? { originalName: doc.originalName } : {}),
      },
    });
    throw new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.');
  }

  const dto = toSafeDocumentDto(
    doc,
    role,
    role === 'OWNER' ? doc.permissions.length : undefined
  );

  return {
    document: dto,
    // Only owners see the list of other recipients
    permissions:
      role === 'OWNER'
        ? doc.permissions.map((p) => ({
            id: p.id,
            permission: p.permission as 'VIEW' | 'DOWNLOAD',
            grantedAt: p.grantedAt.toISOString(),
            updatedAt: p.updatedAt.toISOString(),
            revokedAt: p.revokedAt ? p.revokedAt.toISOString() : null,
            recipient: p.recipient,
          }))
        : undefined,
  };
}

async function loadVerifiedDocumentBuffer(
  doc: {
    id: string;
    ownerId: string;
    originalName: string;
    storageName: string;
    sha256Checksum: string;
  },
  requesterId: string,
  action: 'VIEW_DOCUMENT' | 'DOWNLOAD_DOCUMENT'
): Promise<Buffer> {
  const readResult = await readAndVerifyPrivateFile(doc.storageName, doc.sha256Checksum);

  if (!readResult.ok) {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.FILE_INTEGRITY_FAILURE,
      documentId: doc.id,
      documentOwnerId: doc.ownerId,
      metadata: {
        action,
        originalName: doc.originalName,
        reason: readResult.reason,
        ...(readResult.actualSha256
          ? {
              expectedChecksumPrefix: doc.sha256Checksum.slice(0, 12),
              actualChecksumPrefix: readResult.actualSha256.slice(0, 12),
            }
          : {}),
      },
    });

    if (readResult.reason === 'CHECKSUM_MISMATCH') {
      throw new AppError(
        500,
        'FILE_INTEGRITY_ERROR',
        'Document integrity verification failed. Access has been blocked for security.'
      );
    }

    throw new AppError(
      500,
      'DOCUMENT_STORAGE_UNAVAILABLE',
      'The requested document could not be retrieved from secure storage.'
    );
  }

  return readResult.buffer;
}

export async function getDocumentForView(
  documentId: string,
  requesterId: string,
  idempotencyKey?: string
) {
  const { doc, role } = await resolveLiveDocumentAccess(documentId, requesterId);

  if (!doc || !role) {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.UNAUTHORIZED_ACCESS,
      documentId: doc?.id ?? null,
      documentOwnerId: doc?.ownerId ?? null,
      metadata: {
        action: 'VIEW_DOCUMENT',
        requestedId: documentId,
        ...(doc ? { originalName: doc.originalName } : {}),
      },
    });
    throw new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.');
  }

  const buffer = await loadVerifiedDocumentBuffer(doc, requesterId, 'VIEW_DOCUMENT');
  const scopedKey = buildScopedIdempotencyKey(
    requesterId,
    `DOCUMENT_VIEW:${doc.id}`,
    idempotencyKey
  );

  await appendAuditLog({
    actorId: requesterId,
    eventType: AuditEventType.DOCUMENT_VIEW,
    documentId: doc.id,
    documentOwnerId: doc.ownerId,
    idempotencyKey: scopedKey,
    metadata: {
      originalName: doc.originalName,
      accessRole: role,
    },
  });

  return {
    buffer,
    originalName: doc.originalName,
    mimeType: doc.mimeType,
    sizeBytes: buffer.length,
  };
}

export async function getDocumentForDownload(
  documentId: string,
  requesterId: string,
  idempotencyKey?: string
) {
  const { doc, role } = await resolveLiveDocumentAccess(documentId, requesterId);

  if (!doc || !role) {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.UNAUTHORIZED_ACCESS,
      documentId: doc?.id ?? null,
      documentOwnerId: doc?.ownerId ?? null,
      metadata: {
        action: 'DOWNLOAD_DOCUMENT',
        requestedId: documentId,
        ...(doc ? { originalName: doc.originalName } : {}),
      },
    });
    throw new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.');
  }

  if (role === 'VIEW') {
    await appendAuditLog({
      actorId: requesterId,
      eventType: AuditEventType.UNAUTHORIZED_ACCESS,
      documentId: doc.id,
      documentOwnerId: doc.ownerId,
      metadata: {
        action: 'DOWNLOAD_DOCUMENT',
        originalName: doc.originalName,
        reason: 'VIEW_ONLY_PERMISSION_BLOCKED',
      },
    });
    throw new AppError(
      403,
      'DOWNLOAD_FORBIDDEN',
      'Insufficient permission: DOWNLOAD access is required to download this document.'
    );
  }

  const buffer = await loadVerifiedDocumentBuffer(doc, requesterId, 'DOWNLOAD_DOCUMENT');
  const scopedKey = buildScopedIdempotencyKey(
    requesterId,
    `DOCUMENT_DOWNLOAD:${doc.id}`,
    idempotencyKey
  );

  await appendAuditLog({
    actorId: requesterId,
    eventType: AuditEventType.DOCUMENT_DOWNLOAD,
    documentId: doc.id,
    documentOwnerId: doc.ownerId,
    idempotencyKey: scopedKey,
    metadata: {
      originalName: doc.originalName,
      accessRole: role,
    },
  });

  return {
    buffer,
    originalName: doc.originalName,
    mimeType: doc.mimeType,
    sizeBytes: buffer.length,
  };
}

export async function deleteDocument(
  documentId: string,
  requesterId: string,
  idempotencyKey?: string
) {
  const scopedKey = buildScopedIdempotencyKey(
    requesterId,
    `DOCUMENT_DELETE:${documentId}`,
    idempotencyKey
  );
  const unauthorizedScopedKey = buildScopedIdempotencyKey(
    requesterId,
    `UNAUTHORIZED_DELETE:${documentId}`,
    idempotencyKey
  );

  type DeleteOutcome =
    | {
        kind: 'ok';
        statusCode: number;
        body: { deleted: boolean; documentId: string };
        storageNameToDelete: string | null;
      }
    | { kind: 'error'; error: AppError };

  const outcome = await withAuditWriteLock(() =>
    prisma.$transaction<DeleteOutcome>(async (tx) => {
      if (scopedKey) {
        const replay = await tx.idempotencyRecord.findUnique({
          where: { key: scopedKey },
        });
        if (replay) {
          return {
            kind: 'ok',
            statusCode: replay.statusCode,
            body: JSON.parse(replay.responseBody),
            storageNameToDelete: null,
          };
        }
      }

      const doc = await tx.document.findUnique({
        where: { id: documentId },
      });

      if (!doc) {
        return {
          kind: 'error',
          error: new AppError(404, 'DOCUMENT_NOT_FOUND', 'Document not found or access denied.'),
        };
      }

      if (doc.ownerId !== requesterId) {
        await appendAuditLogTx(tx, {
          actorId: requesterId,
          eventType: AuditEventType.UNAUTHORIZED_ACCESS,
          documentId: doc.id,
          documentOwnerId: doc.ownerId,
          idempotencyKey: unauthorizedScopedKey,
          metadata: {
            action: 'DELETE_DOCUMENT',
            originalName: doc.originalName,
            reason: 'NON_OWNER_DELETE_BLOCKED',
          },
        });
        return {
          kind: 'error',
          error: new AppError(
            403,
            'OWNER_ONLY_ACTION',
            'Only the document owner can delete this document.'
          ),
        };
      }

      await tx.document.delete({ where: { id: doc.id } });

      await appendAuditLogTx(tx, {
        actorId: requesterId,
        eventType: AuditEventType.DOCUMENT_DELETE,
        documentId: doc.id,
        documentOwnerId: doc.ownerId,
        idempotencyKey: scopedKey,
        metadata: {
          originalName: doc.originalName,
          sizeBytes: doc.sizeBytes,
        },
      });

      const responseBody = {
        deleted: true,
        documentId: doc.id,
      };

      if (scopedKey) {
        await tx.idempotencyRecord.create({
          data: {
            key: scopedKey,
            actorId: requesterId,
            operation: `DOCUMENT_DELETE:${documentId}`,
            statusCode: 200,
            responseBody: JSON.stringify(responseBody),
          },
        });
      }

      return {
        kind: 'ok',
        statusCode: 200,
        body: responseBody,
        storageNameToDelete: doc.storageName,
      };
    })
  );

  if (outcome.kind === 'error') {
    throw outcome.error;
  }

  if (outcome.storageNameToDelete) {
    await deletePrivateFile(outcome.storageNameToDelete);
  }

  return { statusCode: outcome.statusCode, body: outcome.body };
}
