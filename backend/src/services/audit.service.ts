import crypto from 'crypto';
import { Prisma, type AuditLog } from '@prisma/client';
import { prisma } from '../config/prisma.js';
import { canonicalJson, computeAuditHash } from '../utils/hash.js';

export enum AuditEventType {
  USER_REGISTER = 'USER_REGISTER',
  LOGIN_SUCCESS = 'LOGIN_SUCCESS',
  LOGIN_FAILURE = 'LOGIN_FAILURE',
  LOGOUT = 'LOGOUT',
  PROFILE_UPDATE = 'PROFILE_UPDATE',
  PASSWORD_CHANGE = 'PASSWORD_CHANGE',
  DOCUMENT_UPLOAD = 'DOCUMENT_UPLOAD',
  DOCUMENT_VIEW = 'DOCUMENT_VIEW',
  DOCUMENT_DOWNLOAD = 'DOCUMENT_DOWNLOAD',
  DOCUMENT_SHARE = 'DOCUMENT_SHARE',
  PERMISSION_UPDATE = 'PERMISSION_UPDATE',
  ACCESS_REVOKE = 'ACCESS_REVOKE',
  DOCUMENT_DELETE = 'DOCUMENT_DELETE',
  UNAUTHORIZED_ACCESS = 'UNAUTHORIZED_ACCESS',
  FILE_INTEGRITY_FAILURE = 'FILE_INTEGRITY_FAILURE',
}

export interface AppendAuditParams {
  actorId?: string | null;
  eventType: AuditEventType;
  documentId?: string | null;
  documentOwnerId?: string | null;
  recipientId?: string | null;
  metadata?: Record<string, unknown>;
  idempotencyKey?: string | null;
}

export interface AuditChainVerificationResult {
  valid: boolean;
  totalEvents: number;
  checkedAt: string;
  latestHash: string;
  firstInvalidSequence?: number;
  firstInvalidId?: string;
  reason?: string;
}

// Serializes audit-chain-writing transactions inside this Node process so sequence
// numbers and previousHash links are deterministic under concurrent requests.
let writeQueue: Promise<unknown> = Promise.resolve();

export function withAuditWriteLock<T>(operation: () => Promise<T>): Promise<T> {
  const next = writeQueue.then(operation, operation);
  writeQueue = next.then(
    () => undefined,
    () => undefined
  );
  return next;
}

// Security events that represent distinct access or denial occurrences must NEVER
// be suppressed or deduplicated via a client-controlled Idempotency-Key.
const NON_DEDUPLICABLE_AUDIT_EVENTS = new Set<AuditEventType>([
  AuditEventType.DOCUMENT_VIEW,
  AuditEventType.DOCUMENT_DOWNLOAD,
  AuditEventType.UNAUTHORIZED_ACCESS,
]);

export async function appendAuditLogTx(
  tx: Prisma.TransactionClient,
  params: AppendAuditParams
) {
  const allowIdempotency = !NON_DEDUPLICABLE_AUDIT_EVENTS.has(params.eventType);
  const normalizedKey = allowIdempotency ? params.idempotencyKey?.trim() || null : null;

  if (normalizedKey) {
    const existing = await tx.auditLog.findUnique({
      where: { idempotencyKey: normalizedKey },
    });
    if (existing) {
      return { entry: existing, deduplicated: true };
    }
  }

  const latest = await tx.auditLog.findFirst({
    orderBy: { sequence: 'desc' },
    select: { sequence: true, currentHash: true },
  });

  const sequence = (latest?.sequence ?? 0) + 1;
  const previousHash = latest?.currentHash ?? 'GENESIS';
  const id = crypto.randomUUID();
  const createdAt = new Date();
  const metadataStr = canonicalJson(params.metadata ?? {});
  const actorId = params.actorId ?? null;
  const documentId = params.documentId ?? null;
  const documentOwnerId = params.documentOwnerId ?? null;
  const recipientId = params.recipientId ?? null;

  const currentHash = computeAuditHash({
    id,
    sequence,
    actorId,
    eventType: params.eventType,
    documentId,
    documentOwnerId,
    recipientId,
    metadata: metadataStr,
    createdAt: createdAt.toISOString(),
    previousHash,
  });

  const entry = await tx.auditLog.create({
    data: {
      id,
      sequence,
      idempotencyKey: normalizedKey,
      actorId,
      eventType: params.eventType,
      documentId,
      documentOwnerId,
      recipientId,
      metadata: metadataStr,
      previousHash,
      currentHash,
      createdAt,
    },
  });

  return { entry, deduplicated: false };
}

export async function appendAuditLog(params: AppendAuditParams) {
  return withAuditWriteLock(() =>
    prisma.$transaction((tx) => appendAuditLogTx(tx, params))
  );
}

export interface PublicAuditChainVerificationResult {
  valid: boolean;
  status: 'VERIFIED' | 'TAMPERING_DETECTED';
  checkedAt: string;
  message: string;
}

export function toPublicAuditVerification(
  result: AuditChainVerificationResult
): PublicAuditChainVerificationResult {
  if (result.valid) {
    return {
      valid: true,
      status: 'VERIFIED',
      checkedAt: result.checkedAt,
      message: 'Cryptographic audit hash chain verified with zero tampering detected.',
    };
  }

  return {
    valid: false,
    status: 'TAMPERING_DETECTED',
    checkedAt: result.checkedAt,
    message: 'Audit chain integrity failure detected. Contact your vault administrator.',
  };
}

const DEFAULT_VERIFY_BATCH_SIZE = 500;
const MAX_VERIFY_BATCH_SIZE = 2000;

export async function verifyAuditChain(options?: {
  batchSize?: number;
}): Promise<AuditChainVerificationResult> {
  const rawBatchSize = options?.batchSize ?? DEFAULT_VERIFY_BATCH_SIZE;
  const batchSize =
    Number.isInteger(rawBatchSize) && rawBatchSize >= 1
      ? Math.min(rawBatchSize, MAX_VERIFY_BATCH_SIZE)
      : DEFAULT_VERIFY_BATCH_SIZE;

  return withAuditWriteLock(async () => {
    const checkedAt = new Date().toISOString();
    const totalEvents = await prisma.auditLog.count();

    if (totalEvents === 0) {
      return {
        valid: true,
        totalEvents: 0,
        checkedAt,
        latestHash: 'GENESIS',
      };
    }

    const latestRow = await prisma.auditLog.findFirst({
      orderBy: { sequence: 'desc' },
      select: { currentHash: true },
    });
    const latestHash = latestRow?.currentHash ?? 'GENESIS';

    let expectedSequence = 1;
    let expectedPreviousHash = 'GENESIS';
    let lastSeenSequence: number | null = null;
    let totalChecked = 0;

    while (true) {
      const batch: AuditLog[] = await prisma.auditLog.findMany({
        where: lastSeenSequence === null ? undefined : { sequence: { gt: lastSeenSequence } },
        orderBy: { sequence: 'asc' },
        take: batchSize,
      });

      if (batch.length === 0) {
        break;
      }

      for (const entry of batch) {
        if (entry.sequence !== expectedSequence) {
          return {
            valid: false,
            totalEvents,
            checkedAt,
            latestHash,
            firstInvalidSequence: entry.sequence,
            firstInvalidId: entry.id,
            reason: `Sequence gap or reorder detected at index ${totalChecked}: expected sequence ${expectedSequence}, found ${entry.sequence}.`,
          };
        }

        if (entry.previousHash !== expectedPreviousHash) {
          return {
            valid: false,
            totalEvents,
            checkedAt,
            latestHash,
            firstInvalidSequence: entry.sequence,
            firstInvalidId: entry.id,
            reason: `Broken hash link at sequence ${entry.sequence}: previousHash does not match prior event hash.`,
          };
        }

        const recomputedHash = computeAuditHash({
          id: entry.id,
          sequence: entry.sequence,
          actorId: entry.actorId,
          eventType: entry.eventType,
          documentId: entry.documentId,
          documentOwnerId: entry.documentOwnerId,
          recipientId: entry.recipientId,
          metadata: entry.metadata,
          createdAt: entry.createdAt.toISOString(),
          previousHash: entry.previousHash,
        });

        if (recomputedHash !== entry.currentHash) {
          return {
            valid: false,
            totalEvents,
            checkedAt,
            latestHash,
            firstInvalidSequence: entry.sequence,
            firstInvalidId: entry.id,
            reason: `Tampered payload detected at sequence ${entry.sequence}: recomputed SHA-256 does not match stored currentHash.`,
          };
        }

        expectedPreviousHash = entry.currentHash;
        lastSeenSequence = entry.sequence;
        expectedSequence += 1;
        totalChecked += 1;
      }

      if (batch.length < batchSize) {
        break;
      }
    }

    if (totalChecked !== totalEvents) {
      return {
        valid: false,
        totalEvents,
        checkedAt,
        latestHash,
        reason: `Incomplete audit chain scan: verified ${totalChecked} of ${totalEvents} rows.`,
      };
    }

    return {
      valid: true,
      totalEvents: totalChecked,
      checkedAt,
      latestHash: expectedPreviousHash,
    };
  });
}

export async function listUserAuditLogs(
  userId: string,
  options: { eventType?: string; documentId?: string; limit?: number } = {}
) {
  const ownedDocs = await prisma.document.findMany({
    where: { ownerId: userId },
    select: { id: true, originalName: true },
  });
  const ownedDocIds = ownedDocs.map((d) => d.id);
  const ownedDocIdSet = new Set(ownedDocIds);

  const ownerScopeConditions: Prisma.AuditLogWhereInput[] = [
    { documentOwnerId: userId },
    ...(ownedDocIds.length > 0 ? [{ documentId: { in: ownedDocIds } }] : []),
  ];

  // When filtering by documentId, never allow non-owners to match UNAUTHORIZED_ACCESS
  // entries by target documentId (prevents UUID existence probing via filter).
  const whereClause: Prisma.AuditLogWhereInput = options.documentId
    ? {
        documentId: options.documentId,
        OR: [
          ...ownerScopeConditions,
          {
            actorId: userId,
            eventType: { not: AuditEventType.UNAUTHORIZED_ACCESS },
          },
          {
            recipientId: userId,
            eventType: { not: AuditEventType.UNAUTHORIZED_ACCESS },
          },
        ],
      }
    : {
        OR: [
          { actorId: userId },
          {
            recipientId: userId,
            eventType: { not: AuditEventType.UNAUTHORIZED_ACCESS },
          },
          ...ownerScopeConditions,
        ],
      };

  if (options.eventType) {
    whereClause.eventType = options.eventType;
  }

  const logs = await prisma.auditLog.findMany({
    where: whereClause,
    orderBy: { sequence: 'desc' },
    take: Math.min(options.limit ?? 100, 250),
  });

  const isOwnedByRequester = (log: {
    documentOwnerId: string | null;
    documentId: string | null;
  }) =>
    log.documentOwnerId === userId ||
    (log.documentId !== null && ownedDocIdSet.has(log.documentId));

  const userIds = new Set<string>();
  const docIds = new Set<string>();
  for (const log of logs) {
    const shouldRedactUnauthorized =
      log.eventType === AuditEventType.UNAUTHORIZED_ACCESS && !isOwnedByRequester(log);

    if (log.actorId) userIds.add(log.actorId);
    if (log.recipientId && !shouldRedactUnauthorized) {
      userIds.add(log.recipientId);
    }
    if (log.documentId && !shouldRedactUnauthorized) {
      docIds.add(log.documentId);
    }
  }

  const [users, docs] = await Promise.all([
    userIds.size > 0
      ? prisma.user.findMany({
          where: { id: { in: Array.from(userIds) } },
          select: { id: true, name: true, email: true },
        })
      : [],
    docIds.size > 0
      ? prisma.document.findMany({
          where: { id: { in: Array.from(docIds) } },
          select: { id: true, originalName: true },
        })
      : [],
  ]);

  const userMap = new Map(users.map((u) => [u.id, u]));
  const docMap = new Map(docs.map((d) => [d.id, d]));

  return logs.map((log) => {
    let parsedMeta: Record<string, unknown> = {};
    try {
      parsedMeta = JSON.parse(log.metadata);
    } catch {
      parsedMeta = {};
    }

    const isOwner = isOwnedByRequester(log);
    const shouldRedactUnauthorized =
      log.eventType === AuditEventType.UNAUTHORIZED_ACCESS && !isOwner;

    const actor = log.actorId ? userMap.get(log.actorId) ?? null : null;

    if (shouldRedactUnauthorized) {
      // Strictly allowlist non-sensitive fields so non-owners cannot distinguish
      // existing cross-tenant resources from nonexistent IDs via their own audit feed.
      const redactedMeta: Record<string, unknown> = {};
      if (typeof parsedMeta.action === 'string') {
        redactedMeta.action = parsedMeta.action;
      }
      if (typeof parsedMeta.requestedId === 'string') {
        redactedMeta.requestedId = parsedMeta.requestedId;
      }
      if (parsedMeta.reason === 'VIEW_ONLY_PERMISSION_BLOCKED') {
        redactedMeta.reason = parsedMeta.reason;
      }

      return {
        id: log.id,
        sequence: log.sequence,
        eventType: log.eventType,
        actorId: log.actorId,
        actor,
        recipientId: null,
        recipient: null,
        documentId: null,
        documentName: null,
        metadata: redactedMeta,
        previousHash: log.previousHash,
        currentHash: log.currentHash,
        createdAt: log.createdAt.toISOString(),
      };
    }

    const recipient = log.recipientId ? userMap.get(log.recipientId) ?? null : null;
    const doc = log.documentId ? docMap.get(log.documentId) ?? null : null;

    return {
      id: log.id,
      sequence: log.sequence,
      eventType: log.eventType,
      actorId: log.actorId,
      actor,
      recipientId: log.recipientId,
      recipient,
      documentId: log.documentId,
      documentName:
        doc?.originalName ??
        (typeof parsedMeta.originalName === 'string' ? parsedMeta.originalName : null),
      metadata: parsedMeta,
      previousHash: log.previousHash,
      currentHash: log.currentHash,
      createdAt: log.createdAt.toISOString(),
    };
  });
}

export function buildScopedIdempotencyKey(
  actorId: string,
  operation: string,
  rawHeaderKey?: string | null
): string | null {
  if (!rawHeaderKey || !rawHeaderKey.trim()) {
    return null;
  }
  const trimmed = rawHeaderKey.trim().slice(0, 128);
  return `${actorId}:${operation}:${trimmed}`;
}
