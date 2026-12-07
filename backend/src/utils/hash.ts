import crypto from 'crypto';

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function generateSecureToken(byteLength = 32): string {
  return crypto.randomBytes(byteLength).toString('hex');
}

export function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (value !== null && typeof value === 'object') {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const entry = (value as Record<string, unknown>)[key];
      if (entry !== undefined) {
        sorted[key] = sortValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

export interface AuditHashInput {
  id: string;
  sequence: number;
  actorId: string | null;
  eventType: string;
  documentId: string | null;
  documentOwnerId?: string | null;
  recipientId: string | null;
  metadata: string;
  createdAt: string;
  previousHash: string;
}

export function computeAuditHash(payload: AuditHashInput): string {
  const serialized = canonicalJson({
    id: payload.id,
    sequence: payload.sequence,
    actorId: payload.actorId,
    eventType: payload.eventType,
    documentId: payload.documentId,
    ...(payload.documentOwnerId ? { documentOwnerId: payload.documentOwnerId } : {}),
    recipientId: payload.recipientId,
    metadata: payload.metadata,
    createdAt: payload.createdAt,
    previousHash: payload.previousHash,
  });
  return sha256Hex(serialized);
}
