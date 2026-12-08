import type { NextFunction, Request, Response } from 'express';
import {
  listUserAuditLogs,
  toPublicAuditVerification,
  verifyAuditChain,
} from '../services/audit.service.js';
import { assertValidUuid } from '../validators/schemas.js';

export async function listAuditLogsController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const eventType =
      typeof req.query.eventType === 'string' && req.query.eventType.trim()
        ? req.query.eventType.trim()
        : undefined;

    let documentId: string | undefined;
    if (typeof req.query.documentId === 'string' && req.query.documentId.trim()) {
      documentId = assertValidUuid(req.query.documentId.trim(), 'Document ID');
    }

    const limitParam = Number(req.query.limit || 100);
    const limit = Number.isFinite(limitParam) && limitParam > 0 ? limitParam : 100;

    const logs = await listUserAuditLogs(req.auth!.user.id, {
      eventType,
      documentId,
      limit,
    });

    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ logs });
  } catch (err) {
    next(err);
  }
}

export async function verifyAuditChainController(
  _req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const fullVerification = await verifyAuditChain();
    const verification = toPublicAuditVerification(fullVerification);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ verification });
  } catch (err) {
    next(err);
  }
}

export function rejectAuditMutationController(_req: Request, res: Response): void {
  res.status(405).json({
    error: 'Audit logs are strictly append-only and cannot be modified or deleted.',
    code: 'AUDIT_LOG_IMMUTABLE',
  });
}
