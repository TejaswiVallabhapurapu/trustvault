import type { NextFunction, Request, Response } from 'express';
import {
  listPermissionsForDocument,
  listSharedByMe,
  listSharedWithMe,
  revokePermission,
  shareDocument,
  updatePermission,
} from '../services/permission.service.js';
import {
  assertValidUuid,
  shareDocumentSchema,
  updatePermissionSchema,
} from '../validators/schemas.js';

export async function shareDocumentController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const parsed = shareDocumentSchema.parse(req.body);
    const idempotencyKey = req.get('idempotency-key') || undefined;

    const result = await shareDocument({
      documentId,
      ownerId: req.auth!.user.id,
      recipientEmail: parsed.recipientEmail,
      permission: parsed.permission,
      idempotencyKey,
    });

    res.status(result.statusCode).json(result.body);
  } catch (err) {
    next(err);
  }
}

export async function listSharedWithMeController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const shares = await listSharedWithMe(req.auth!.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ shares });
  } catch (err) {
    next(err);
  }
}

export async function listSharedByMeController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const shares = await listSharedByMe(req.auth!.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ shares });
  } catch (err) {
    next(err);
  }
}

export async function listDocumentPermissionsController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const permissions = await listPermissionsForDocument(documentId, req.auth!.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ permissions });
  } catch (err) {
    next(err);
  }
}

export async function updatePermissionController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const permissionId = assertValidUuid(String(req.params.id), 'Permission ID');
    const parsed = updatePermissionSchema.parse(req.body);
    const idempotencyKey = req.get('idempotency-key') || undefined;

    const result = await updatePermission({
      permissionId,
      requesterId: req.auth!.user.id,
      permission: parsed.permission,
      idempotencyKey,
    });

    res.status(result.statusCode).json(result.body);
  } catch (err) {
    next(err);
  }
}

export async function revokePermissionController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const permissionId = assertValidUuid(String(req.params.id), 'Permission ID');
    const idempotencyKey = req.get('idempotency-key') || undefined;

    const result = await revokePermission({
      permissionId,
      requesterId: req.auth!.user.id,
      idempotencyKey,
    });

    res.status(result.statusCode).json(result.body);
  } catch (err) {
    next(err);
  }
}
