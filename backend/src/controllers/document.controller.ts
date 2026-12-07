import type { NextFunction, Request, Response } from 'express';
import {
  deleteDocument,
  getDocumentDetails,
  getDocumentForDownload,
  getDocumentForView,
  listOwnedDocuments,
  uploadDocument,
} from '../services/document.service.js';
import { AppError } from '../utils/errors.js';
import { buildContentDispositionHeader } from '../utils/fileValidation.js';
import {
  assertValidUuid,
  documentDescriptionSchema,
} from '../validators/schemas.js';

export async function uploadDocumentController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.file) {
      throw new AppError(400, 'FILE_REQUIRED', 'Please select a document file to upload.');
    }

    const description = documentDescriptionSchema.parse(req.body?.description);
    const idempotencyKey = req.get('idempotency-key') || undefined;

    const result = await uploadDocument({
      ownerId: req.auth!.user.id,
      originalName: req.file.originalname,
      mimeType: req.file.mimetype,
      buffer: req.file.buffer,
      description,
      idempotencyKey,
    });

    res.status(result.statusCode).json(result.body);
  } catch (err) {
    next(err);
  }
}

export async function listDocumentsController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documents = await listOwnedDocuments(req.auth!.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({ documents });
  } catch (err) {
    next(err);
  }
}

export async function getDocumentDetailsController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const details = await getDocumentDetails(documentId, req.auth!.user.id);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json(details);
  } catch (err) {
    next(err);
  }
}

export async function viewDocumentController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const idempotencyKey = req.get('idempotency-key') || undefined;
    const file = await getDocumentForView(documentId, req.auth!.user.id, idempotencyKey);

    res.setHeader('Content-Type', file.mimeType);
    res.setHeader('Content-Length', String(file.sizeBytes));
    res.setHeader('Content-Disposition', buildContentDispositionHeader('inline', file.originalName));
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox; frame-ancestors 'none'");
    res.status(200).send(file.buffer);
  } catch (err) {
    next(err);
  }
}

export async function downloadDocumentController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const idempotencyKey = req.get('idempotency-key') || undefined;
    const file = await getDocumentForDownload(
      documentId,
      req.auth!.user.id,
      idempotencyKey
    );

    res.setHeader('Content-Type', file.mimeType);
    res.setHeader('Content-Length', String(file.sizeBytes));
    res.setHeader(
      'Content-Disposition',
      buildContentDispositionHeader('attachment', file.originalName)
    );
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox; frame-ancestors 'none'");
    res.status(200).send(file.buffer);
  } catch (err) {
    next(err);
  }
}

export async function deleteDocumentController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const documentId = assertValidUuid(String(req.params.id), 'Document ID');
    const idempotencyKey = req.get('idempotency-key') || undefined;
    const result = await deleteDocument(documentId, req.auth!.user.id, idempotencyKey);
    res.status(result.statusCode).json(result.body);
  } catch (err) {
    next(err);
  }
}
