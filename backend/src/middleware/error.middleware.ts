import type { NextFunction, Request, Response } from 'express';
import multer from 'multer';
import { ZodError } from 'zod';
import { AppError } from '../utils/errors.js';

export function errorHandler(
  err: unknown,
  _req: Request,
  res: Response,
  _next: NextFunction
): void {
  if (err instanceof AppError) {
    res.status(err.statusCode).json({
      error: err.message,
      code: err.code,
      ...(err.details ? { details: err.details } : {}),
    });
    return;
  }

  if (err instanceof ZodError) {
    const fieldErrors = err.issues.map((issue) => ({
      path: issue.path.join('.'),
      message: issue.message,
    }));
    res.status(400).json({
      error: fieldErrors[0]?.message || 'Validation failed.',
      code: 'VALIDATION_ERROR',
      details: fieldErrors,
    });
    return;
  }

  if (err instanceof multer.MulterError) {
    switch (err.code) {
      case 'LIMIT_FILE_SIZE':
        res.status(413).json({
          error: 'Uploaded file exceeds the maximum allowed size limit (10 MB).',
          code: 'FILE_TOO_LARGE',
        });
        return;
      case 'LIMIT_FILE_COUNT':
        res.status(400).json({
          error: 'Only one document file may be uploaded per request.',
          code: 'TOO_MANY_FILES',
        });
        return;
      case 'LIMIT_FIELD_COUNT':
        res.status(400).json({
          error: 'Upload request contains too many form fields.',
          code: 'TOO_MANY_FIELDS',
        });
        return;
      case 'LIMIT_FIELD_VALUE':
        res.status(413).json({
          error: 'A form field in the upload request exceeds the maximum allowed size.',
          code: 'FIELD_TOO_LARGE',
        });
        return;
      case 'LIMIT_PART_COUNT':
        res.status(400).json({
          error: 'Upload request contains too many multipart parts.',
          code: 'TOO_MANY_PARTS',
        });
        return;
      case 'LIMIT_UNEXPECTED_FILE':
        res.status(400).json({
          error: 'Unexpected file field in upload request.',
          code: 'UNEXPECTED_FILE_FIELD',
        });
        return;
      default:
        res.status(400).json({
          error: 'Upload request could not be processed.',
          code: 'UPLOAD_ERROR',
        });
        return;
    }
  }

  if (err instanceof Error && err.message.startsWith('INVALID_UUID:')) {
    res.status(400).json({
      error: 'Invalid resource identifier.',
      code: 'INVALID_ID',
    });
    return;
  }

  if (
    err instanceof SyntaxError &&
    'status' in err &&
    (err as { status?: number }).status === 400
  ) {
    res.status(400).json({
      error: 'Malformed JSON request body.',
      code: 'INVALID_JSON',
    });
    return;
  }

  if (
    typeof err === 'object' &&
    err !== null &&
    'code' in err &&
    (err as { code?: unknown }).code === 'P2002'
  ) {
    res.status(409).json({
      error: 'A conflicting record already exists.',
      code: 'RESOURCE_CONFLICT',
    });
    return;
  }

  console.error('[TrustVault Error]', err);
  res.status(500).json({
    error: 'An unexpected server error occurred.',
    code: 'INTERNAL_SERVER_ERROR',
  });
}
