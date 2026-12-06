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
    if (err.code === 'LIMIT_FILE_SIZE') {
      res.status(413).json({
        error: 'Uploaded file exceeds the maximum allowed size limit (10 MB).',
        code: 'FILE_TOO_LARGE',
      });
      return;
    }
    res.status(400).json({
      error: `Upload failed: ${err.message}`,
      code: 'UPLOAD_ERROR',
    });
    return;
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

  console.error('[TrustVault Error]', err);
  res.status(500).json({
    error: 'An unexpected server error occurred.',
    code: 'INTERNAL_SERVER_ERROR',
  });
}
