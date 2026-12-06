import type { NextFunction, Request, Response } from 'express';
import { env } from '../config/env.js';
import { constantTimeEqual } from '../utils/hash.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function isTrustedOrigin(req: Request, originHeader: string): boolean {
  try {
    const parsedOrigin = new URL(originHeader);
    const forwardedHost = req.get('x-forwarded-host')?.split(',')[0].trim();
    const hostHeader = forwardedHost || req.get('host');

    if (hostHeader && parsedOrigin.host === hostHeader) {
      return true;
    }

    const appUrl = process.env.APP_URL;
    if (appUrl) {
      try {
        if (new URL(appUrl).origin === parsedOrigin.origin) {
          return true;
        }
      } catch {
        // ignore invalid APP_URL
      }
    }

    return env.corsOrigins.some((allowed) => {
      try {
        return new URL(allowed).origin === parsedOrigin.origin;
      } catch {
        return false;
      }
    });
  } catch {
    return false;
  }
}

export function verifyOriginHeader(req: Request, res: Response, next: NextFunction): void {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  const origin = req.get('origin');
  if (origin && !isTrustedOrigin(req, origin)) {
    res.status(403).json({
      error: 'Cross-origin request blocked.',
      code: 'INVALID_ORIGIN',
    });
    return;
  }

  next();
}

export function requireCsrf(req: Request, res: Response, next: NextFunction): void {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  const origin = req.get('origin');
  if (origin && !isTrustedOrigin(req, origin)) {
    res.status(403).json({
      error: 'Cross-origin request blocked.',
      code: 'INVALID_ORIGIN',
    });
    return;
  }

  const sessionCsrf = req.auth?.session.csrfToken;
  const headerCsrf = req.get('x-csrf-token');

  if (!sessionCsrf || !headerCsrf || !constantTimeEqual(headerCsrf, sessionCsrf)) {
    res.status(403).json({
      error: 'Missing or invalid CSRF token.',
      code: 'INVALID_CSRF_TOKEN',
    });
    return;
  }

  next();
}
