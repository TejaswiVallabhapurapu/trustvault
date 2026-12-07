import type { NextFunction, Request, Response } from 'express';
import { env } from '../config/env.js';
import { SafeUser, validateSessionToken } from '../services/auth.service.js';
import {
  getTrustedForwardedHeaderValue,
  isRequestFromTrustedProxy,
} from './csrf.middleware.js';

export interface AuthContext {
  user: SafeUser;
  session: {
    id: string;
    userId: string;
    csrfToken: string;
    expiresAt: Date;
  };
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

function isHttpsRequest(req: Request): boolean {
  const socket = req.socket as { encrypted?: boolean } | undefined;
  if (socket?.encrypted) {
    return true;
  }

  // Only trust X-Forwarded-Proto when the connecting peer IP matches Express's trust proxy config
  const forwardedProto = getTrustedForwardedHeaderValue(req, 'x-forwarded-proto')?.toLowerCase();
  if (forwardedProto === 'https') {
    return true;
  }
  if (forwardedProto === 'http') {
    return false;
  }

  return isRequestFromTrustedProxy(req) && Boolean(req.secure);
}

export function setSessionCookie(
  req: Request,
  res: Response,
  token: string,
  expiresAt: Date
): void {
  const maxAgeSeconds = Math.max(0, Math.floor((expiresAt.getTime() - Date.now()) / 1000));
  const parts = [
    `${env.sessionCookieName}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${maxAgeSeconds}`,
  ];

  if (isHttpsRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }

  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const parts = [
    `${env.sessionCookieName}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
  ];

  if (isHttpsRequest(req)) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }

  res.append('Set-Cookie', parts.join('; '));
}

export async function requireAuth(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const rawToken = req.cookies?.[env.sessionCookieName];
    if (!rawToken || typeof rawToken !== 'string') {
      res.status(401).json({
        error: 'Authentication required.',
        code: 'UNAUTHENTICATED',
      });
      return;
    }

    const validated = await validateSessionToken(rawToken);
    if (!validated) {
      clearSessionCookie(req, res);
      res.status(401).json({
        error: 'Session is invalid or has expired. Please sign in again.',
        code: 'SESSION_EXPIRED',
      });
      return;
    }

    req.auth = validated;
    next();
  } catch (err) {
    next(err);
  }
}
