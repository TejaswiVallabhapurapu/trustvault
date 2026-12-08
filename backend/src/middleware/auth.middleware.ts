import type { NextFunction, Request, Response } from 'express';
import {
  env,
  isAiStudioPreviewEnvironment,
  permitsCrossSiteEmbedding,
  type FrameAncestorsContext,
} from '../config/env.js';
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

/**
 * Resolves security attributes for the session cookie:
 * - Verified non-production AI Studio HTTPS preview with cross-site embedding permitted:
 *   Secure; SameSite=None; Partitioned (TLS terminates at Cloud Run GFE before local proxy hop
 *   while TRUST_PROXY stays safely false; never applied to standalone production or plain local HTTP)
 * - HTTP (local dev): SameSite=Lax (no Secure)
 * - Standalone HTTPS: Secure; SameSite=Lax
 * - HTTPS with explicitly permitted cross-site embedding (explicit cross-site origin in
 *   CSP_FRAME_ANCESTORS): Secure; SameSite=None; Partitioned
 */
export function resolveSessionCookieAttributes(
  req: Request,
  options?: {
    crossSiteCookies?: boolean;
    previewContext?: FrameAncestorsContext;
  }
): string[] {
  const appCrossSiteFlag =
    typeof req.app?.get === 'function'
      ? (req.app.get('trustvault:crossSiteCookies') as boolean | undefined)
      : undefined;
  const allowCrossSite =
    options?.crossSiteCookies ?? appCrossSiteFlag ?? permitsCrossSiteEmbedding(env.frameAncestors);

  const appPreviewContext =
    typeof req.app?.get === 'function'
      ? (req.app.get('trustvault:previewContext') as FrameAncestorsContext | undefined)
      : undefined;
  const previewContext: FrameAncestorsContext = options?.previewContext ??
    appPreviewContext ?? {
      nodeEnv: env.isTest ? 'test' : env.nodeEnv,
      appletId: process.env.APPLET_ID,
      appUrl: process.env.APP_URL,
    };

  if (allowCrossSite && isAiStudioPreviewEnvironment(previewContext)) {
    return ['Secure', 'SameSite=None', 'Partitioned'];
  }

  if (!isHttpsRequest(req)) {
    return ['SameSite=Lax'];
  }

  if (allowCrossSite) {
    return ['Secure', 'SameSite=None', 'Partitioned'];
  }

  return ['Secure', 'SameSite=Lax'];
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
    ...resolveSessionCookieAttributes(req),
  ];

  res.append('Set-Cookie', parts.join('; '));
}

export function clearSessionCookie(req: Request, res: Response): void {
  const parts = [
    `${env.sessionCookieName}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
    'Expires=Thu, 01 Jan 1970 00:00:00 GMT',
    ...resolveSessionCookieAttributes(req),
  ];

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
