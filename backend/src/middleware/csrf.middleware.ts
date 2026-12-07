import type { NextFunction, Request, Response } from 'express';
import { env } from '../config/env.js';
import { constantTimeEqual } from '../utils/hash.js';

const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Uses Express's compiled `proxy-addr` trust function to verify that the directly
 * connected socket peer (`req.socket.remoteAddress`) is an explicitly trusted proxy.
 * Returns `false` whenever `trust proxy` is disabled or the peer IP is untrusted.
 */
export function isRequestFromTrustedProxy(req: Request): boolean {
  const trustProxyFn = req.app?.get?.('trust proxy fn');
  const remoteAddress = req.socket?.remoteAddress;
  if (typeof trustProxyFn !== 'function' || !remoteAddress) {
    return false;
  }
  return Boolean(trustProxyFn(remoteAddress, 0));
}

/**
 * Resolves the rightmost proxy-appended value from a comma-separated forwarded header.
 * Never trusts forwarded headers unless the connecting socket peer is verified as a trusted proxy.
 */
export function getTrustedForwardedHeaderValue(
  req: Request,
  headerName: string
): string | undefined {
  if (!isRequestFromTrustedProxy(req)) {
    return undefined;
  }
  const raw = req.get(headerName);
  if (!raw) return undefined;
  const parts = raw
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts[parts.length - 1] : undefined;
}

/**
 * Determines the effective request scheme (`http:` or `https:`) without trusting spoofed
 * `X-Forwarded-Proto` when Express `trust proxy` is disabled.
 */
function resolveRequestProtocol(req: Request): 'http:' | 'https:' {
  const socket = req.socket as { encrypted?: boolean } | undefined;
  if (socket?.encrypted) {
    return 'https:';
  }

  const forwardedProto = getTrustedForwardedHeaderValue(req, 'x-forwarded-proto')?.toLowerCase();
  if (forwardedProto === 'https') {
    return 'https:';
  }
  if (forwardedProto === 'http') {
    return 'http:';
  }

  return 'http:';
}

function getExplicitAllowedOrigins(): Set<string> {
  const allowed = new Set<string>();

  const appUrl = process.env.APP_URL;
  if (appUrl) {
    try {
      const parsed = new URL(appUrl);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        allowed.add(parsed.origin);
      }
    } catch {
      // ignore invalid APP_URL
    }
  }

  for (const origin of env.corsOrigins) {
    try {
      const parsed = new URL(origin);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        allowed.add(parsed.origin);
      }
    } catch {
      // ignore invalid CORS_ORIGIN entry
    }
  }

  return allowed;
}

export function isTrustedOrigin(req: Request, originHeader: string): boolean {
  const normalized = originHeader.trim();
  if (!normalized || normalized.toLowerCase() === 'null') {
    return false;
  }

  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(normalized);
  } catch {
    return false;
  }

  if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
    return false;
  }

  // Reject malformed Origin values containing path/query/hash
  if (parsedOrigin.origin !== normalized) {
    return false;
  }

  // 1. Prefer explicit trusted-origin allowlist (enforces exact scheme + host + port)
  const explicitAllowed = getExplicitAllowedOrigins();
  if (explicitAllowed.has(parsedOrigin.origin)) {
    return true;
  }

  // 2. Same-origin fallback: enforce BOTH effective scheme AND host match.
  // Never accept an HTTP Origin for an HTTPS request or HTTPS APP_URL host.
  const forwardedHost = getTrustedForwardedHeaderValue(req, 'x-forwarded-host');
  const hostHeader = (forwardedHost || req.get('host'))?.trim();

  if (!hostHeader) {
    return false;
  }

  // If APP_URL explicitly configures this host with HTTPS, block HTTP scheme downgrade
  const appUrl = process.env.APP_URL;
  if (appUrl) {
    try {
      const parsedAppUrl = new URL(appUrl);
      if (
        parsedAppUrl.host.toLowerCase() === hostHeader.toLowerCase() &&
        parsedAppUrl.protocol === 'https:' &&
        parsedOrigin.protocol !== 'https:'
      ) {
        return false;
      }
    } catch {
      // ignore invalid APP_URL
    }
  }

  const expectedProtocol = resolveRequestProtocol(req);
  if (
    parsedOrigin.protocol === expectedProtocol &&
    parsedOrigin.host.toLowerCase() === hostHeader.toLowerCase()
  ) {
    return true;
  }

  return false;
}

/**
 * Validates browser-supplied Origin / Referer headers on mutating requests.
 * Policy:
 * - If `Origin` is present (including `Origin: null` or empty), it MUST match a trusted origin (scheme + host).
 * - If `Origin` is absent but `Referer` is present, its origin MUST match a trusted origin (scheme + host).
 * - If BOTH `Origin` and `Referer` are absent, the request is allowed to support non-browser
 *   API clients (curl, server-side tests, automated scripts). Browsers always include `Origin`
 *   on cross-origin state-changing requests.
 */
function hasValidRequestOrigin(req: Request): boolean {
  const origin = req.get('origin');
  if (origin !== undefined) {
    return isTrustedOrigin(req, origin);
  }

  const referer = req.get('referer');
  if (referer !== undefined) {
    const trimmedReferer = referer.trim();
    if (trimmedReferer.length === 0) {
      return false;
    }
    try {
      const refererUrl = new URL(trimmedReferer);
      if (refererUrl.protocol !== 'http:' && refererUrl.protocol !== 'https:') {
        return false;
      }
      return isTrustedOrigin(req, refererUrl.origin);
    } catch {
      return false;
    }
  }

  return true;
}

export function verifyOriginHeader(req: Request, res: Response, next: NextFunction): void {
  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  if (!hasValidRequestOrigin(req)) {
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

  if (!hasValidRequestOrigin(req)) {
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
