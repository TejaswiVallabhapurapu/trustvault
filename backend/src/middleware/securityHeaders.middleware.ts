import type { NextFunction, Request, RequestHandler, Response } from 'express';
import { env } from '../config/env.js';
import { getTrustedForwardedHeaderValue } from './csrf.middleware.js';

export const API_CONTENT_SECURITY_POLICY = "default-src 'none'; frame-ancestors 'none'";

export function buildSpaContentSecurityPolicy(
  nodeEnv: string = env.nodeEnv,
  frameAncestors: string = env.frameAncestors
): string {
  const isProd = nodeEnv === 'production';
  // Vite dev mode injects an inline React Fast Refresh preamble script; production builds use strict 'self'
  const scriptSrc = isProd ? "script-src 'self'" : "script-src 'self' 'unsafe-inline'";

  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "form-action 'self'",
    scriptSrc,
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' data: https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "frame-src 'self' blob:",
    "worker-src 'self' blob:",
    `frame-ancestors ${frameAncestors}`,
  ].join('; ');
}

function isProductionHttpsRequest(req: Request, nodeEnv: string): boolean {
  if (nodeEnv !== 'production') return false;
  const socket = req.socket as { encrypted?: boolean } | undefined;
  if (socket?.encrypted) return true;
  const forwardedProto = getTrustedForwardedHeaderValue(req, 'x-forwarded-proto')?.toLowerCase();
  return forwardedProto === 'https';
}

export function createSecurityHeaders(options?: {
  nodeEnv?: string;
  frameAncestors?: string;
}): RequestHandler {
  const nodeEnv = options?.nodeEnv ?? env.nodeEnv;
  const frameAncestors = options?.frameAncestors ?? env.frameAncestors;
  const spaCsp = buildSpaContentSecurityPolicy(nodeEnv, frameAncestors);

  return function securityHeadersMiddleware(
    req: Request,
    res: Response,
    next: NextFunction
  ): void {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
    res.setHeader('X-DNS-Prefetch-Control', 'off');

    if (isProductionHttpsRequest(req, nodeEnv)) {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }

    const lowerPath = req.path.toLowerCase();
    const isApiRoute = lowerPath === '/api' || lowerPath.startsWith('/api/');

    if (isApiRoute) {
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Content-Security-Policy', API_CONTENT_SECURITY_POLICY);
    } else {
      res.setHeader('Content-Security-Policy', spaCsp);
      if (frameAncestors === "'none'") {
        res.setHeader('X-Frame-Options', 'DENY');
      } else if (frameAncestors === "'self'") {
        res.setHeader('X-Frame-Options', 'SAMEORIGIN');
      }
    }

    next();
  };
}

export const securityHeaders = createSecurityHeaders();
