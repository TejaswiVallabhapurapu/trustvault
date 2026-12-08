import cookieParser from 'cookie-parser';
import cors from 'cors';
import express from 'express';
import { env, permitsCrossSiteEmbedding } from './config/env.js';
import { errorHandler } from './middleware/error.middleware.js';
import {
  apiRateLimiter,
  createApiRateLimiter,
  createAuditVerifyRateLimiter,
  createAuthRateLimiter,
  createUploadRateLimiter,
} from './middleware/rateLimit.middleware.js';
import { createSecurityHeaders, securityHeaders } from './middleware/securityHeaders.middleware.js';
import { auditRouter, createAuditRouter } from './routes/audit.routes.js';
import { authRouter, createAuthRouter } from './routes/auth.routes.js';
import { createDocumentRouter, documentRouter } from './routes/document.routes.js';
import { permissionRouter } from './routes/permission.routes.js';

export interface CreateApiAppOptions {
  trustProxy?: boolean | number | string;
  frameAncestors?: string;
  enableRateLimitInTest?: boolean;
  apiRateLimitMax?: number;
  authRateLimitMax?: number;
  uploadRateLimitMax?: number;
  auditVerifyRateLimitMax?: number;
}

export function createApiApp(options: CreateApiAppOptions = {}): express.Express {
  const app = express();

  const resolvedTrustProxy =
    options.trustProxy !== undefined ? options.trustProxy : env.trustProxy;
  const resolvedFrameAncestors =
    options.frameAncestors !== undefined ? options.frameAncestors : env.frameAncestors;

  app.set('trust proxy', resolvedTrustProxy);
  app.set('trustvault:crossSiteCookies', permitsCrossSiteEmbedding(resolvedFrameAncestors));
  app.disable('x-powered-by');

  app.use(
    options.frameAncestors !== undefined
      ? createSecurityHeaders({ frameAncestors: resolvedFrameAncestors })
      : securityHeaders
  );

  app.use(
    cors({
      origin: (origin, callback) => {
        // Allow same-origin requests without Origin header (e.g., server-side tests, curl)
        if (!origin) {
          callback(null, true);
          return;
        }
        if (env.corsOrigins.includes(origin)) {
          callback(null, true);
          return;
        }
        // Also allow AI Studio dev/preview hosts matching APP_URL if configured
        const appUrl = process.env.APP_URL;
        if (appUrl) {
          try {
            if (new URL(appUrl).origin === origin) {
              callback(null, true);
              return;
            }
          } catch {
            // ignore invalid APP_URL
          }
        }
        callback(null, false);
      },
      credentials: true,
      methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
      allowedHeaders: ['Content-Type', 'X-CSRF-Token', 'X-Requested-With', 'Idempotency-Key'],
    })
  );

  // Reject any URL containing raw or percent-encoded path traversal segments on /api/*
  app.use('/api', (req, res, next) => {
    const rawUrl = req.originalUrl || req.url || '';
    if (/(?:\.\.|%2e%2e|%252e|%5c|%00)/i.test(rawUrl)) {
      res.status(400).json({
        error: 'Path traversal attempt rejected.',
        code: 'PATH_TRAVERSAL_REJECTED',
      });
      return;
    }
    next();
  });

  app.use(cookieParser());
  app.use(express.json({ limit: '1mb' }));

  const activeApiLimiter =
    options.enableRateLimitInTest || options.apiRateLimitMax !== undefined
      ? createApiRateLimiter({
          max: options.apiRateLimitMax,
          skipInTest: !options.enableRateLimitInTest,
        })
      : apiRateLimiter;

  const activeAuthRouter =
    options.enableRateLimitInTest || options.authRateLimitMax !== undefined
      ? createAuthRouter(
          createAuthRateLimiter({
            max: options.authRateLimitMax,
            skipInTest: !options.enableRateLimitInTest,
          })
        )
      : authRouter;

  const activeDocumentRouter =
    options.enableRateLimitInTest || options.uploadRateLimitMax !== undefined
      ? createDocumentRouter(
          createUploadRateLimiter({
            max: options.uploadRateLimitMax,
            skipInTest: !options.enableRateLimitInTest,
          })
        )
      : documentRouter;

  const activeAuditRouter =
    options.enableRateLimitInTest || options.auditVerifyRateLimitMax !== undefined
      ? createAuditRouter(
          createAuditVerifyRateLimiter({
            max: options.auditVerifyRateLimitMax,
            skipInTest: !options.enableRateLimitInTest,
          })
        )
      : auditRouter;

  app.use('/api', activeApiLimiter);

  app.get('/api/health', (_req, res) => {
    res.status(200).json({ status: 'ok' });
  });

  app.use('/api/auth', activeAuthRouter);
  app.use('/api/documents', activeDocumentRouter);
  app.use('/api/permissions', permissionRouter);
  app.use('/api/audit-logs', activeAuditRouter);

  // 404 handler strictly for unknown /api/* routes (does not interfere with SPA fallback)
  app.use('/api', (_req, res) => {
    res.status(404).json({
      error: 'API endpoint not found.',
      code: 'ENDPOINT_NOT_FOUND',
    });
  });

  app.use(errorHandler);

  return app;
}
