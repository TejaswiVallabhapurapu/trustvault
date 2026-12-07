import rateLimit from 'express-rate-limit';
import { env } from '../config/env.js';

export interface RateLimiterOptions {
  windowMs?: number;
  max?: number;
  skipInTest?: boolean;
}

export function createAuthRateLimiter(options: RateLimiterOptions = {}) {
  const skipInTest = options.skipInTest ?? true;
  return rateLimit({
    windowMs: options.windowMs ?? 15 * 60 * 1000,
    max: options.max ?? (env.isTest && skipInTest ? 10000 : 30),
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => env.isTest && skipInTest,
    validate: {
      trustProxy: true,
      // Allow spoofed X-Forwarded-For headers to be safely ignored when trust proxy is disabled
      xForwardedForHeader: false,
    },
    message: {
      error: 'Too many authentication attempts. Please wait a few minutes before retrying.',
      code: 'RATE_LIMIT_EXCEEDED',
    },
  });
}

export function createApiRateLimiter(options: RateLimiterOptions = {}) {
  const skipInTest = options.skipInTest ?? true;
  return rateLimit({
    windowMs: options.windowMs ?? 15 * 60 * 1000,
    max: options.max ?? (env.isTest && skipInTest ? 10000 : 400),
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => env.isTest && skipInTest,
    validate: {
      trustProxy: true,
      xForwardedForHeader: false,
    },
    message: {
      error: 'Too many requests. Please slow down and try again shortly.',
      code: 'RATE_LIMIT_EXCEEDED',
    },
  });
}

export const authRateLimiter = createAuthRateLimiter();
export const apiRateLimiter = createApiRateLimiter();
