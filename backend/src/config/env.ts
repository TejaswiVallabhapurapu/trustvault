import dotenv from 'dotenv';
import net from 'net';
import path from 'path';

dotenv.config();

const defaultDbPath = path.resolve(process.cwd(), 'backend/prisma/dev.db');
if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = `file:${defaultDbPath}`;
}

const isTest = process.env.NODE_ENV === 'test' || Boolean(process.env.VITEST);
const nodeEnv = process.env.NODE_ENV || 'development';

const NAMED_PROXY_SUBNETS = new Set(['loopback', 'linklocal', 'uniquelocal']);
const MAX_TRUST_PROXY_HOPS = 10;

/**
 * Strips optional IPv6 square brackets (e.g. "[::1]" -> "::1").
 */
function stripIpv6Brackets(value: string): string {
  const trimmed = value.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

/**
 * Accurately recognizes IPv4/IPv6 loopback hostnames and URLs, including bracketed IPv6 "[::1]".
 */
export function isLoopbackHost(hostOrUrl: string): boolean {
  const trimmed = hostOrUrl.trim();
  if (!trimmed) return false;

  let host = trimmed;
  if (trimmed.includes('://')) {
    try {
      host = new URL(trimmed).hostname;
    } catch {
      return false;
    }
  }

  const unbracketed = stripIpv6Brackets(host).toLowerCase();
  if (unbracketed === 'localhost' || unbracketed === '::1') {
    return true;
  }

  // Handle IPv4-mapped IPv6 loopback (::ffff:127.0.0.1) and 127.0.0.0/8
  if (unbracketed.startsWith('::ffff:')) {
    const mapped = unbracketed.slice('::ffff:'.length);
    if (net.isIP(mapped) === 4 && mapped.startsWith('127.')) {
      return true;
    }
  }

  if (net.isIP(unbracketed) === 4 && unbracketed.startsWith('127.')) {
    return true;
  }

  return false;
}

/**
 * Strictly validates a single IPv4/IPv6 address or CIDR range using Node's net.isIP().
 * Returns normalized token (with IPv6 brackets removed) or null if invalid.
 */
function parseValidIpOrCidr(token: string): string | null {
  const trimmed = token.trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    const ip = stripIpv6Brackets(trimmed);
    return net.isIP(ip) !== 0 ? ip : null;
  }

  // Reject multiple slashes
  if (trimmed.indexOf('/', slashIdx + 1) !== -1) {
    return null;
  }

  const ipPart = stripIpv6Brackets(trimmed.slice(0, slashIdx));
  const prefixPart = trimmed.slice(slashIdx + 1);
  if (!/^\d+$/.test(prefixPart)) {
    return null;
  }

  const ipVersion = net.isIP(ipPart);
  if (ipVersion === 0) {
    return null;
  }

  const prefix = Number.parseInt(prefixPart, 10);
  const maxPrefix = ipVersion === 4 ? 32 : 128;
  // Reject /0 catch-all CIDRs (e.g. 0.0.0.0/0, ::/0) because they trust every IP address
  if (!Number.isSafeInteger(prefix) || prefix < 1 || prefix > maxPrefix) {
    return null;
  }

  return `${ipPart}/${prefix}`;
}

/**
 * Resolves the Express `trust proxy` setting strictly from explicit TRUST_PROXY configuration.
 * - Defaults to `false` when TRUST_PROXY is unset or empty (never inferred from APP_URL).
 * - Rejects boolean 'true', invalid hop counts, and malformed IP/CIDR entries at startup.
 * - Supports:
 *   - 'false' / '0' / 'off' / 'no' -> false
 *   - Explicit hop counts 1..10
 *   - Named Express subnets: 'loopback', 'linklocal', 'uniquelocal'
 *   - Comma-separated valid IPv4/IPv6 addresses or CIDR ranges (validated via net.isIP)
 */
export function parseTrustProxy(rawValue?: string): boolean | number | string {
  if (rawValue === undefined) {
    return false;
  }

  const trimmed = rawValue.trim();
  if (trimmed.length === 0) {
    return false;
  }

  const lowered = trimmed.toLowerCase();
  if (lowered === 'false' || lowered === '0' || lowered === 'off' || lowered === 'no') {
    return false;
  }

  if (lowered === 'true') {
    throw new Error(
      'Invalid TRUST_PROXY configuration: boolean "true" is prohibited. Specify an explicit hop count (1-10), subnet ("loopback"), or IP/CIDR list.'
    );
  }

  if (/^-?\d+$/.test(lowered)) {
    const hops = Number.parseInt(lowered, 10);
    if (!Number.isSafeInteger(hops) || hops < 1 || hops > MAX_TRUST_PROXY_HOPS) {
      throw new Error(
        `Invalid TRUST_PROXY hop count "${rawValue}": must be an integer between 1 and ${MAX_TRUST_PROXY_HOPS} (or "false"/"0" to disable).`
      );
    }
    return hops;
  }

  const rawTokens = trimmed.split(',');
  const normalizedTokens: string[] = [];

  for (const part of rawTokens) {
    const token = part.trim();
    if (!token) {
      throw new Error(`Invalid TRUST_PROXY configuration "${rawValue}": empty proxy entry.`);
    }

    const tokenLower = token.toLowerCase();
    if (NAMED_PROXY_SUBNETS.has(tokenLower)) {
      normalizedTokens.push(tokenLower);
      continue;
    }

    const validIpOrCidr = parseValidIpOrCidr(token);
    if (!validIpOrCidr) {
      throw new Error(
        `Invalid TRUST_PROXY entry "${token}": must be a valid hop count (1-${MAX_TRUST_PROXY_HOPS}), named subnet (loopback/linklocal/uniquelocal), or valid IP/CIDR address.`
      );
    }

    normalizedTokens.push(validIpOrCidr);
  }

  if (normalizedTokens.length === 0) {
    return false;
  }

  return normalizedTokens.join(', ');
}

export const AI_STUDIO_PREVIEW_ORIGIN = 'https://aistudio.google.com';
const AI_STUDIO_PREVIEW_HOST_RE = /^ais-(?:dev|pre)-[a-z0-9-]+\.[a-z0-9-]+\.run\.app$/i;

export interface FrameAncestorsContext {
  nodeEnv?: string;
  appletId?: string;
  appUrl?: string;
}

/**
 * Identifies the non-production Google AI Studio embedded preview runtime.
 * Standalone production deployments (NODE_ENV=production), tests, localhost, and generic
 * Cloud Run deployments always return false so they default strictly to `'self'`.
 */
export function isAiStudioPreviewEnvironment(context: FrameAncestorsContext = {}): boolean {
  const effectiveNodeEnv = context.nodeEnv ?? 'production';
  if (effectiveNodeEnv === 'production' || effectiveNodeEnv === 'test') {
    return false;
  }

  const appletId = context.appletId?.trim();
  const appUrl = context.appUrl?.trim();
  if (!appletId || !appUrl) {
    return false;
  }

  try {
    const parsed = new URL(appUrl);
    return parsed.protocol === 'https:' && AI_STUDIO_PREVIEW_HOST_RE.test(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * Resolves CSP `frame-ancestors` from explicit CSP_FRAME_ANCESTORS configuration.
 * - Explicit CSP_FRAME_ANCESTORS always takes precedence and rejects wildcards (`*`, `https://*.domain`),
 *   header-injection characters, and invalid origins.
 * - When unset/empty, standalone and production deployments default strictly to `'self'`.
 * - Only inside a verified non-production AI Studio embedded preview runtime (APPLET_ID + ais-dev-/ais-pre-
 *   Cloud Run APP_URL with NODE_ENV !== 'production') does the unset default allow `'self' https://aistudio.google.com`.
 */
export function resolveFrameAncestors(
  rawValue?: string,
  previewContext?: FrameAncestorsContext
): string {
  if (rawValue === undefined || rawValue.trim().length === 0) {
    if (previewContext && isAiStudioPreviewEnvironment(previewContext)) {
      return `'self' ${AI_STUDIO_PREVIEW_ORIGIN}`;
    }
    return "'self'";
  }

  if (/[\r\n;]/.test(rawValue)) {
    throw new Error('Invalid CSP_FRAME_ANCESTORS configuration: prohibited control or delimiter characters.');
  }

  const tokens = rawValue
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  if (tokens.length === 0) {
    if (previewContext && isAiStudioPreviewEnvironment(previewContext)) {
      return `'self' ${AI_STUDIO_PREVIEW_ORIGIN}`;
    }
    return "'self'";
  }

  if (tokens.includes("'none'")) {
    if (tokens.length > 1) {
      throw new Error("Invalid CSP_FRAME_ANCESTORS configuration: 'none' cannot be combined with other sources.");
    }
    return "'none'";
  }

  const validated: string[] = [];
  for (const token of tokens) {
    if (token === "'self'") {
      validated.push("'self'");
      continue;
    }

    if (token.includes('*')) {
      throw new Error(
        `Invalid CSP_FRAME_ANCESTORS token "${token}": wildcard origins are not permitted. Specify explicit origins.`
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(token);
    } catch {
      throw new Error(`Invalid CSP_FRAME_ANCESTORS origin "${token}".`);
    }

    const isHttps = parsed.protocol === 'https:';
    const isLocalHttp = parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname);
    if ((!isHttps && !isLocalHttp) || parsed.pathname !== '/' || parsed.search || parsed.hash) {
      throw new Error(
        `Invalid CSP_FRAME_ANCESTORS origin "${token}": must be an exact https:// origin (or http:// loopback origin).`
      );
    }

    validated.push(parsed.origin);
  }

  return validated.join(' ');
}

/**
 * Returns true ONLY when the resolved CSP frame-ancestors policy explicitly permits
 * cross-site embedding (e.g., verified AI Studio preview or explicit external origin
 * in CSP_FRAME_ANCESTORS). Standalone `'self'` and `'none'` policies return false.
 */
export function permitsCrossSiteEmbedding(frameAncestors: string = env.frameAncestors): boolean {
  const tokens = frameAncestors
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  return tokens.some((token) => token !== "'self'" && token !== "'none'");
}

export function parseBcryptRounds(
  rawValue?: string,
  options?: { isTest?: boolean }
): number {
  const testMode = options?.isTest ?? isTest;
  if (rawValue === undefined) {
    return testMode ? 4 : 12;
  }

  const trimmed = rawValue.trim();
  if (trimmed.length === 0 || !/^\d+$/.test(trimmed)) {
    throw new Error(
      `Invalid BCRYPT_ROUNDS "${rawValue}": must be a strict integer between 10 and 16.`
    );
  }

  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 10 || parsed > 16) {
    throw new Error(
      `Invalid BCRYPT_ROUNDS "${rawValue}": must be a strict integer between 10 and 16.`
    );
  }

  return testMode ? 4 : parsed;
}

const MIN_PORT = 1;
const MAX_PORT = 65535;
const MIN_SESSION_TTL_HOURS = 1;
const MAX_SESSION_TTL_HOURS = 720; // 30 days
const MIN_MAX_FILE_SIZE_BYTES = 1024; // 1 KiB
const MAX_MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024; // 100 MiB
const SESSION_COOKIE_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;

function parseStrictPositiveIntEnv(
  envName: string,
  rawValue: string | undefined,
  bounds: { defaultValue: number; min: number; max: number }
): number {
  if (rawValue === undefined) {
    return bounds.defaultValue;
  }

  const trimmed = rawValue.trim();
  if (trimmed.length === 0 || !/^\d+$/.test(trimmed)) {
    throw new Error(
      `Invalid ${envName} configuration: must be a positive integer between ${bounds.min} and ${bounds.max}.`
    );
  }

  const parsed = Number.parseInt(trimmed, 10);
  if (
    !Number.isFinite(parsed) ||
    !Number.isSafeInteger(parsed) ||
    parsed < bounds.min ||
    parsed > bounds.max
  ) {
    throw new Error(
      `Invalid ${envName} configuration: must be a positive integer between ${bounds.min} and ${bounds.max}.`
    );
  }

  return parsed;
}

export function parsePort(
  rawValue?: string,
  defaultValue = 3000,
  envName = 'PORT'
): number {
  return parseStrictPositiveIntEnv(envName, rawValue, {
    defaultValue,
    min: MIN_PORT,
    max: MAX_PORT,
  });
}

export function parseSessionTtlHours(rawValue?: string): number {
  return parseStrictPositiveIntEnv('SESSION_TTL_HOURS', rawValue, {
    defaultValue: 24,
    min: MIN_SESSION_TTL_HOURS,
    max: MAX_SESSION_TTL_HOURS,
  });
}

export function parseMaxFileSizeBytes(rawValue?: string): number {
  return parseStrictPositiveIntEnv('MAX_FILE_SIZE_BYTES', rawValue, {
    defaultValue: 10 * 1024 * 1024,
    min: MIN_MAX_FILE_SIZE_BYTES,
    max: MAX_MAX_FILE_SIZE_BYTES,
  });
}

export function parseSessionCookieName(rawValue?: string): string {
  if (rawValue === undefined) {
    return 'tv_session';
  }

  if (!SESSION_COOKIE_NAME_RE.test(rawValue)) {
    throw new Error(
      'Invalid SESSION_COOKIE_NAME configuration: must match ^[A-Za-z0-9_.-]{1,64}$.'
    );
  }

  return rawValue;
}

const defaultCorsOrigins =
  nodeEnv === 'production' ? '' : 'http://localhost:3000,http://localhost:5173';

export const env = {
  nodeEnv,
  isTest,
  port: parsePort(process.env.PORT, 3000, 'PORT'),
  backendPort: parsePort(process.env.BACKEND_PORT, 4000, 'BACKEND_PORT'),
  sessionCookieName: parseSessionCookieName(process.env.SESSION_COOKIE_NAME),
  sessionTtlMs: parseSessionTtlHours(process.env.SESSION_TTL_HOURS) * 60 * 60 * 1000,
  bcryptRounds: parseBcryptRounds(process.env.BCRYPT_ROUNDS),
  maxFileSizeBytes: parseMaxFileSizeBytes(process.env.MAX_FILE_SIZE_BYTES),
  storageDir: path.resolve(process.cwd(), process.env.STORAGE_DIR || 'backend/storage'),
  trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
  frameAncestors: resolveFrameAncestors(process.env.CSP_FRAME_ANCESTORS, {
    nodeEnv: isTest ? 'test' : nodeEnv,
    appletId: process.env.APPLET_ID,
    appUrl: process.env.APP_URL,
  }),
  corsOrigins: (process.env.CORS_ORIGIN !== undefined ? process.env.CORS_ORIGIN : defaultCorsOrigins)
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
};
