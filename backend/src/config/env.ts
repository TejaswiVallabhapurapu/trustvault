import dotenv from 'dotenv';
import path from 'path';

dotenv.config();

const defaultDbPath = path.resolve(process.cwd(), 'backend/prisma/dev.db');
if (!process.env.DATABASE_URL) {
  process.env.DATABASE_URL = `file:${defaultDbPath}`;
}

const isTest = process.env.NODE_ENV === 'test' || Boolean(process.env.VITEST);

export const env = {
  nodeEnv: process.env.NODE_ENV || 'development',
  isTest,
  port: Number(process.env.PORT || 3000),
  backendPort: Number(process.env.BACKEND_PORT || 4000),
  sessionCookieName: process.env.SESSION_COOKIE_NAME || 'tv_session',
  sessionTtlMs: Number(process.env.SESSION_TTL_HOURS || 24) * 60 * 60 * 1000,
  bcryptRounds: isTest ? 4 : Math.max(10, Number(process.env.BCRYPT_ROUNDS || 12)),
  maxFileSizeBytes: Number(process.env.MAX_FILE_SIZE_BYTES || 10 * 1024 * 1024),
  storageDir: path.resolve(process.cwd(), process.env.STORAGE_DIR || 'backend/storage'),
  corsOrigins: (process.env.CORS_ORIGIN || 'http://localhost:3000,http://localhost:5173')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean),
};
