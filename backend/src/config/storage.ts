import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { env } from './env.js';
import { AppError } from '../utils/errors.js';
import { constantTimeEqual, sha256Hex } from '../utils/hash.js';

export type FileIntegrityFailureReason =
  | 'INVALID_STORAGE_PATH'
  | 'STORAGE_FILE_MISSING'
  | 'STORAGE_FILE_UNREADABLE'
  | 'CHECKSUM_MISMATCH';

export type VerifiedFileReadResult =
  | { ok: true; buffer: Buffer; actualSha256: string }
  | { ok: false; reason: FileIntegrityFailureReason; actualSha256?: string };

const UUID_STORAGE_FILE_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[a-z0-9]{1,10}$/i;

/**
 * Safely tightens POSIX permissions on a non-symlink file or directory without
 * crashing on platforms/mounts where chmod is unsupported (e.g., Windows, read-only FS).
 */
export function enforceRestrictivePosixMode(targetPath: string, mode: number): boolean {
  if (process.platform === 'win32') {
    return false;
  }

  try {
    const stat = fs.lstatSync(targetPath);
    if (stat.isSymbolicLink()) {
      return false;
    }
    if ((stat.mode & 0o777) !== mode) {
      fs.chmodSync(targetPath, mode);
    }
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT' || code === 'EPERM' || code === 'EROFS' || code === 'ENOTSUP') {
      return false;
    }
    throw err;
  }
}

export function hardenStoragePermissions(storageDirPath?: string): string {
  const dir = path.resolve(storageDirPath || process.env.STORAGE_DIR || env.storageDir);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  enforceRestrictivePosixMode(dir, 0o700);

  if (process.platform !== 'win32') {
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        if (entry.isFile() && !entry.isSymbolicLink() && UUID_STORAGE_FILE_RE.test(entry.name)) {
          enforceRestrictivePosixMode(path.join(dir, entry.name), 0o600);
        }
      }
    } catch {
      // Directory listing failure will surface naturally on file operations
    }
  }

  return dir;
}

export function getStorageDir(): string {
  const dir = path.resolve(process.env.STORAGE_DIR || env.storageDir);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  enforceRestrictivePosixMode(dir, 0o700);
  return dir;
}

/**
 * Resolves a stored filename safely inside the private storage directory.
 * Rejects any path separators, traversal segments, or null bytes.
 */
export function resolveSafeStoragePath(storageName: string): string {
  if (
    !storageName ||
    storageName.includes('\0') ||
    storageName.includes('..') ||
    storageName.includes('/') ||
    storageName.includes('\\') ||
    path.basename(storageName) !== storageName
  ) {
    throw new AppError(400, 'INVALID_STORAGE_PATH', 'Invalid file path rejected.');
  }

  const baseDir = getStorageDir();
  const resolvedPath = path.resolve(baseDir, storageName);

  if (!resolvedPath.startsWith(baseDir + path.sep)) {
    throw new AppError(400, 'PATH_TRAVERSAL_BLOCKED', 'Path traversal attempt blocked.');
  }

  return resolvedPath;
}

export async function writePrivateFile(
  buffer: Buffer,
  safeExtension: string
): Promise<{ storageName: string; sha256Checksum: string }> {
  const cleanExt = safeExtension.toLowerCase();
  if (!/^\.[a-z0-9]{1,10}$/.test(cleanExt)) {
    throw new AppError(400, 'INVALID_EXTENSION', 'Unsupported file extension.');
  }

  const storageName = `${crypto.randomUUID()}${cleanExt}`;
  const destinationPath = resolveSafeStoragePath(storageName);
  const sha256Checksum = sha256Hex(buffer);

  await fs.promises.writeFile(destinationPath, buffer, { mode: 0o600 });
  return { storageName, sha256Checksum };
}

/**
 * Reads a private file from disk and verifies its SHA-256 digest before returning any bytes.
 * Never leaks internal storage paths or unverified file contents on error.
 */
export async function readAndVerifyPrivateFile(
  storageName: string,
  expectedSha256: string
): Promise<VerifiedFileReadResult> {
  let targetPath: string;
  try {
    targetPath = resolveSafeStoragePath(storageName);
  } catch {
    return { ok: false, reason: 'INVALID_STORAGE_PATH' };
  }

  let buffer: Buffer;
  try {
    buffer = await fs.promises.readFile(targetPath);
  } catch (error: unknown) {
    const err = error as NodeJS.ErrnoException;
    if (err.code === 'ENOENT') {
      return { ok: false, reason: 'STORAGE_FILE_MISSING' };
    }
    return { ok: false, reason: 'STORAGE_FILE_UNREADABLE' };
  }

  const actualSha256 = sha256Hex(buffer);
  const normalizedExpected = typeof expectedSha256 === 'string' ? expectedSha256.trim().toLowerCase() : '';

  if (!/^[a-f0-9]{64}$/.test(normalizedExpected) || !constantTimeEqual(actualSha256, normalizedExpected)) {
    return {
      ok: false,
      reason: 'CHECKSUM_MISMATCH',
      actualSha256,
    };
  }

  return {
    ok: true,
    buffer,
    actualSha256,
  };
}

export async function deletePrivateFile(storageName: string): Promise<void> {
  const targetPath = resolveSafeStoragePath(storageName);
  try {
    await fs.promises.unlink(targetPath);
  } catch (error: unknown) {
    const err = error as NodeJS.ErrnoException;
    if (err.code !== 'ENOENT') {
      throw error;
    }
  }
}
