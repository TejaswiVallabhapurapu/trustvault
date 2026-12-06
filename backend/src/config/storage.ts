import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { env } from './env.js';
import { AppError } from '../utils/errors.js';

export function getStorageDir(): string {
  const dir = path.resolve(process.env.STORAGE_DIR || env.storageDir);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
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
  const sha256Checksum = crypto.createHash('sha256').update(buffer).digest('hex');

  await fs.promises.writeFile(destinationPath, buffer, { mode: 0o600 });
  return { storageName, sha256Checksum };
}

export async function readPrivateFile(storageName: string): Promise<Buffer> {
  const targetPath = resolveSafeStoragePath(storageName);
  try {
    return await fs.promises.readFile(targetPath);
  } catch {
    throw new AppError(404, 'FILE_MISSING', 'Stored document content could not be retrieved.');
  }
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
