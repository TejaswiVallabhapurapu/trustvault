import path from 'path';
import { AppError } from './errors.js';

interface AllowedFileRule {
  mimeTypes: string[];
  canonicalMime: string;
  magicCheck?: (buf: Buffer) => boolean;
}

const ALLOWED_EXTENSIONS: Record<string, AllowedFileRule> = {
  '.pdf': {
    mimeTypes: ['application/pdf'],
    canonicalMime: 'application/pdf',
    magicCheck: (buf) => buf.length >= 5 && buf.subarray(0, 5).toString('ascii') === '%PDF-',
  },
  '.txt': {
    mimeTypes: ['text/plain'],
    canonicalMime: 'text/plain',
  },
  '.md': {
    mimeTypes: ['text/markdown', 'text/plain', 'application/octet-stream'],
    canonicalMime: 'text/markdown',
  },
  '.csv': {
    mimeTypes: ['text/csv', 'text/plain', 'application/vnd.ms-excel'],
    canonicalMime: 'text/csv',
  },
  '.json': {
    mimeTypes: ['application/json', 'text/plain'],
    canonicalMime: 'application/json',
  },
  '.png': {
    mimeTypes: ['image/png'],
    canonicalMime: 'image/png',
    magicCheck: (buf) =>
      buf.length >= 8 &&
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47,
  },
  '.jpg': {
    mimeTypes: ['image/jpeg'],
    canonicalMime: 'image/jpeg',
    magicCheck: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
  },
  '.jpeg': {
    mimeTypes: ['image/jpeg'],
    canonicalMime: 'image/jpeg',
    magicCheck: (buf) => buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff,
  },
  '.webp': {
    mimeTypes: ['image/webp'],
    canonicalMime: 'image/webp',
    magicCheck: (buf) =>
      buf.length >= 12 &&
      buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
      buf.subarray(8, 12).toString('ascii') === 'WEBP',
  },
  '.docx': {
    mimeTypes: ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'],
    canonicalMime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    magicCheck: (buf) => buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04,
  },
  '.xlsx': {
    mimeTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
    canonicalMime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    magicCheck: (buf) => buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04,
  },
};

export const SUPPORTED_EXTENSIONS = Object.keys(ALLOWED_EXTENSIONS);

export function validateUploadedFile(
  originalName: string,
  mimeType: string,
  buffer: Buffer,
  maxSizeBytes: number
): { safeOriginalName: string; extension: string; canonicalMime: string } {
  if (!originalName || typeof originalName !== 'string') {
    throw new AppError(400, 'INVALID_FILENAME', 'A valid filename is required.');
  }

  // Strictly reject path traversal patterns and null bytes in original filenames
  if (
    originalName.includes('\0') ||
    originalName.includes('..') ||
    originalName.includes('/') ||
    originalName.includes('\\')
  ) {
    throw new AppError(400, 'PATH_TRAVERSAL_REJECTED', 'Filename contains prohibited path traversal characters.');
  }

  const trimmedName = originalName.trim();
  if (trimmedName.length === 0 || trimmedName.length > 200) {
    throw new AppError(400, 'INVALID_FILENAME_LENGTH', 'Filename must be between 1 and 200 characters.');
  }

  if (!buffer || buffer.length === 0) {
    throw new AppError(400, 'EMPTY_FILE', 'Uploaded file cannot be empty.');
  }

  if (buffer.length > maxSizeBytes) {
    throw new AppError(
      413,
      'FILE_TOO_LARGE',
      `File exceeds the maximum allowed size of ${Math.round(maxSizeBytes / (1024 * 1024))} MB.`
    );
  }

  const ext = path.extname(trimmedName).toLowerCase();
  const rule = ALLOWED_EXTENSIONS[ext];
  if (!rule) {
    throw new AppError(
      400,
      'UNSUPPORTED_FILE_TYPE',
      `File extension "${ext || 'none'}" is not permitted. Allowed types: ${SUPPORTED_EXTENSIONS.join(', ')}.`
    );
  }

  const normalizedMime = (mimeType || '').split(';')[0].trim().toLowerCase();
  if (!rule.mimeTypes.includes(normalizedMime)) {
    throw new AppError(
      400,
      'MIME_TYPE_MISMATCH',
      `MIME type "${normalizedMime || 'unknown'}" does not match allowed types for ${ext}.`
    );
  }

  if (rule.magicCheck && !rule.magicCheck(buffer)) {
    throw new AppError(
      400,
      'FILE_SIGNATURE_MISMATCH',
      `File contents do not match the expected binary signature for ${ext}.`
    );
  }

  // Strip any ASCII control chars from display name
  const safeOriginalName = trimmedName.replace(/[\x00-\x1f\x7f]/g, '');

  return {
    safeOriginalName,
    extension: ext,
    canonicalMime: rule.canonicalMime,
  };
}

export function sanitizeContentDispositionFilename(filename: string): string {
  return filename.replace(/["\\\r\n]/g, '_');
}
