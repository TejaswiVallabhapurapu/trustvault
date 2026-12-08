import { z } from 'zod';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const MAX_PASSWORD_INPUT_LENGTH = 128;
const BCRYPT_MAX_PASSWORD_BYTES = 72;

function isWithinBcryptByteLimit(value: string): boolean {
  return Buffer.byteLength(value, 'utf8') <= BCRYPT_MAX_PASSWORD_BYTES;
}

export const registerSchema = z.object({
  name: z
    .string()
    .trim()
    .min(2, 'Full name must be at least 2 characters.')
    .max(80, 'Full name must be 80 characters or fewer.'),
  email: z
    .string()
    .trim()
    .toLowerCase()
    .email('Enter a valid email address.')
    .max(160, 'Email address is too long.'),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters.')
    .max(MAX_PASSWORD_INPUT_LENGTH, `Password must be ${MAX_PASSWORD_INPUT_LENGTH} characters or fewer.`)
    .refine(
      isWithinBcryptByteLimit,
      `Password must be ${BCRYPT_MAX_PASSWORD_BYTES} UTF-8 bytes or fewer.`
    )
    .regex(/[A-Za-z]/, 'Password must include at least one letter.')
    .regex(/[0-9]/, 'Password must include at least one number.'),
});

export const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email('Enter a valid email address.'),
  password: z
    .string()
    .min(1, 'Password is required.')
    .max(
      MAX_PASSWORD_INPUT_LENGTH,
      `Password must be ${MAX_PASSWORD_INPUT_LENGTH} characters or fewer.`
    ),
});

export const updateProfileSchema = z.object({
  name: z
    .string()
    .trim()
    .min(2, 'Full name must be at least 2 characters.')
    .max(80, 'Full name must be 80 characters or fewer.'),
});

export const changePasswordSchema = z.object({
  currentPassword: z
    .string()
    .min(1, 'Current password is required.')
    .max(
      MAX_PASSWORD_INPUT_LENGTH,
      `Current password must be ${MAX_PASSWORD_INPUT_LENGTH} characters or fewer.`
    ),
  newPassword: z
    .string()
    .min(8, 'New password must be at least 8 characters.')
    .max(
      MAX_PASSWORD_INPUT_LENGTH,
      `New password must be ${MAX_PASSWORD_INPUT_LENGTH} characters or fewer.`
    )
    .refine(
      isWithinBcryptByteLimit,
      `New password must be ${BCRYPT_MAX_PASSWORD_BYTES} UTF-8 bytes or fewer.`
    )
    .regex(/[A-Za-z]/, 'New password must include at least one letter.')
    .regex(/[0-9]/, 'New password must include at least one number.'),
});

export const permissionLevelSchema = z.enum(['VIEW', 'DOWNLOAD']);

export const shareDocumentSchema = z.object({
  recipientEmail: z.string().trim().toLowerCase().email('Enter a valid recipient email address.'),
  permission: permissionLevelSchema,
});

export const updatePermissionSchema = z.object({
  permission: permissionLevelSchema,
});

export const documentDescriptionSchema = z
  .string()
  .trim()
  .max(500, 'Description must be 500 characters or fewer.')
  .optional();

export function assertValidUuid(value: string, label = 'Resource ID'): string {
  if (
    !value ||
    value.includes('..') ||
    value.includes('/') ||
    value.includes('\\') ||
    value.includes('\0') ||
    !UUID_REGEX.test(value)
  ) {
    throw new Error(`INVALID_UUID:${label}`);
  }
  return value;
}
