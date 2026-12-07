import bcrypt from 'bcryptjs';
import { env } from '../config/env.js';
import { prisma } from '../config/prisma.js';
import { AppError } from '../utils/errors.js';
import { generateSecureToken, sha256Hex } from '../utils/hash.js';
import {
  AuditEventType,
  appendAuditLog,
  appendAuditLogTx,
  withAuditWriteLock,
} from './audit.service.js';

// Dynamically generated dummy bcrypt hash matching env.bcryptRounds so unknown-email logins
// perform the exact same bcrypt work factor as registered user password verifications.
const DUMMY_PASSWORD_HASH = bcrypt.hashSync(
  'trustvault-dummy-password-timing-equalizer-v1',
  env.bcryptRounds
);

export function getDummyPasswordHash(): string {
  return DUMMY_PASSWORD_HASH;
}

export interface SafeUser {
  id: string;
  email: string;
  name: string;
  createdAt: string;
  updatedAt: string;
}

export function toSafeUser(user: {
  id: string;
  email: string;
  name: string;
  createdAt: Date;
  updatedAt: Date;
}): SafeUser {
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    createdAt: user.createdAt.toISOString(),
    updatedAt: user.updatedAt.toISOString(),
  };
}

export async function registerUser(input: {
  name: string;
  email: string;
  password: string;
  userAgent?: string;
  ipAddress?: string;
}) {
  const normalizedEmail = input.email.trim().toLowerCase();

  const existing = await prisma.user.findUnique({
    where: { email: normalizedEmail },
    select: { id: true },
  });

  if (existing) {
    throw new AppError(409, 'EMAIL_EXISTS', 'An account with this email address already exists.');
  }

  const passwordHash = await bcrypt.hash(input.password, env.bcryptRounds);
  const rawToken = generateSecureToken(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfToken = generateSecureToken(24);
  const expiresAt = new Date(Date.now() + env.sessionTtlMs);

  const result = await withAuditWriteLock(() =>
    prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: {
          name: input.name.trim(),
          email: normalizedEmail,
          passwordHash,
        },
      });

      const session = await tx.session.create({
        data: {
          userId: user.id,
          tokenHash,
          csrfToken,
          userAgent: input.userAgent?.slice(0, 255) || null,
          ipAddress: input.ipAddress?.slice(0, 64) || null,
          expiresAt,
        },
      });

      await appendAuditLogTx(tx, {
        actorId: user.id,
        eventType: AuditEventType.USER_REGISTER,
        metadata: {
          email: user.email,
        },
      });

      return { user, session };
    })
  );

  return {
    user: toSafeUser(result.user),
    sessionToken: rawToken,
    csrfToken: result.session.csrfToken,
    expiresAt: result.session.expiresAt,
  };
}

export async function loginUser(input: {
  email: string;
  password: string;
  userAgent?: string;
  ipAddress?: string;
}) {
  const normalizedEmail = input.email.trim().toLowerCase();
  const user = await prisma.user.findUnique({
    where: { email: normalizedEmail },
  });

  const hashToCheck = user ? user.passwordHash : DUMMY_PASSWORD_HASH;
  const passwordValid = await bcrypt.compare(input.password, hashToCheck);

  if (!user || !passwordValid) {
    await appendAuditLog({
      actorId: user?.id ?? null,
      eventType: AuditEventType.LOGIN_FAILURE,
      metadata: {
        email: normalizedEmail,
        reason: user ? 'INVALID_PASSWORD' : 'UNKNOWN_EMAIL',
      },
    });
    throw new AppError(401, 'INVALID_CREDENTIALS', 'Invalid email or password.');
  }

  const rawToken = generateSecureToken(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfToken = generateSecureToken(24);
  const expiresAt = new Date(Date.now() + env.sessionTtlMs);

  const session = await withAuditWriteLock(() =>
    prisma.$transaction(async (tx) => {
      const createdSession = await tx.session.create({
        data: {
          userId: user.id,
          tokenHash,
          csrfToken,
          userAgent: input.userAgent?.slice(0, 255) || null,
          ipAddress: input.ipAddress?.slice(0, 64) || null,
          expiresAt,
        },
      });

      await appendAuditLogTx(tx, {
        actorId: user.id,
        eventType: AuditEventType.LOGIN_SUCCESS,
        metadata: {
          email: user.email,
          sessionId: createdSession.id,
        },
      });

      return createdSession;
    })
  );

  return {
    user: toSafeUser(user),
    sessionToken: rawToken,
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
  };
}

export async function logoutSession(sessionId: string, userId: string) {
  await withAuditWriteLock(() =>
    prisma.$transaction(async (tx) => {
      await tx.session.updateMany({
        where: { id: sessionId, userId, revokedAt: null },
        data: { revokedAt: new Date() },
      });

      await appendAuditLogTx(tx, {
        actorId: userId,
        eventType: AuditEventType.LOGOUT,
        metadata: { sessionId },
      });
    })
  );
}

export async function validateSessionToken(rawToken: string) {
  if (!rawToken || typeof rawToken !== 'string' || rawToken.length < 32) {
    return null;
  }
  const tokenHash = sha256Hex(rawToken);
  const session = await prisma.session.findUnique({
    where: { tokenHash },
    include: { user: true },
  });

  if (!session || session.revokedAt !== null) {
    return null;
  }

  if (session.expiresAt.getTime() <= Date.now()) {
    return null;
  }

  return {
    session: {
      id: session.id,
      userId: session.userId,
      csrfToken: session.csrfToken,
      expiresAt: session.expiresAt,
    },
    user: toSafeUser(session.user),
  };
}

export async function updateUserProfile(userId: string, name: string) {
  const updated = await withAuditWriteLock(() =>
    prisma.$transaction(async (tx) => {
      const user = await tx.user.update({
        where: { id: userId },
        data: { name: name.trim() },
      });

      await appendAuditLogTx(tx, {
        actorId: userId,
        eventType: AuditEventType.PROFILE_UPDATE,
        metadata: { name: user.name },
      });

      return user;
    })
  );

  return toSafeUser(updated);
}

export async function changeUserPassword(
  userId: string,
  currentSessionId: string,
  currentPassword: string,
  newPassword: string
) {
  const user = await prisma.user.findUnique({ where: { id: userId } });
  if (!user) {
    throw new AppError(404, 'USER_NOT_FOUND', 'Account not found.');
  }

  const valid = await bcrypt.compare(currentPassword, user.passwordHash);
  if (!valid) {
    throw new AppError(400, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect.');
  }

  const newHash = await bcrypt.hash(newPassword, env.bcryptRounds);

  await withAuditWriteLock(() =>
    prisma.$transaction(async (tx) => {
      await tx.user.update({
        where: { id: userId },
        data: { passwordHash: newHash },
      });

      // Revoke all other active sessions on password change
      await tx.session.updateMany({
        where: {
          userId,
          id: { not: currentSessionId },
          revokedAt: null,
        },
        data: { revokedAt: new Date() },
      });

      await appendAuditLogTx(tx, {
        actorId: userId,
        eventType: AuditEventType.PASSWORD_CHANGE,
        metadata: { revokedOtherSessions: true },
      });
    })
  );
}

export async function getUserDashboardStats(userId: string) {
  const [totalUploaded, activeSharedByMeCount, sharedWithMeCount, activeSessionsCount] =
    await Promise.all([
      prisma.document.count({ where: { ownerId: userId } }),
      prisma.documentPermission.count({
        where: { ownerId: userId, revokedAt: null },
      }),
      prisma.documentPermission.count({
        where: { recipientId: userId, revokedAt: null },
      }),
      prisma.session.count({
        where: {
          userId,
          revokedAt: null,
          expiresAt: { gt: new Date() },
        },
      }),
    ]);

  return {
    totalUploaded,
    sharedByMe: activeSharedByMeCount,
    sharedWithMe: sharedWithMeCount,
    activeSessions: activeSessionsCount,
  };
}
