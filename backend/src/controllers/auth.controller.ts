import type { NextFunction, Request, Response } from 'express';
import {
  clearSessionCookie,
  setSessionCookie,
} from '../middleware/auth.middleware.js';
import {
  changeUserPassword,
  getUserDashboardStats,
  loginUser,
  logoutSession,
  registerUser,
  updateUserProfile,
} from '../services/auth.service.js';
import { listUserAuditLogs } from '../services/audit.service.js';
import {
  changePasswordSchema,
  loginSchema,
  registerSchema,
  updateProfileSchema,
} from '../validators/schemas.js';

export async function registerController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const parsed = registerSchema.parse(req.body);
    const result = await registerUser({
      ...parsed,
      userAgent: req.get('user-agent'),
      ipAddress: req.ip,
    });

    setSessionCookie(req, res, result.sessionToken, result.expiresAt);
    res.status(201).json({
      user: result.user,
      csrfToken: result.csrfToken,
    });
  } catch (err) {
    next(err);
  }
}

export async function loginController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const parsed = loginSchema.parse(req.body);
    const result = await loginUser({
      ...parsed,
      userAgent: req.get('user-agent'),
      ipAddress: req.ip,
    });

    setSessionCookie(req, res, result.sessionToken, result.expiresAt);
    res.status(200).json({
      user: result.user,
      csrfToken: result.csrfToken,
    });
  } catch (err) {
    next(err);
  }
}

export async function logoutController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (req.auth) {
      await logoutSession(req.auth.session.id, req.auth.user.id);
    }
    clearSessionCookie(req, res);
    res.status(200).json({ loggedOut: true });
  } catch (err) {
    next(err);
  }
}

export async function meController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      user: req.auth!.user,
      csrfToken: req.auth!.session.csrfToken,
      sessionExpiresAt: req.auth!.session.expiresAt.toISOString(),
    });
  } catch (err) {
    next(err);
  }
}

export async function updateProfileController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const parsed = updateProfileSchema.parse(req.body);
    const user = await updateUserProfile(req.auth!.user.id, parsed.name);
    res.status(200).json({ user });
  } catch (err) {
    next(err);
  }
}

export async function changePasswordController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const parsed = changePasswordSchema.parse(req.body);
    const rotated = await changeUserPassword(
      req.auth!.user.id,
      req.auth!.session.id,
      parsed.currentPassword,
      parsed.newPassword,
      {
        userAgent: req.get('user-agent'),
        ipAddress: req.ip,
      }
    );
    setSessionCookie(req, res, rotated.sessionToken, rotated.expiresAt);
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      updated: true,
      csrfToken: rotated.csrfToken,
      sessionExpiresAt: rotated.expiresAt.toISOString(),
    });
  } catch (err) {
    next(err);
  }
}

export async function dashboardController(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const [stats, recentActivity] = await Promise.all([
      getUserDashboardStats(req.auth!.user.id),
      listUserAuditLogs(req.auth!.user.id, { limit: 12 }),
    ]);

    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      stats,
      recentActivity,
    });
  } catch (err) {
    next(err);
  }
}
