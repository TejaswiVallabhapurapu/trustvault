import { Router, type RequestHandler } from 'express';
import {
  changePasswordController,
  dashboardController,
  loginController,
  logoutController,
  meController,
  registerController,
  updateProfileController,
} from '../controllers/auth.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireCsrf, verifyOriginHeader } from '../middleware/csrf.middleware.js';
import { authRateLimiter } from '../middleware/rateLimit.middleware.js';

export function createAuthRouter(rateLimiter: RequestHandler = authRateLimiter): Router {
  const router = Router();

  router.post('/register', rateLimiter, verifyOriginHeader, registerController);
  router.post('/login', rateLimiter, verifyOriginHeader, loginController);
  router.post('/logout', requireAuth, requireCsrf, logoutController);
  router.get('/me', requireAuth, meController);
  router.patch('/profile', requireAuth, requireCsrf, updateProfileController);
  router.post(
    '/change-password',
    requireAuth,
    requireCsrf,
    rateLimiter,
    changePasswordController
  );
  router.get('/dashboard', requireAuth, dashboardController);

  return router;
}

export const authRouter = createAuthRouter();
