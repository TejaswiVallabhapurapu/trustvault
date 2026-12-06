import { Router } from 'express';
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

export const authRouter = Router();

authRouter.post('/register', authRateLimiter, verifyOriginHeader, registerController);
authRouter.post('/login', authRateLimiter, verifyOriginHeader, loginController);
authRouter.post('/logout', requireAuth, requireCsrf, logoutController);
authRouter.get('/me', requireAuth, meController);
authRouter.patch('/profile', requireAuth, requireCsrf, updateProfileController);
authRouter.post('/change-password', requireAuth, requireCsrf, changePasswordController);
authRouter.get('/dashboard', requireAuth, dashboardController);
