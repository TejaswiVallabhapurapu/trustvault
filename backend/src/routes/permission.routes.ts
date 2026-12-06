import { Router } from 'express';
import {
  revokePermissionController,
  updatePermissionController,
} from '../controllers/permission.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireCsrf } from '../middleware/csrf.middleware.js';

export const permissionRouter = Router();

permissionRouter.use(requireAuth);

permissionRouter.patch('/:id', requireCsrf, updatePermissionController);
permissionRouter.delete('/:id', requireCsrf, revokePermissionController);
