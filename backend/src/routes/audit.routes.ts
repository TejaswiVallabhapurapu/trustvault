import { Router, type RequestHandler } from 'express';
import {
  listAuditLogsController,
  rejectAuditMutationController,
  verifyAuditChainController,
} from '../controllers/audit.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { auditVerifyRateLimiter } from '../middleware/rateLimit.middleware.js';

export function createAuditRouter(
  verifyLimiter: RequestHandler = auditVerifyRateLimiter
): Router {
  const router = Router();

  router.use(requireAuth);

  router.get('/', listAuditLogsController);
  router.get('/verify', verifyLimiter, verifyAuditChainController);

  // Explicitly enforce append-only immutability on application APIs
  router.post('/', rejectAuditMutationController);
  router.put('/', rejectAuditMutationController);
  router.patch('/', rejectAuditMutationController);
  router.delete('/', rejectAuditMutationController);
  router.put('/:id', rejectAuditMutationController);
  router.patch('/:id', rejectAuditMutationController);
  router.delete('/:id', rejectAuditMutationController);

  return router;
}

export const auditRouter = createAuditRouter();
