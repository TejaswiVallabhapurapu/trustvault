import { Router } from 'express';
import {
  listAuditLogsController,
  rejectAuditMutationController,
  verifyAuditChainController,
} from '../controllers/audit.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';

export const auditRouter = Router();

auditRouter.use(requireAuth);

auditRouter.get('/', listAuditLogsController);
auditRouter.get('/verify', verifyAuditChainController);

// Explicitly enforce append-only immutability on application APIs
auditRouter.post('/', rejectAuditMutationController);
auditRouter.put('/', rejectAuditMutationController);
auditRouter.patch('/', rejectAuditMutationController);
auditRouter.delete('/', rejectAuditMutationController);
auditRouter.put('/:id', rejectAuditMutationController);
auditRouter.patch('/:id', rejectAuditMutationController);
auditRouter.delete('/:id', rejectAuditMutationController);
