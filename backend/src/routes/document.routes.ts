import { Router, type RequestHandler } from 'express';
import multer from 'multer';
import { env } from '../config/env.js';
import {
  deleteDocumentController,
  downloadDocumentController,
  getDocumentDetailsController,
  listDocumentsController,
  uploadDocumentController,
  viewDocumentController,
} from '../controllers/document.controller.js';
import {
  listDocumentPermissionsController,
  listSharedByMeController,
  listSharedWithMeController,
  shareDocumentController,
} from '../controllers/permission.controller.js';
import { requireAuth } from '../middleware/auth.middleware.js';
import { requireCsrf } from '../middleware/csrf.middleware.js';
import { uploadRateLimiter } from '../middleware/rateLimit.middleware.js';

const upload = multer({
  storage: multer.memoryStorage(),
  preservePath: true,
  limits: {
    fileSize: env.maxFileSizeBytes,
    files: 1,
    fields: 5,
    fieldSize: 8 * 1024, // 8 KB max per multipart text field (description max is 500 chars)
    parts: 6, // 1 file + up to 5 non-file fields
  },
});

export function createDocumentRouter(uploadLimiter: RequestHandler = uploadRateLimiter): Router {
  const router = Router();

  // All document routes strictly require server-side authentication
  router.use(requireAuth);

  // Static sub-routes registered BEFORE /:id to prevent parameter collision
  router.get('/shared-with-me', listSharedWithMeController);
  router.get('/shared-by-me', listSharedByMeController);

  // Rate limit uploads before Multer buffers multipart file bytes in memory
  router.post('/', requireCsrf, uploadLimiter, upload.single('file'), uploadDocumentController);
  router.get('/', listDocumentsController);
  router.get('/:id', getDocumentDetailsController);
  router.get('/:id/view', viewDocumentController);
  router.get('/:id/download', downloadDocumentController);
  router.delete('/:id', requireCsrf, deleteDocumentController);

  router.post('/:id/share', requireCsrf, shareDocumentController);
  router.get('/:id/permissions', listDocumentPermissionsController);

  return router;
}

export const documentRouter = createDocumentRouter();
