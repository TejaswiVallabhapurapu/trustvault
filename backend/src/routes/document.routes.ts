import { Router } from 'express';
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

export const documentRouter = Router();

// All document routes strictly require server-side authentication
documentRouter.use(requireAuth);

// Static sub-routes registered BEFORE /:id to prevent parameter collision
documentRouter.get('/shared-with-me', listSharedWithMeController);
documentRouter.get('/shared-by-me', listSharedByMeController);

documentRouter.post('/', requireCsrf, upload.single('file'), uploadDocumentController);
documentRouter.get('/', listDocumentsController);
documentRouter.get('/:id', getDocumentDetailsController);
documentRouter.get('/:id/view', viewDocumentController);
documentRouter.get('/:id/download', downloadDocumentController);
documentRouter.delete('/:id', requireCsrf, deleteDocumentController);

documentRouter.post('/:id/share', requireCsrf, shareDocumentController);
documentRouter.get('/:id/permissions', listDocumentPermissionsController);
