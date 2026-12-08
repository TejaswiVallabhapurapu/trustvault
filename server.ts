import express from 'express';
import fs from 'fs';
import path from 'path';
import { createApiApp } from './backend/src/app.js';
import { env } from './backend/src/config/env.js';
import { initDatabasePragmas } from './backend/src/config/prisma.js';
import { hardenStoragePermissions } from './backend/src/config/storage.js';
import { errorHandler } from './backend/src/middleware/error.middleware.js';

async function startServer() {
  await initDatabasePragmas();
  hardenStoragePermissions();

  const app = createApiApp();
  const isProd = env.nodeEnv === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (req, res, next) => {
      const lowerPath = req.path.toLowerCase();
      if (lowerPath === '/api' || lowerPath.startsWith('/api/')) {
        next();
        return;
      }
      const indexPath = path.join(distDir, 'index.html');
      if (fs.existsSync(indexPath)) {
        res.sendFile(indexPath);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.use(errorHandler);

  app.listen(env.port, '0.0.0.0', () => {
    console.log(`[TrustVault] Full-stack server running on http://localhost:${env.port}`);
  });
}

startServer().catch((err) => {
  console.error('[TrustVault] Server startup failed:', err);
  process.exit(1);
});
