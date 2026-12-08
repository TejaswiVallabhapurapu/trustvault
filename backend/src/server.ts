import { env } from './config/env.js';
import { initDatabasePragmas } from './config/prisma.js';
import { hardenStoragePermissions } from './config/storage.js';
import { createApiApp } from './app.js';

async function startBackendServer() {
  await initDatabasePragmas();
  hardenStoragePermissions();

  const app = createApiApp();
  const port = env.backendPort;

  app.listen(port, '0.0.0.0', () => {
    console.log(`[TrustVault API] Running standalone backend on http://localhost:${port}`);
  });
}

startBackendServer().catch((err) => {
  console.error('[TrustVault API] Failed to start:', err);
  process.exit(1);
});
