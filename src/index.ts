import * as dotenv from 'dotenv';
dotenv.config({ path: '../../.env' });

import express from 'express';
import cors from 'cors';
import * as admin from 'firebase-admin';
import * as fs from 'fs';
import { logger } from './lib/logger';

const serviceAccountPath = process.env.FIREBASE_SERVICE_ACCOUNT || '/app/service-account.json';
const serviceAccount = JSON.parse(fs.readFileSync(serviceAccountPath, 'utf8'));

admin.initializeApp({
  credential: admin.credential.cert(serviceAccount),
});

import proxyRoute from './routes/proxy';
import { getEncryptionKey } from './services/secrets';

const app = express();
const port = process.env.PROXY_PORT || 8081;
const allowedOrigin = process.env.ALLOWED_ORIGIN || '*';

app.use(cors({ origin: allowedOrigin }));

app.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok' });
});

app.use(express.raw({ type: '*/*', limit: '10mb' }));
app.use('/', proxyRoute);

app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  logger.error('Unhandled express error', {
    err: err instanceof Error ? err.message : String(err),
  });
  res.status(500).json({ error: 'Internal Proxy Error', code: 'internal_error' });
});

getEncryptionKey()
  .then(() => {
    app.listen(port, () => {
      logger.info(`AgentGuard Proxy listening on port ${port}`);
    });
  })
  .catch((err: unknown) => {
    logger.error('Failed to initialise vault key — proxy cannot start', {
      err: err instanceof Error ? err.message : String(err),
    });
    process.exit(1);
  });
