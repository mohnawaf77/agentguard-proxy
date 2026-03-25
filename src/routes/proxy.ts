import { Router, Request, Response } from 'express';
import * as admin from 'firebase-admin';
import * as crypto from 'crypto';
import { rateLimiter } from '../middleware/rateLimiter';
import { getEncryptionKey } from '../services/secrets';
import { decryptBlob, decryptBlobDualKey } from '../services/crypto';
import { Credential } from '@agentguard/shared';
import { getDb } from '../lib/firestore';

const router = Router();

router.all('/*', async (req: Request, res: Response) => {
  const startTime = Date.now();
  let proxyStatus = 500;
  let targetUrl = '';
  let logFlagged = false;
  
  const token = req.headers['x-agentguard-token'] as string;
  const credentialId = req.headers['x-agentguard-credential'] as string;
  const masterKeyHex = req.headers['x-agentguard-master-key'] as string | undefined;

  if (!token || !credentialId) {
    return res.status(401).json({ error: 'Missing required AgentGuard headers', code: 'unauthorized' });
  }

  try {
    const hashedToken = crypto.createHash('sha256').update(token).digest('hex');

    if (!rateLimiter(hashedToken)) {
      return res.status(429).json({ error: 'Too many requests', code: 'rate_limited' });
    }

    const db = getDb();

    const agentSnapshot = await db.collection('agents')
      .where('token', '==', hashedToken)
      .where('active', '==', true)
      .limit(1)
      .get();

    if (agentSnapshot.empty) {
      return res.status(401).json({ error: 'Invalid or revoked agent token', code: 'unauthorized' });
    }

    const agentDoc = agentSnapshot.docs[0];
    const agentId = agentDoc.id;
    const userId = agentDoc.data().userId;

    const credDoc = await db.collection('credentials').doc(credentialId).get();
    if (!credDoc.exists) {
      return res.status(404).json({ error: 'Credential not found', code: 'not_found' });
    }

    const credData = credDoc.data() as Credential;

    if (credData.agentId !== agentId || credData.userId !== userId) {
      logFlagged = true;
      return res.status(403).json({ error: 'Credential access denied', code: 'forbidden' });
    }

    const vaultKey = await getEncryptionKey();
    let decryptedKey: string;

    try {
      if (credData.encryptionVersion === 'v2') {
        // Dual-key encryption — master key required
        if (!masterKeyHex) {
          return res.status(401).json({
            error: 'Master key required for this credential. Pass X-AgentGuard-Master-Key header.',
            code: 'master_key_required'
          });
        }
        decryptedKey = decryptBlobDualKey(credData.encryptedBlob, vaultKey, masterKeyHex);
      } else {
        // v1 — vault key only (legacy credentials)
        decryptedKey = decryptBlob(credData.encryptedBlob, vaultKey);
      }
    } catch (e) {
      logFlagged = true;
      return res.status(500).json({ error: 'Failed to decrypt credential', code: 'decryption_failed' });
    }

    const base = credData.targetBaseUrl.replace(/\/$/, '');
    const path = req.path;
    targetUrl = `${base}${path}`;
    
    const queryString = req.url.split('?')[1];
    if (queryString) {
      targetUrl += `?${queryString}`;
    }

    const headers = new Headers();
    for (const [key, value] of Object.entries(req.headers)) {
      if (
        !key.toLowerCase().startsWith('x-agentguard-') && 
        key.toLowerCase() !== 'host' &&
        key.toLowerCase() !== 'connection'
      ) {
        if (typeof value === 'string') {
          headers.set(key, value);
        } else if (Array.isArray(value)) {
          value.forEach(v => headers.append(key, v));
        }
      }
    }

    headers.set(credData.headerName, `${credData.headerPrefix}${decryptedKey}`);

    const bodyArgs: RequestInit = {
      method: req.method,
      headers,
    };

    if (req.method !== 'GET' && req.method !== 'HEAD' && Buffer.isBuffer(req.body) && req.body.length > 0) {
      bodyArgs.body = req.body as any;
    }

    const upstreamRes = await fetch(targetUrl, bodyArgs);
    proxyStatus = upstreamRes.status;

    upstreamRes.headers.forEach((val, key) => {
      res.setHeader(key, val);
    });

    res.status(upstreamRes.status);
    
    if (upstreamRes.body) {
      const buffer = await upstreamRes.arrayBuffer();
      res.send(Buffer.from(buffer));
    } else {
      res.end();
    }

    const durationMs = Date.now() - startTime;
    db.collection('logs').add({
      agentId,
      credentialId,
      userId,
      method: req.method,
      targetUrl,
      statusCode: proxyStatus,
      durationMs,
      timestamp: admin.firestore.FieldValue.serverTimestamp(),
      flagged: logFlagged || proxyStatus >= 500,
    }).catch(err => console.error('Failed to write log:', err));

  } catch (error) {
    console.error('Proxy routing error:', error);
    if (!res.headersSent) {
      res.status(502).json({ error: 'Bad Gateway or upstream failure', code: 'bad_gateway' });
    }
  }
});

export default router;