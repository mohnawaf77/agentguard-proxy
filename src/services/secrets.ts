import { SecretManagerServiceClient } from '@google-cloud/secret-manager';

const client = new SecretManagerServiceClient();

let cachedKey: Buffer | null = null;

/**
 * Returns the 32-byte vault encryption key.
 *
 * In production the key is fetched from GCP Secret Manager and cached for
 * the lifetime of the process.  In local development a hex key MUST be
 * provided via the MOCK_VAULT_KEY env var — we refuse to fall back to a
 * hard-coded value because an all-zeros key silently destroys every
 * security guarantee the proxy provides.
 */
export async function getEncryptionKey(): Promise<Buffer> {
  if (cachedKey) {
    return cachedKey;
  }

  const secretName = process.env.VAULT_SECRET_NAME;
  const projectId  = process.env.GOOGLE_CLOUD_PROJECT;

  // ── Local / non-production path ──────────────────────────────────────
  if (!secretName || !projectId) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error(
        'VAULT_SECRET_NAME and GOOGLE_CLOUD_PROJECT are required in production',
      );
    }

    const mockHex = process.env.MOCK_VAULT_KEY;
    if (!mockHex) {
      throw new Error(
        'MOCK_VAULT_KEY env var is required for local development. ' +
        'Generate a 64-char hex key with:\n' +
        '  node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"',
      );
    }

    const key = Buffer.from(mockHex, 'hex');
    if (key.length !== 32) {
      throw new Error(
        `MOCK_VAULT_KEY must be exactly 32 bytes (64 hex chars), got ${key.length} bytes`,
      );
    }

    console.warn('[secrets] Using MOCK_VAULT_KEY — do NOT use in production.');
    cachedKey = key;
    return cachedKey;
  }

  // ── GCP Secret Manager path ──────────────────────────────────────────
  const fullName = `projects/${projectId}/secrets/${secretName}/versions/latest`;
  const [version] = await client.accessSecretVersion({ name: fullName });
  const payload = version.payload?.data;

  if (!payload) {
    throw new Error(`Secret payload is empty (secret: ${fullName})`);
  }

  const hexKey = Buffer.from(payload as Uint8Array).toString('utf8').trim();
  cachedKey = Buffer.from(hexKey, 'hex');

  if (cachedKey.length !== 32) {
    throw new Error(
      `Vault encryption key must be exactly 32 bytes for AES-256, got ${cachedKey.length}`,
    );
  }

  return cachedKey;
}
