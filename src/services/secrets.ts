import { SecretManagerServiceClient } from '@google-cloud/secret-manager';
const client = new SecretManagerServiceClient();
let cachedKey: Buffer | null = null;
export async function getEncryptionKey(): Promise<Buffer> {
  if (cachedKey) {
    return cachedKey;
  }
  const secretName = process.env.VAULT_SECRET_NAME;
  const projectId = process.env.GOOGLE_CLOUD_PROJECT;
  if (!secretName || !projectId) {
    if (process.env.NODE_ENV !== 'production' || process.env.MOCK_VAULT_KEY) {
      console.warn('WARN: Using MOCK_VAULT_KEY. Do not use in production.');
      const mockKeyHex = process.env.MOCK_VAULT_KEY || '0000000000000000000000000000000000000000000000000000000000000000';
      cachedKey = Buffer.from(mockKeyHex, 'hex');
      return cachedKey;
    }
    throw new Error('VAULT_SECRET_NAME and GOOGLE_CLOUD_PROJECT must be set');
  }
  const fullName = `projects/${projectId}/secrets/${secretName}/versions/latest`;
  const [version] = await client.accessSecretVersion({ name: fullName });
  const payload = version.payload?.data;
  if (!payload) {
    throw new Error('Secret payload is empty');
  }
  // Key is stored as hex string, convert to 32-byte Buffer
  const hexKey = Buffer.from(payload as Uint8Array).toString('utf8').trim();
  cachedKey = Buffer.from(hexKey, 'hex');
  if (cachedKey.length !== 32) {
    throw new Error(`Vault encryption key must be exactly 32 bytes for AES-256, got ${cachedKey.length}`);
  }
  return cachedKey;
}
