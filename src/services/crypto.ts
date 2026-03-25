import * as crypto from 'crypto';

/**
 * Decrypts an AES-256-GCM encrypted payload (v1 — vault key only).
 * Expected format: base64(iv + authTag + ciphertext)
 * iv: 12 bytes
 * authTag: 16 bytes
 * ciphertext: remaining bytes
 */
export function decryptBlob(encryptedBlob: string, key: Buffer): string {
  const buf = Buffer.from(encryptedBlob, 'base64');
  
  const iv = buf.subarray(0, 12);
  const authTag = buf.subarray(12, 28);
  const ciphertext = buf.subarray(28);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);

  let decrypted = decipher.update(ciphertext, undefined, 'utf8');
  decrypted += decipher.final('utf8');
  
  return decrypted;
}

/**
 * Decrypts an AES-256-GCM encrypted payload (v2 — dual-key).
 * Combined key = masterKeyBytes XOR vaultKeyBytes (both must be 32 bytes)
 * Expected format: base64(iv[12] + authTag[16] + ciphertext)
 */
export function decryptBlobDualKey(
  encryptedBlob: string,
  vaultKey: Buffer,
  masterKeyHex: string
): string {
  // 1. Decode master key from hex string to 32-byte Buffer
  const masterKeyBytes = Buffer.from(masterKeyHex, 'hex');
  if (masterKeyBytes.length !== 32) {
    throw new Error(`Master key must be 32 bytes, got ${masterKeyBytes.length}`);
  }
  if (vaultKey.length !== 32) {
    throw new Error(`Vault key must be 32 bytes, got ${vaultKey.length}`);
  }

  // 2. XOR master key and vault key — must match frontend exactly
  const combinedKey = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    combinedKey[i] = masterKeyBytes[i] ^ vaultKey[i];
  }

  // 3. Decrypt using combined key
  const buf = Buffer.from(encryptedBlob, 'base64');
  const iv = buf.subarray(0, 12);
  const authTag = buf.subarray(12, 28);
  const ciphertext = buf.subarray(28);

  const decipher = crypto.createDecipheriv('aes-256-gcm', combinedKey, iv);
  decipher.setAuthTag(authTag);

  let decrypted = decipher.update(ciphertext, undefined, 'utf8');
  decrypted += decipher.final('utf8');

  return decrypted;
}