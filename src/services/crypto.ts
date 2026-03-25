import * as crypto from 'crypto';

/**
 * Decrypts an AES-256-GCM encrypted payload (v1 — vault key only).
 *
 * Expected blob format: base64(iv[12] + authTag[16] + ciphertext[n])
 *
 * The vault key is the sole decryption key.  Because it is long-lived and
 * cached in-process, we do NOT zero it here — the caller owns its lifecycle.
 */
export function decryptBlob(encryptedBlob: string, key: Buffer): string {
  if (key.length !== 32) {
    throw new Error(`Vault key must be 32 bytes for AES-256, got ${key.length}`);
  }

  const raw = Buffer.from(encryptedBlob, 'base64');

  if (raw.length < 28) {
    throw new Error('Encrypted blob is too short (must contain iv + authTag + ciphertext)');
  }

  const iv         = raw.subarray(0, 12);
  const authTag    = raw.subarray(12, 28);
  const ciphertext = raw.subarray(28);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);

  let plaintext = decipher.update(ciphertext, undefined, 'utf8');
  plaintext += decipher.final('utf8');

  return plaintext;
}

/**
 * Decrypts an AES-256-GCM encrypted payload (v2 — dual-key).
 *
 * Combined key = masterKeyBytes XOR vaultKeyBytes (both 32 bytes).
 * The combined key is derived in a temporary buffer and wiped from memory
 * immediately after decryption, regardless of success or failure.
 *
 * Expected blob format: base64(iv[12] + authTag[16] + ciphertext[n])
 */
export function decryptBlobDualKey(
  encryptedBlob: string,
  vaultKey: Buffer,
  masterKeyHex: string,
): string {
  const masterKeyBytes = Buffer.from(masterKeyHex, 'hex');

  if (masterKeyBytes.length !== 32) {
    throw new Error(`Master key must be 32 bytes, got ${masterKeyBytes.length}`);
  }
  if (vaultKey.length !== 32) {
    throw new Error(`Vault key must be 32 bytes, got ${vaultKey.length}`);
  }

  // Derive the combined key — lives only as long as this call.
  const combinedKey = Buffer.alloc(32);
  for (let i = 0; i < 32; i++) {
    combinedKey[i] = masterKeyBytes[i] ^ vaultKey[i];
  }

  try {
    const raw = Buffer.from(encryptedBlob, 'base64');

    if (raw.length < 28) {
      throw new Error('Encrypted blob is too short (must contain iv + authTag + ciphertext)');
    }

    const iv         = raw.subarray(0, 12);
    const authTag    = raw.subarray(12, 28);
    const ciphertext = raw.subarray(28);

    const decipher = crypto.createDecipheriv('aes-256-gcm', combinedKey, iv);
    decipher.setAuthTag(authTag);

    let plaintext = decipher.update(ciphertext, undefined, 'utf8');
    plaintext += decipher.final('utf8');

    return plaintext;
  } finally {
    // Wipe key material from memory as soon as decryption completes (or fails).
    combinedKey.fill(0);
    masterKeyBytes.fill(0);
  }
}